//! Social sign-in providers (`[[social]]` in `weldid.toml`): Google,
//! Microsoft and Apple, per issuer. See ARCHITECTURE.md ("Configuration",
//! "Federation").
//!
//! A provider listed for an issuer is enabled there: its button shows on
//! that issuer's sign-in, sign-up and linked-accounts pages, and its
//! callback accepts sign-ins. Removing it turns it off at once, callbacks
//! of sign-ins already started included (rule 6). Whether an install shows
//! the US providers at all is the operator's choice (OPS-012): list them or
//! don't.
//!
//! ```toml
//! [[social]]
//! issuer = "platform"
//! provider = "google"            # google | microsoft | apple
//! client_id = "123.apps.googleusercontent.com"
//!
//! [[social]]
//! issuer = "platform"
//! provider = "microsoft"
//! client_id = "6731de76-14a6-49ae-97bc-6eba6914391e"
//! tenant = "common"              # common | organizations | consumers | a tenant id
//!
//! [[social]]
//! issuer = "platform"
//! provider = "apple"
//! client_id = "com.example.weldid"   # the Services ID
//! team_id = "ABCDE12345"
//! key_id = "KEY1234567"
//! ```
//!
//! Secrets come from the environment: `WELDID_SOCIAL_<ISSUER>_<PROVIDER>_SECRET`
//! (Google, Microsoft: the client secret) and
//! `WELDID_SOCIAL_<ISSUER>_APPLE_KEY` (Apple: the `.p8` key, a PKCS#8 PEM;
//! WeldID signs Apple's client secret from it per request).
//!
//! This module checks what it can without the federation crate (names,
//! shapes, the secrets being there); the server builds the providers at
//! start and refuses a key that doesn't parse (`weldid check-config` too).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::config::Secret;
use crate::issuer::Issuer;

/// A social identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocialProvider {
    Google,
    Microsoft,
    Apple,
}

impl SocialProvider {
    /// Every provider, in the order the buttons show.
    pub const ALL: [SocialProvider; 3] = [
        SocialProvider::Google,
        SocialProvider::Microsoft,
        SocialProvider::Apple,
    ];

    /// The id in config, routes (`P/federation/{id}/…`) and linked
    /// identities.
    pub fn as_str(self) -> &'static str {
        match self {
            SocialProvider::Google => "google",
            SocialProvider::Microsoft => "microsoft",
            SocialProvider::Apple => "apple",
        }
    }

    pub fn parse(value: &str) -> Option<SocialProvider> {
        SocialProvider::ALL
            .into_iter()
            .find(|provider| provider.as_str() == value)
    }

    /// The brand name, as shown on pages (never translated).
    pub fn display_name(self) -> &'static str {
        match self {
            SocialProvider::Google => "Google",
            SocialProvider::Microsoft => "Microsoft",
            SocialProvider::Apple => "Apple",
        }
    }
}

impl std::fmt::Display for SocialProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One enabled provider of one issuer.
#[derive(Debug, Clone)]
pub struct SocialConfig {
    pub issuer: Issuer,
    pub provider: SocialProvider,
    /// WeldID's client id at the provider (Apple: the Services ID).
    pub client_id: String,
    /// Microsoft: `common`, `organizations`, `consumers` or a tenant id (a
    /// lowercase GUID). `None` for the others.
    pub tenant: Option<String>,
    /// Apple: the team id (10 of `A-Z0-9`).
    pub team_id: Option<String>,
    /// Apple: the Sign in with Apple key id (10 of `A-Z0-9`).
    pub key_id: Option<String>,
    /// Google and Microsoft: the client secret. Apple: the `.p8` key (PEM).
    pub secret: Secret,
}

impl SocialConfig {
    /// The environment variable of the secret:
    /// `WELDID_SOCIAL_<ISSUER>_<PROVIDER>_SECRET`, or `…_APPLE_KEY`.
    pub fn secret_env_var(&self) -> String {
        secret_env_var(self.issuer, self.provider)
    }
}

/// See [`SocialConfig::secret_env_var`].
pub fn secret_env_var(issuer: Issuer, provider: SocialProvider) -> String {
    let kind = if provider == SocialProvider::Apple {
        "KEY"
    } else {
        "SECRET"
    };
    format!(
        "WELDID_SOCIAL_{}_{}_{kind}",
        issuer.as_str().to_ascii_uppercase(),
        provider.as_str().to_ascii_uppercase()
    )
}

/// One `[[social]]` table as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSocial {
    issuer: Issuer,
    provider: SocialProvider,
    client_id: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
}

/// Validates the `[[social]]` tables and reads their secrets through `env`.
/// Returns the providers and every problem found (names and variables,
/// never a value).
pub(crate) fn resolve(
    raw: Vec<RawSocial>,
    env: &dyn Fn(&str) -> Option<String>,
) -> (Vec<SocialConfig>, Vec<String>) {
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    let mut providers = Vec::new();
    for entry in raw {
        let label = format!("social {}/{}", entry.issuer, entry.provider);
        if !seen.insert((entry.issuer, entry.provider)) {
            problems.push(format!("{label} is listed twice"));
            continue;
        }
        let before = problems.len();
        if entry.client_id.is_empty()
            || entry.client_id.len() > 512
            || !entry.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            problems.push(format!(
                "{label}: client_id must be 1 to 512 visible ASCII characters"
            ));
        }
        let tenant = match (entry.provider, entry.tenant) {
            (SocialProvider::Microsoft, None) => Some("common".to_owned()),
            (SocialProvider::Microsoft, Some(tenant)) => {
                let parsed = microsoft_tenant(&tenant);
                if parsed.is_none() {
                    problems.push(format!(
                        "{label}: tenant must be common, organizations, consumers or a tenant id (a GUID)"
                    ));
                }
                parsed
            }
            (_, Some(_)) => {
                problems.push(format!("{label}: tenant is for Microsoft only"));
                None
            }
            (_, None) => None,
        };
        let (team_id, key_id) = if entry.provider == SocialProvider::Apple {
            for (name, value) in [("team_id", &entry.team_id), ("key_id", &entry.key_id)] {
                if !value.as_deref().is_some_and(is_apple_id) {
                    problems.push(format!(
                        "{label}: {name} is required, 10 characters of A-Z and 0-9"
                    ));
                }
            }
            (entry.team_id, entry.key_id)
        } else {
            if entry.team_id.is_some() || entry.key_id.is_some() {
                problems.push(format!("{label}: team_id and key_id are for Apple only"));
            }
            (None, None)
        };
        let variable = secret_env_var(entry.issuer, entry.provider);
        let secret = env(&variable).filter(|value| !value.trim().is_empty());
        let secret = match secret {
            None => {
                problems.push(format!("{variable} is not set ({label})"));
                None
            }
            Some(value) if entry.provider == SocialProvider::Apple => {
                // The PEM armour, split so secret scanners don't read the
                // two headers as a key.
                const BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
                const END: &str = concat!("-----END ", "PRIVATE KEY-----");
                if value.contains(BEGIN) && value.contains(END) {
                    Some(Secret::new(value))
                } else {
                    problems.push(format!(
                        "{variable} must be the .p8 key: a PKCS#8 PEM ({BEGIN})"
                    ));
                    None
                }
            }
            Some(value) if value.len() > 1024 => {
                problems.push(format!("{variable} must be at most 1024 bytes"));
                None
            }
            Some(value) => Some(Secret::new(value)),
        };
        if problems.len() > before {
            continue;
        }
        if let Some(secret) = secret {
            providers.push(SocialConfig {
                issuer: entry.issuer,
                provider: entry.provider,
                client_id: entry.client_id,
                tenant,
                team_id,
                key_id,
                secret,
            });
        }
    }
    (providers, problems)
}

/// `common`, `organizations`, `consumers`, or a GUID (lowercased). A domain
/// name is refused: the issuer check needs the tenant id.
fn microsoft_tenant(value: &str) -> Option<String> {
    match value {
        "common" | "organizations" | "consumers" => Some(value.to_owned()),
        _ => {
            let id = value.to_ascii_lowercase();
            let guid = id.len() == 36
                && id.bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
                });
            guid.then_some(id)
        }
    }
}

fn is_apple_id(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::Config;

    const MASTER_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\n";

    const BASE: &str = r#"
public_url = "https://auth.example.com"
[mail]
from = "WeldID <no-reply@example.com>"
[passkeys]
rp_id = "example.com"
"#;

    fn env(extra: &[(&str, &str)]) -> HashMap<String, String> {
        let mut env: HashMap<String, String> = [
            ("WELDID_DATABASE_URL", "postgres://u:p@db/weldid"),
            ("WELDID_MASTER_KEY", MASTER_KEY),
            ("WELDID_SMTP_URL", "smtp://localhost:25"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in extra {
            env.insert((*k).to_owned(), (*v).to_owned());
        }
        env
    }

    fn parse(social: &str, env: &HashMap<String, String>) -> Result<Config, String> {
        Config::from_toml_str(&format!("{BASE}{social}"), &|name| env.get(name).cloned())
            .map_err(|error| error.to_string())
    }

    const ALL_THREE: &str = r#"
[[social]]
issuer = "platform"
provider = "google"
client_id = "123.apps.googleusercontent.com"

[[social]]
issuer = "platform"
provider = "microsoft"
client_id = "6731de76-14a6-49ae-97bc-6eba6914391e"
tenant = "72F988BF-86F1-41AF-91AB-2D7CD011DB47"

[[social]]
issuer = "platform"
provider = "apple"
client_id = "com.example.weldid"
team_id = "ABCDE12345"
key_id = "KEY1234567"
"#;

    #[test]
    fn providers_parse_with_their_secrets() {
        let env = env(&[
            (
                "WELDID_SOCIAL_PLATFORM_GOOGLE_SECRET",
                "google-secret-value",
            ),
            ("WELDID_SOCIAL_PLATFORM_MICROSOFT_SECRET", "ms-secret-value"),
            ("WELDID_SOCIAL_PLATFORM_APPLE_KEY", PEM),
        ]);
        let config = parse(ALL_THREE, &env).unwrap();
        let providers: Vec<_> = config.social_of(Issuer::Platform).collect();
        assert_eq!(providers.len(), 3);
        assert_eq!(providers[0].provider, SocialProvider::Google);
        assert_eq!(providers[0].secret.expose(), "google-secret-value");
        assert_eq!(
            providers[1].tenant.as_deref(),
            Some("72f988bf-86f1-41af-91ab-2d7cd011db47")
        );
        assert_eq!(providers[2].team_id.as_deref(), Some("ABCDE12345"));
        assert_eq!(providers[2].secret.expose(), PEM);
        assert_eq!(config.social_of(Issuer::Staff).count(), 0);
        // The secrets never show in Debug output.
        let debug = format!("{config:?}");
        assert!(!debug.contains("google-secret-value") && !debug.contains("MIGH"));
    }

    #[test]
    fn microsoft_tenant_defaults_to_common() {
        let env = env(&[("WELDID_SOCIAL_STAFF_MICROSOFT_SECRET", "s")]);
        let config = parse(
            "[[social]]\nissuer = \"staff\"\nprovider = \"microsoft\"\nclient_id = \"x\"\n",
            &env,
        )
        .unwrap();
        let ms = config.social_of(Issuer::Staff).next().unwrap();
        assert_eq!(ms.tenant.as_deref(), Some("common"));
    }

    #[test]
    fn no_providers_is_the_default() {
        let config = parse("", &env(&[])).unwrap();
        assert!(config.social.is_empty());
    }

    #[test]
    fn missing_and_bad_values_are_named_never_printed() {
        let message = parse(ALL_THREE, &env(&[])).unwrap_err();
        for variable in [
            "WELDID_SOCIAL_PLATFORM_GOOGLE_SECRET is not set",
            "WELDID_SOCIAL_PLATFORM_MICROSOFT_SECRET is not set",
            "WELDID_SOCIAL_PLATFORM_APPLE_KEY is not set",
        ] {
            assert!(message.contains(variable), "{message}");
        }
        let message = parse(
            ALL_THREE,
            &env(&[
                ("WELDID_SOCIAL_PLATFORM_GOOGLE_SECRET", "g"),
                ("WELDID_SOCIAL_PLATFORM_MICROSOFT_SECRET", "m"),
                ("WELDID_SOCIAL_PLATFORM_APPLE_KEY", "not-a-pem-secret-xyz"),
            ]),
        )
        .unwrap_err();
        assert!(message.contains("must be the .p8 key"), "{message}");
        assert!(!message.contains("not-a-pem-secret-xyz"), "{message}");
    }

    #[test]
    fn shapes_are_checked() {
        let env = env(&[
            ("WELDID_SOCIAL_PLATFORM_GOOGLE_SECRET", "g"),
            ("WELDID_SOCIAL_PLATFORM_MICROSOFT_SECRET", "m"),
            ("WELDID_SOCIAL_PLATFORM_APPLE_KEY", PEM),
        ]);
        let cases = [
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"google\"\nclient_id = \"a\"\n[[social]]\nissuer = \"platform\"\nprovider = \"google\"\nclient_id = \"b\"\n",
                "listed twice",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"google\"\nclient_id = \"\"\n",
                "client_id must be",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"google\"\nclient_id = \"a\"\ntenant = \"common\"\n",
                "tenant is for Microsoft only",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"microsoft\"\nclient_id = \"a\"\ntenant = \"contoso.onmicrosoft.com\"\n",
                "tenant must be",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"apple\"\nclient_id = \"a\"\nteam_id = \"short\"\nkey_id = \"KEY1234567\"\n",
                "team_id is required",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"google\"\nclient_id = \"a\"\nkey_id = \"KEY1234567\"\n",
                "for Apple only",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"facebook\"\nclient_id = \"a\"\n",
                "facebook",
            ),
            (
                "[[social]]\nissuer = \"platform\"\nprovider = \"google\"\nclient_id = \"a\"\nscopes = []\n",
                "scopes",
            ),
        ];
        for (social, expected) in cases {
            let message = parse(social, &env).unwrap_err();
            assert!(message.contains(expected), "{social}: {message}");
        }
    }

    #[test]
    fn secret_variable_names() {
        assert_eq!(
            secret_env_var(Issuer::Platform, SocialProvider::Google),
            "WELDID_SOCIAL_PLATFORM_GOOGLE_SECRET"
        );
        assert_eq!(
            secret_env_var(Issuer::Staff, SocialProvider::Apple),
            "WELDID_SOCIAL_STAFF_APPLE_KEY"
        );
        for provider in SocialProvider::ALL {
            assert_eq!(SocialProvider::parse(provider.as_str()), Some(provider));
        }
        assert_eq!(SocialProvider::parse("Google"), None);
    }
}
