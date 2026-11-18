//! The sign-in assessment: the **only** function that decides whether a
//! session is good enough to get tokens, open account pages or perform a
//! sensitive action. See ARCHITECTURE.md ("Sessions and the assessment").
//!
//! It is a pure function of the user, the factors the session has proven,
//! the issuer's policy, what this request asks for and the time. The server
//! calls it at token issuance, at refresh and on every account request, and
//! never caches the result, so a user deactivated, or a factor enrolled, a
//! second ago is already taken into account.

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::factor::{FactorKind, ProvenFactor};

/// What the server knows about the user right now (read fresh per call).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserState {
    pub active: bool,
    pub email_verified: bool,
    /// Second factors the user has set up (TOTP, passkeys, recovery codes).
    /// Other kinds in this list are ignored.
    pub enrolled_second_factors: Vec<FactorKind>,
    /// The user's address is on a domain whose enterprise SSO connection
    /// enforces SSO: only [`FactorKind::Sso`] counts as a first factor.
    pub sso_required: bool,
}

/// Whether an issuer requires a second factor of everyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MfaPolicy {
    /// Required only of users who have enrolled a second factor (or when a
    /// client asks for it).
    #[default]
    Optional,
    /// Required of everyone; users without a second factor must enroll one.
    Required,
}

/// The issuer's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub mfa: MfaPolicy,
    pub require_verified_email: bool,
}

/// What this request asks for, on top of the policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requirement {
    /// OIDC `max_age`: the latest authentication must be at most this old.
    pub max_age: Option<Duration>,
    /// `prompt=login`: a factor must have been proven at or after this time
    /// (when the auth request was created).
    pub factor_after: Option<OffsetDateTime>,
    /// `acr_values=mfa`: this client needs a second factor even when the
    /// policy does not.
    pub require_mfa: bool,
    /// Sensitive account actions: a factor must have been proven within
    /// this window.
    pub recent: Option<Duration>,
}

impl Requirement {
    /// The window for "recent" (sensitive account actions).
    pub const RECENT_WINDOW: Duration = Duration::minutes(10);

    /// The requirement of a sensitive account action (change password,
    /// email or factors; sign out other sessions).
    pub fn sensitive_action() -> Requirement {
        Requirement {
            recent: Some(Self::RECENT_WINDOW),
            ..Requirement::default()
        }
    }
}

/// The verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assessment {
    /// Good enough: issue tokens or allow the action with these claims.
    Satisfied {
        /// RFC 8176 values of the factors proven, deduplicated, plus `mfa`
        /// when the session has multi-factor strength.
        amr: Vec<String>,
        /// `mfa` or `1`.
        acr: String,
        /// When the user last actively authenticated (latest factor), never
        /// later than now.
        auth_time: OffsetDateTime,
    },
    /// The user is deactivated. Nothing the session proves changes this.
    Refused,
    /// No factor that identifies the user (password, email code, passkey,
    /// federated, SSO) has been proven; for a user who must sign in through
    /// SSO, no SSO sign-in.
    NeedFirstFactor,
    /// The issuer requires a verified email and this one isn't.
    NeedEmailVerification,
    /// A second factor is needed; `allowed` lists what the user has
    /// enrolled.
    NeedSecondFactor { allowed: Vec<FactorKind> },
    /// A second factor is needed but the user has none: they must set one up
    /// (proving it during setup satisfies this).
    NeedEnrollment,
    /// The factors are too old for this request (`max_age`,
    /// `prompt=login`, a sensitive action): prove one again.
    NeedReauth,
}

impl Assessment {
    pub fn is_satisfied(&self) -> bool {
        matches!(self, Assessment::Satisfied { .. })
    }
}

/// Proofs dated further than this into the future are ignored. A little
/// tolerance keeps replicas with slightly different clocks from rejecting a
/// factor another replica proved a moment ago; anything beyond it is a bug
/// or tampering, and is not trusted.
pub const MAX_CLOCK_SKEW: Duration = Duration::seconds(60);

/// Decides whether the session may proceed. Checks run in this order, and
/// the first that fails is the answer:
///
/// 1. the user is active (else `Refused`);
/// 2. a first factor is proven: password, email code, passkey, federated or
///    SSO (else `NeedFirstFactor`). TOTP and recovery codes never sign anyone
///    in on their own. For a user whose address is on a domain whose SSO
///    connection enforces SSO (`sso_required`), only an SSO sign-in counts
///    as the first factor; a passkey still counts as a second factor;
/// 3. the email is verified, if the policy requires it, unless the session
///    proved an email code, which proves control of the address (else
///    `NeedEmailVerification`);
/// 4. multi-factor, when the policy requires it, the request asks for it, or
///    the user has enrolled any second factor: a second-factor kind (TOTP,
///    recovery code, passkey) together with a first factor, or a passkey on
///    its own, which is both possession and user verification (else
///    `NeedSecondFactor` with the enrolled kinds, or `NeedEnrollment` when
///    there are none). Two first factors (password and email code) are not
///    multi-factor: both fall to whoever controls the mailbox;
/// 5. recency: `max_age` against the latest factor, `prompt=login` needs a
///    factor at or after the auth request, a sensitive action needs a factor
///    within the window (else `NeedReauth`).
///
/// Only the latest proof of each kind counts, and proofs dated more than
/// [`MAX_CLOCK_SKEW`] in the future are ignored.
pub fn assess(
    user: &UserState,
    factors: &[ProvenFactor],
    policy: &Policy,
    requirement: &Requirement,
    now: OffsetDateTime,
) -> Assessment {
    if !user.active {
        return Assessment::Refused;
    }

    // Latest trusted proof of each kind, in canonical order.
    let latest: Vec<(FactorKind, OffsetDateTime)> = FactorKind::ALL
        .iter()
        .filter_map(|&kind| {
            factors
                .iter()
                .filter(|factor| factor.kind == kind && factor.at <= now + MAX_CLOCK_SKEW)
                .map(|factor| factor.at)
                .max()
                .map(|at| (kind, at))
        })
        .collect();
    let proven = |kind: FactorKind| latest.iter().any(|&(k, _)| k == kind);

    let counts_as_first = |kind: FactorKind| {
        kind.is_first_factor() && (!user.sso_required || kind == FactorKind::Sso)
    };
    if !latest.iter().any(|&(kind, _)| counts_as_first(kind)) {
        return Assessment::NeedFirstFactor;
    }

    if policy.require_verified_email && !user.email_verified && !proven(FactorKind::EmailCode) {
        return Assessment::NeedEmailVerification;
    }

    // A first factor is proven (checked above), so any proven second-factor
    // kind completes MFA; a passkey is both at once.
    let mfa_achieved = latest.iter().any(|&(kind, _)| kind.is_second_factor());
    let enrolled: Vec<FactorKind> = FactorKind::ALL
        .into_iter()
        .filter(|kind| kind.is_second_factor() && user.enrolled_second_factors.contains(kind))
        .collect();
    let mfa_needed =
        policy.mfa == MfaPolicy::Required || requirement.require_mfa || !enrolled.is_empty();
    if mfa_needed && !mfa_achieved {
        return if enrolled.is_empty() {
            Assessment::NeedEnrollment
        } else {
            Assessment::NeedSecondFactor { allowed: enrolled }
        };
    }

    // `latest` is not empty: it holds at least one first factor.
    let last_proof = latest.iter().map(|&(_, at)| at).max().unwrap_or(now);
    let proven_since = |since: OffsetDateTime| latest.iter().any(|&(_, at)| at >= since);
    if requirement
        .max_age
        .is_some_and(|max_age| last_proof < now - max_age)
        || requirement
            .factor_after
            .is_some_and(|after| !proven_since(after))
        || requirement
            .recent
            .is_some_and(|window| !proven_since(now - window))
    {
        return Assessment::NeedReauth;
    }

    let mut amr: Vec<String> = Vec::new();
    for &(kind, _) in &latest {
        for value in kind.amr() {
            if !amr.iter().any(|existing| existing == value) {
                amr.push((*value).to_owned());
            }
        }
    }
    if mfa_achieved {
        amr.push("mfa".to_owned());
    }
    Assessment::Satisfied {
        amr,
        acr: if mfa_achieved { "mfa" } else { "1" }.to_owned(),
        auth_time: last_proof.min(now),
    }
}

/// Whether the session may set up (or change) a second factor now: rule 3,
/// the class of Zitadel's unauthenticated enrolment advisories.
///
/// - The session must pass the assessment for a sensitive action: active
///   user, a first factor, the verified email the policy asks for, MFA when
///   it is needed, and a factor proven within [`Requirement::RECENT_WINDOW`].
///   A user who already has a second factor therefore adds the next one only
///   from a session that proved one.
/// - The one exception is forced enrolment: when the only thing missing is
///   a second factor the user has none of yet (`NeedEnrollment`: the policy
///   or the client requires MFA), the same checks without MFA must pass, so
///   a first factor proven within the window lets the person set up their
///   first second factor.
///
/// An identify-only session (no proven factor) never qualifies.
pub fn may_enroll(
    user: &UserState,
    factors: &[ProvenFactor],
    policy: &Policy,
    now: OffsetDateTime,
) -> bool {
    let recent = Requirement::sensitive_action();
    match assess(user, factors, policy, &recent, now) {
        Assessment::Satisfied { .. } => true,
        Assessment::NeedEnrollment => {
            let without_mfa = Policy {
                mfa: MfaPolicy::Optional,
                ..*policy
            };
            let nothing_enrolled = UserState {
                enrolled_second_factors: Vec::new(),
                ..user.clone()
            };
            assess(&nothing_enrolled, factors, &without_mfa, &recent, now).is_satisfied()
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use FactorKind::{EmailCode, Federated, Passkey, Password, RecoveryCode, Sso, Totp};

    const NOW: OffsetDateTime = time::macros::datetime!(2026-06-01 12:00:00 UTC);
    const SECOND_KINDS: [FactorKind; 3] = [Totp, Passkey, RecoveryCode];

    fn at(minutes_ago: i64) -> OffsetDateTime {
        NOW - Duration::minutes(minutes_ago)
    }

    fn proof(kind: FactorKind, minutes_ago: i64) -> ProvenFactor {
        ProvenFactor {
            kind,
            at: at(minutes_ago),
        }
    }

    fn user(enrolled: &[FactorKind]) -> UserState {
        UserState {
            active: true,
            email_verified: true,
            enrolled_second_factors: enrolled.to_vec(),
            sso_required: false,
        }
    }

    const OPTIONAL: Policy = Policy {
        mfa: MfaPolicy::Optional,
        require_verified_email: true,
    };
    const REQUIRED: Policy = Policy {
        mfa: MfaPolicy::Required,
        require_verified_email: true,
    };

    fn amr_of(assessment: &Assessment) -> Vec<&str> {
        match assessment {
            Assessment::Satisfied { amr, .. } => amr.iter().map(String::as_str).collect(),
            other => panic!("not satisfied: {other:?}"),
        }
    }

    // ---- Targeted cases -------------------------------------------------

    #[test]
    fn password_alone_is_enough_without_mfa() {
        let result = assess(
            &user(&[]),
            &[proof(Password, 5)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["pwd".into()],
                acr: "1".into(),
                auth_time: at(5)
            }
        );
    }

    #[test]
    fn nothing_proven_needs_a_first_factor() {
        let result = assess(&user(&[]), &[], &OPTIONAL, &Requirement::default(), NOW);
        assert_eq!(result, Assessment::NeedFirstFactor);
    }

    #[test]
    fn totp_or_recovery_code_alone_never_signs_in() {
        for factors in [
            vec![proof(Totp, 1)],
            vec![proof(RecoveryCode, 1)],
            vec![proof(Totp, 1), proof(RecoveryCode, 1)],
        ] {
            let result = assess(
                &user(&[Totp, RecoveryCode]),
                &factors,
                &OPTIONAL,
                &Requirement::default(),
                NOW,
            );
            assert_eq!(result, Assessment::NeedFirstFactor);
        }
    }

    #[test]
    fn inactive_user_is_refused_whatever_was_proven() {
        let mut inactive = user(&[Totp]);
        inactive.active = false;
        let factors = [proof(Password, 1), proof(Totp, 1), proof(Passkey, 1)];
        assert_eq!(
            assess(&inactive, &factors, &OPTIONAL, &Requirement::default(), NOW),
            Assessment::Refused
        );
        assert_eq!(
            assess(&inactive, &[], &OPTIONAL, &Requirement::default(), NOW),
            Assessment::Refused
        );
    }

    #[test]
    fn enrolled_second_factor_makes_mfa_needed() {
        let result = assess(
            &user(&[Totp, RecoveryCode]),
            &[proof(Password, 2)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::NeedSecondFactor {
                allowed: vec![Totp, RecoveryCode]
            }
        );

        let result = assess(
            &user(&[Totp, RecoveryCode]),
            &[proof(Password, 2), proof(Totp, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
                acr: "mfa".into(),
                auth_time: at(1)
            }
        );
    }

    #[test]
    fn recovery_code_completes_mfa() {
        let result = assess(
            &user(&[Totp, RecoveryCode]),
            &[proof(Password, 2), proof(RecoveryCode, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(amr_of(&result), ["pwd", "rcv", "mfa"]);
    }

    #[test]
    fn required_policy_without_enrollment_needs_enrollment() {
        let result = assess(
            &user(&[]),
            &[proof(Password, 1)],
            &REQUIRED,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(result, Assessment::NeedEnrollment);
        // Proving the factor during setup satisfies it.
        let result = assess(
            &user(&[]),
            &[proof(Password, 2), proof(Totp, 1)],
            &REQUIRED,
            &Requirement::default(),
            NOW,
        );
        assert!(result.is_satisfied());
    }

    #[test]
    fn acr_values_mfa_requires_mfa() {
        let requirement = Requirement {
            require_mfa: true,
            ..Requirement::default()
        };
        assert_eq!(
            assess(
                &user(&[]),
                &[proof(Password, 1)],
                &OPTIONAL,
                &requirement,
                NOW
            ),
            Assessment::NeedEnrollment
        );
        assert_eq!(
            assess(
                &user(&[Passkey]),
                &[proof(Password, 1)],
                &OPTIONAL,
                &requirement,
                NOW
            ),
            Assessment::NeedSecondFactor {
                allowed: vec![Passkey]
            }
        );
    }

    #[test]
    fn passkey_alone_is_multi_factor() {
        let result = assess(
            &user(&[Passkey]),
            &[proof(Passkey, 3)],
            &REQUIRED,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["hwk".into(), "user".into(), "mfa".into()],
                acr: "mfa".into(),
                auth_time: at(3),
            }
        );
    }

    #[test]
    fn password_and_email_code_are_not_multi_factor() {
        let factors = [proof(Password, 2), proof(EmailCode, 1)];
        assert_eq!(
            assess(
                &user(&[]),
                &factors,
                &REQUIRED,
                &Requirement::default(),
                NOW
            ),
            Assessment::NeedEnrollment
        );
        let result = assess(
            &user(&[]),
            &factors,
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["pwd".into(), "email".into()],
                acr: "1".into(),
                auth_time: at(1)
            }
        );
    }

    #[test]
    fn unverified_email_needs_verification_unless_an_email_code_was_proven() {
        let mut unverified = user(&[]);
        unverified.email_verified = false;
        assert_eq!(
            assess(
                &unverified,
                &[proof(Password, 1)],
                &OPTIONAL,
                &Requirement::default(),
                NOW
            ),
            Assessment::NeedEmailVerification
        );
        assert!(
            assess(
                &unverified,
                &[proof(Password, 2), proof(EmailCode, 1)],
                &OPTIONAL,
                &Requirement::default(),
                NOW
            )
            .is_satisfied()
        );
        assert!(
            assess(
                &unverified,
                &[proof(EmailCode, 1)],
                &OPTIONAL,
                &Requirement::default(),
                NOW
            )
            .is_satisfied()
        );
        let lenient = Policy {
            require_verified_email: false,
            ..OPTIONAL
        };
        assert!(
            assess(
                &unverified,
                &[proof(Password, 1)],
                &lenient,
                &Requirement::default(),
                NOW
            )
            .is_satisfied()
        );
        // A first factor comes before email verification.
        assert_eq!(
            assess(&unverified, &[], &OPTIONAL, &Requirement::default(), NOW),
            Assessment::NeedFirstFactor
        );
    }

    #[test]
    fn max_age() {
        let factors = [proof(Password, 30)];
        let fresh_enough = Requirement {
            max_age: Some(Duration::minutes(30)),
            ..Requirement::default()
        };
        assert!(assess(&user(&[]), &factors, &OPTIONAL, &fresh_enough, NOW).is_satisfied());
        let too_old = Requirement {
            max_age: Some(Duration::minutes(29)),
            ..Requirement::default()
        };
        assert_eq!(
            assess(&user(&[]), &factors, &OPTIONAL, &too_old, NOW),
            Assessment::NeedReauth
        );
        let zero = Requirement {
            max_age: Some(Duration::ZERO),
            ..Requirement::default()
        };
        assert_eq!(
            assess(&user(&[]), &factors, &OPTIONAL, &zero, NOW),
            Assessment::NeedReauth
        );
        assert!(assess(&user(&[]), &[proof(Password, 0)], &OPTIONAL, &zero, NOW).is_satisfied());
        // auth_time is the latest factor, so a fresh second factor counts.
        let factors = [proof(Password, 600), proof(Totp, 1)];
        let result = assess(&user(&[Totp]), &factors, &OPTIONAL, &too_old, NOW);
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
                acr: "mfa".into(),
                auth_time: at(1)
            }
        );
    }

    #[test]
    fn prompt_login_needs_a_factor_after_the_request() {
        let requirement = Requirement {
            factor_after: Some(at(10)),
            ..Requirement::default()
        };
        assert_eq!(
            assess(
                &user(&[]),
                &[proof(Password, 11)],
                &OPTIONAL,
                &requirement,
                NOW
            ),
            Assessment::NeedReauth
        );
        assert!(
            assess(
                &user(&[]),
                &[proof(Password, 10)],
                &OPTIONAL,
                &requirement,
                NOW
            )
            .is_satisfied()
        );
        assert!(
            assess(
                &user(&[]),
                &[proof(Password, 11), proof(Password, 2)],
                &OPTIONAL,
                &requirement,
                NOW
            )
            .is_satisfied()
        );
    }

    #[test]
    fn sensitive_actions_need_a_recent_factor() {
        let requirement = Requirement::sensitive_action();
        assert_eq!(
            assess(
                &user(&[]),
                &[proof(Password, 11)],
                &OPTIONAL,
                &requirement,
                NOW
            ),
            Assessment::NeedReauth
        );
        assert!(
            assess(
                &user(&[]),
                &[proof(Password, 10)],
                &OPTIONAL,
                &requirement,
                NOW
            )
            .is_satisfied()
        );
    }

    #[test]
    fn missing_mfa_is_reported_before_staleness() {
        let requirement = Requirement {
            max_age: Some(Duration::minutes(1)),
            ..Requirement::default()
        };
        assert_eq!(
            assess(
                &user(&[Totp]),
                &[proof(Password, 60)],
                &OPTIONAL,
                &requirement,
                NOW
            ),
            Assessment::NeedSecondFactor {
                allowed: vec![Totp]
            }
        );
    }

    #[test]
    fn latest_proof_of_a_kind_counts_and_amr_is_deduplicated() {
        let factors = [
            proof(Password, 50),
            proof(Totp, 40),
            proof(Password, 5),
            proof(Totp, 3),
        ];
        let result = assess(
            &user(&[Totp]),
            &factors,
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["pwd".into(), "otp".into(), "mfa".into()],
                acr: "mfa".into(),
                auth_time: at(3)
            }
        );
    }

    #[test]
    fn proofs_from_the_future_are_ignored_beyond_the_skew() {
        let far_future = ProvenFactor {
            kind: Password,
            at: NOW + Duration::minutes(5),
        };
        assert_eq!(
            assess(
                &user(&[]),
                &[far_future],
                &OPTIONAL,
                &Requirement::default(),
                NOW
            ),
            Assessment::NeedFirstFactor
        );
        // Within the skew it counts, but auth_time is never after now.
        let slightly_ahead = ProvenFactor {
            kind: Password,
            at: NOW + Duration::seconds(30),
        };
        let result = assess(
            &user(&[]),
            &[slightly_ahead],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::Satisfied {
                amr: vec!["pwd".into()],
                acr: "1".into(),
                auth_time: NOW
            }
        );
        // A future-dated TOTP doesn't complete MFA.
        let factors = [
            proof(Password, 1),
            ProvenFactor {
                kind: Totp,
                at: NOW + Duration::hours(1),
            },
        ];
        assert_eq!(
            assess(
                &user(&[Totp]),
                &factors,
                &OPTIONAL,
                &Requirement::default(),
                NOW
            ),
            Assessment::NeedSecondFactor {
                allowed: vec![Totp]
            }
        );
    }

    #[test]
    fn non_second_factor_kinds_in_enrollment_are_ignored() {
        let result = assess(
            &user(&[Password, EmailCode, Federated]),
            &[proof(Password, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert!(result.is_satisfied());
        let result = assess(
            &user(&[Totp, Totp, Password]),
            &[proof(Password, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(
            result,
            Assessment::NeedSecondFactor {
                allowed: vec![Totp]
            }
        );
    }

    #[test]
    fn federated_is_a_first_factor() {
        let result = assess(
            &user(&[]),
            &[proof(Federated, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(amr_of(&result), ["fed"]);
    }

    #[test]
    fn only_an_sso_sign_in_counts_where_sso_is_enforced() {
        let enforced = UserState {
            sso_required: true,
            ..user(&[])
        };
        // Every other first factor, also a passkey on its own, is not one.
        for kind in [Password, EmailCode, Passkey, Federated] {
            assert_eq!(
                assess(
                    &enforced,
                    &[proof(kind, 1)],
                    &OPTIONAL,
                    &Requirement::default(),
                    NOW
                ),
                Assessment::NeedFirstFactor,
                "{kind:?}"
            );
        }
        let sso = assess(
            &enforced,
            &[proof(Sso, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(amr_of(&sso), ["fed"]);
        // A second factor still applies on top, and a passkey is one.
        let with_app = UserState {
            sso_required: true,
            ..user(&[Totp, Passkey])
        };
        assert_eq!(
            assess(
                &with_app,
                &[proof(Sso, 1)],
                &OPTIONAL,
                &Requirement::default(),
                NOW
            ),
            Assessment::NeedSecondFactor {
                allowed: vec![Passkey, Totp]
            }
        );
        let both = assess(
            &with_app,
            &[proof(Sso, 2), proof(Passkey, 1)],
            &OPTIONAL,
            &Requirement::default(),
            NOW,
        );
        assert_eq!(amr_of(&both), ["hwk", "user", "fed", "mfa"]);
        // Without enforcement an SSO sign-in is one first factor among others.
        assert!(
            assess(
                &user(&[]),
                &[proof(Password, 1)],
                &OPTIONAL,
                &Requirement::default(),
                NOW
            )
            .is_satisfied()
        );
    }

    // ---- Enrolment (rule 3) -----------------------------------------------

    #[test]
    fn enrolment_needs_a_recent_first_factor() {
        // Identify-only: nothing proven.
        assert!(!may_enroll(&user(&[]), &[], &OPTIONAL, NOW));
        assert!(!may_enroll(&user(&[]), &[], &REQUIRED, NOW));
        // A second-factor kind alone is not a first factor.
        assert!(!may_enroll(
            &user(&[Totp]),
            &[proof(Totp, 1)],
            &REQUIRED,
            NOW
        ));
        // A fresh password: the first factor of a forced enrolment.
        assert!(may_enroll(
            &user(&[]),
            &[proof(Password, 2)],
            &REQUIRED,
            NOW
        ));
        assert!(may_enroll(
            &user(&[]),
            &[proof(Password, 2)],
            &OPTIONAL,
            NOW
        ));
        // Too old.
        assert!(!may_enroll(
            &user(&[]),
            &[proof(Password, 11)],
            &REQUIRED,
            NOW
        ));
        assert!(!may_enroll(
            &user(&[]),
            &[proof(Password, 11)],
            &OPTIONAL,
            NOW
        ));
        // A disabled user or an unverified email never enrols.
        let mut disabled = user(&[]);
        disabled.active = false;
        assert!(!may_enroll(
            &disabled,
            &[proof(Password, 1)],
            &REQUIRED,
            NOW
        ));
        let mut unverified = user(&[]);
        unverified.email_verified = false;
        assert!(!may_enroll(
            &unverified,
            &[proof(Password, 1)],
            &REQUIRED,
            NOW
        ));
    }

    #[test]
    fn enrolling_another_factor_needs_the_existing_one() {
        // A password alone can't add a passkey to an account that has TOTP.
        for policy in [OPTIONAL, REQUIRED] {
            assert!(!may_enroll(
                &user(&[Totp, RecoveryCode]),
                &[proof(Password, 1)],
                &policy,
                NOW
            ));
            assert!(may_enroll(
                &user(&[Totp, RecoveryCode]),
                &[proof(Password, 3), proof(Totp, 2)],
                &policy,
                NOW
            ));
            // Both proven, but long ago.
            assert!(!may_enroll(
                &user(&[Totp]),
                &[proof(Password, 30), proof(Totp, 29)],
                &policy,
                NOW
            ));
        }
    }

    #[test]
    fn enrolment_is_never_looser_than_a_sensitive_action() {
        // Whenever the session may do a sensitive action, it may enrol; and
        // whenever it may enrol, the only thing a sensitive action could
        // still lack is a second factor the user doesn't have yet.
        for kinds in factor_lists().into_iter().filter(|kinds| kinds.len() <= 2) {
            for ages in [[1i64, 2], [1, 30], [30, 31]] {
                let factors: Vec<ProvenFactor> = kinds
                    .iter()
                    .zip(ages)
                    .map(|(&kind, age)| proof(kind, age))
                    .collect();
                for user in users() {
                    for policy in policies() {
                        let sensitive = assess(
                            &user,
                            &factors,
                            &policy,
                            &Requirement::sensitive_action(),
                            NOW,
                        );
                        let enrol = may_enroll(&user, &factors, &policy, NOW);
                        let context = format!("{user:?} {factors:?} {policy:?} -> {sensitive:?}");
                        if sensitive.is_satisfied() {
                            assert!(enrol, "{context}");
                        }
                        if enrol && !sensitive.is_satisfied() {
                            assert_eq!(sensitive, Assessment::NeedEnrollment, "{context}");
                            assert!(
                                factors.iter().any(|f| f.kind.is_first_factor()
                                    && f.at >= NOW - Requirement::RECENT_WINDOW),
                                "{context}"
                            );
                        }
                    }
                }
            }
        }
    }

    // ---- Exhaustive enumeration -----------------------------------------

    /// Every factor list of length 0 to 3 over every kind.
    fn factor_lists() -> Vec<Vec<FactorKind>> {
        let mut lists = vec![vec![]];
        let mut frontier = vec![vec![]];
        for _ in 0..3 {
            let mut next = Vec::new();
            for list in &frontier {
                for kind in FactorKind::ALL {
                    let mut extended: Vec<FactorKind> = list.clone();
                    extended.push(kind);
                    next.push(extended);
                }
            }
            lists.extend(next.iter().cloned());
            frontier = next;
        }
        lists
    }

    fn subsets(kinds: &[FactorKind]) -> Vec<Vec<FactorKind>> {
        (0..1u32 << kinds.len())
            .map(|mask| {
                kinds
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, k)| *k)
                    .collect()
            })
            .collect()
    }

    fn users() -> Vec<UserState> {
        let mut users = Vec::new();
        for active in [true, false] {
            for email_verified in [true, false] {
                for enrolled in subsets(&SECOND_KINDS) {
                    for sso_required in [false, true] {
                        users.push(UserState {
                            active,
                            email_verified,
                            enrolled_second_factors: enrolled.clone(),
                            sso_required,
                        });
                    }
                }
            }
        }
        users
    }

    fn policies() -> Vec<Policy> {
        let mut policies = Vec::new();
        for mfa in [MfaPolicy::Optional, MfaPolicy::Required] {
            for require_verified_email in [true, false] {
                policies.push(Policy {
                    mfa,
                    require_verified_email,
                });
            }
        }
        policies
    }

    /// The claims of a satisfied assessment: `acr` and `amr` agree, `amr`
    /// lists every proven kind once, and `auth_time` is the latest proof.
    fn check_claims(
        kinds: &[FactorKind],
        factors: &[ProvenFactor],
        amr: &[String],
        acr: &str,
        auth_time: OffsetDateTime,
        context: &str,
    ) {
        assert!(acr == "mfa" || acr == "1", "{context}");
        assert_eq!(acr == "mfa", amr.iter().any(|v| v == "mfa"), "{context}");
        let mut deduped = amr.to_vec();
        deduped.sort();
        deduped.dedup();
        assert_eq!(deduped.len(), amr.len(), "duplicate amr: {context}");
        for kind in kinds {
            for value in kind.amr() {
                assert!(
                    amr.iter().any(|v| v == value),
                    "missing amr {value}: {context}"
                );
            }
        }
        assert!(auth_time <= NOW, "{context}");
        assert!(
            factors.iter().any(|f| f.at.min(NOW) == auth_time),
            "{context}"
        );
        assert!(
            factors.iter().all(|f| f.at <= auth_time || f.at > NOW),
            "auth_time not the latest: {context}"
        );
    }

    /// Checks every invariant for one combination.
    fn check_invariants(
        user: &UserState,
        kinds: &[FactorKind],
        policy: Policy,
        requirement: &Requirement,
        factors: &[ProvenFactor],
        result: &Assessment,
    ) {
        let has = |kind: FactorKind| kinds.contains(&kind);
        // For a user who must sign in through SSO, only an SSO sign-in is a
        // first factor.
        let has_first = kinds
            .iter()
            .any(|k| k.is_first_factor() && (!user.sso_required || *k == Sso));
        let has_second = kinds.iter().any(|k| k.is_second_factor());
        let enrolled_any = user
            .enrolled_second_factors
            .iter()
            .any(|k| k.is_second_factor());
        let mfa_needed =
            policy.mfa == MfaPolicy::Required || requirement.require_mfa || enrolled_any;
        let context = || {
            format!(
                "user={user:?} kinds={kinds:?} policy={policy:?} req={requirement:?} -> {result:?}"
            )
        };

        if !user.active {
            assert_eq!(*result, Assessment::Refused, "{}", context());
            return;
        }
        assert_ne!(*result, Assessment::Refused, "{}", context());

        if !has_first {
            assert_eq!(*result, Assessment::NeedFirstFactor, "{}", context());
        }
        if kinds.iter().all(|k| matches!(k, Totp | RecoveryCode)) {
            assert!(!result.is_satisfied(), "{}", context());
        }

        if let Assessment::Satisfied {
            amr,
            acr,
            auth_time,
        } = result
        {
            assert!(has_first, "satisfied without a first factor: {}", context());
            if mfa_needed {
                assert!(
                    (has(Passkey) && !user.sso_required) || (has_second && has_first),
                    "MFA bypass: {}",
                    context()
                );
                assert_eq!(acr, "mfa", "{}", context());
            }
            if policy.require_verified_email && !user.email_verified {
                assert!(has(EmailCode), "unverified email: {}", context());
            }
            assert_eq!(acr == "mfa", has_second, "{}", context());
            check_claims(kinds, factors, amr, acr, *auth_time, &context());
        }

        if let Assessment::NeedSecondFactor { allowed } = result {
            assert!(mfa_needed, "{}", context());
            assert!(!allowed.is_empty(), "{}", context());
            assert!(!has_second, "{}", context());
            for kind in allowed {
                assert!(
                    kind.is_second_factor() && user.enrolled_second_factors.contains(kind),
                    "{}",
                    context()
                );
            }
            // Other kinds in the enrolled list are ignored (see `UserState`).
            for kind in user
                .enrolled_second_factors
                .iter()
                .filter(|kind| kind.is_second_factor())
            {
                assert!(allowed.contains(kind), "{}", context());
            }
        }
        if *result == Assessment::NeedEnrollment {
            assert!(mfa_needed && !enrolled_any && !has_second, "{}", context());
        }
        if *result == Assessment::NeedEmailVerification {
            assert!(
                policy.require_verified_email && !user.email_verified && !has(EmailCode),
                "{}",
                context()
            );
        }
    }

    #[test]
    fn exhaustive_invariants() {
        let requirements = [
            Requirement::default(),
            Requirement {
                require_mfa: true,
                ..Requirement::default()
            },
        ];
        let mut checked = 0u32;
        let mut satisfied = 0u32;
        for kinds in factor_lists() {
            // Distinct times, the last factor the most recent.
            let factors: Vec<ProvenFactor> = kinds
                .iter()
                .enumerate()
                .map(|(i, &kind)| proof(kind, 3 - i64::try_from(i).unwrap()))
                .collect();
            for user in users() {
                for policy in policies() {
                    for requirement in &requirements {
                        let result = assess(&user, &factors, &policy, requirement, NOW);
                        check_invariants(&user, &kinds, policy, requirement, &factors, &result);
                        // Monotonic: proving one more (current) factor never
                        // turns a good session into a bad one.
                        if result.is_satisfied() {
                            for extra in FactorKind::ALL {
                                let mut more = factors.clone();
                                more.push(proof(extra, 0));
                                assert!(
                                    assess(&user, &more, &policy, requirement, NOW).is_satisfied(),
                                    "{kinds:?} + {extra:?}"
                                );
                            }
                        }
                        satisfied += u32::from(result.is_satisfied());
                        checked += 1;
                    }
                }
            }
        }
        // 400 factor lists (length 0 to 3 over 7 kinds), 64 users, 4 policies,
        // 2 requirements.
        assert_eq!(checked, 400 * 64 * 4 * 2);
        assert!(satisfied > 1_000, "{satisfied}");
    }

    #[test]
    fn exhaustive_recency() {
        // Factor ages (minutes) that straddle every window below.
        let ages = [0i64, 5, 15, 120];
        let requirements = [
            Requirement {
                max_age: Some(Duration::minutes(10)),
                ..Requirement::default()
            },
            Requirement {
                factor_after: Some(at(10)),
                ..Requirement::default()
            },
            Requirement::sensitive_action(),
        ];
        let policy = Policy {
            mfa: MfaPolicy::Optional,
            require_verified_email: false,
        };
        for kinds in factor_lists().into_iter().filter(|kinds| kinds.len() <= 2) {
            let mut age_lists: Vec<Vec<i64>> = vec![vec![]];
            for _ in &kinds {
                age_lists = age_lists
                    .into_iter()
                    .flat_map(|list| {
                        ages.iter()
                            .map(move |&age| [list.clone(), vec![age]].concat())
                    })
                    .collect();
            }
            for ages in age_lists {
                let factors: Vec<ProvenFactor> = kinds
                    .iter()
                    .zip(&ages)
                    .map(|(&kind, &age)| proof(kind, age))
                    .collect();
                for enrolled in subsets(&SECOND_KINDS) {
                    let user = UserState {
                        active: true,
                        email_verified: true,
                        enrolled_second_factors: enrolled,
                        sso_required: false,
                    };
                    let base = assess(&user, &factors, &policy, &Requirement::default(), NOW);
                    for requirement in &requirements {
                        let result = assess(&user, &factors, &policy, requirement, NOW);
                        check_invariants(&user, &kinds, policy, requirement, &factors, &result);
                        let freshest = ages.iter().min().copied().unwrap_or(i64::MAX);
                        match (&base, &result) {
                            // A recency requirement only ever adds NeedReauth.
                            (Assessment::Satisfied { .. }, Assessment::NeedReauth) => {
                                assert!(freshest > 10, "{kinds:?} {ages:?} {requirement:?}");
                            }
                            (
                                Assessment::Satisfied { .. },
                                Assessment::Satisfied { auth_time, .. },
                            ) => {
                                assert!(freshest <= 10, "{kinds:?} {ages:?} {requirement:?}");
                                assert!(*auth_time >= at(10));
                            }
                            (other, result) => {
                                assert_eq!(other, result, "{kinds:?} {ages:?} {requirement:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- Property test --------------------------------------------------

    fn any_kind() -> impl proptest::strategy::Strategy<Value = FactorKind> {
        proptest::sample::select(&FactorKind::ALL[..])
    }

    /// A proof `seconds` before [`NOW`]: negative is in the future, some of
    /// it beyond [`MAX_CLOCK_SKEW`].
    fn any_proof() -> impl proptest::strategy::Strategy<Value = ProvenFactor> {
        use proptest::prelude::*;
        (any_kind(), -600i64..20_000).prop_map(|(kind, seconds)| ProvenFactor {
            kind,
            at: NOW - Duration::seconds(seconds),
        })
    }

    fn any_user() -> impl proptest::strategy::Strategy<Value = UserState> {
        use proptest::prelude::*;
        (
            proptest::bool::weighted(0.9),
            any::<bool>(),
            proptest::collection::vec(any_kind(), 0..4),
            proptest::bool::weighted(0.2),
        )
            .prop_map(
                |(active, email_verified, enrolled_second_factors, sso_required)| UserState {
                    active,
                    email_verified,
                    enrolled_second_factors,
                    sso_required,
                },
            )
    }

    fn any_policy() -> impl proptest::strategy::Strategy<Value = Policy> {
        use proptest::prelude::*;
        (any::<bool>(), any::<bool>()).prop_map(|(required, require_verified_email)| Policy {
            mfa: if required {
                MfaPolicy::Required
            } else {
                MfaPolicy::Optional
            },
            require_verified_email,
        })
    }

    fn any_requirement() -> impl proptest::strategy::Strategy<Value = Requirement> {
        use proptest::prelude::*;
        let minutes = proptest::option::weighted(0.3, 0i64..240);
        (minutes.clone(), minutes.clone(), any::<bool>(), minutes).prop_map(
            |(max_age, factor_after, require_mfa, recent)| Requirement {
                max_age: max_age.map(Duration::minutes),
                factor_after: factor_after.map(at),
                require_mfa,
                recent: recent.map(Duration::minutes),
            },
        )
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(20_000))]

        /// Rule 2 (GHSA-9993-rfwp-rhwf, GHSA-3gwf-ph53-v73c,
        /// GHSA-cfjq-28r2-4jv5): whatever steps a session went through, in
        /// whatever order and at whatever times (repeated, stale, or dated
        /// in the future), the assessment is satisfied only with every
        /// factor the user, the policy and the request require, and the
        /// order of the steps never changes the answer.
        #[test]
        fn no_step_order_satisfies_without_required_factors(
            factors in proptest::collection::vec(any_proof(), 0..8),
            user in any_user(),
            policy in any_policy(),
            requirement in any_requirement(),
            rotate in 0usize..8,
        ) {
            let result = assess(&user, &factors, &policy, &requirement, NOW);

            // The order of the steps is not an input.
            let mut reordered = factors.clone();
            reordered.reverse();
            if !reordered.is_empty() {
                let by = rotate % reordered.len();
                reordered.rotate_left(by);
            }
            proptest::prop_assert_eq!(
                &assess(&user, &reordered, &policy, &requirement, NOW),
                &result
            );

            // Proofs dated beyond the clock skew count for nothing.
            let trusted: Vec<ProvenFactor> = factors
                .iter()
                .filter(|factor| factor.at <= NOW + MAX_CLOCK_SKEW)
                .cloned()
                .collect();
            proptest::prop_assert_eq!(
                &assess(&user, &trusted, &policy, &requirement, NOW),
                &result
            );
            let kinds: Vec<FactorKind> = trusted.iter().map(|factor| factor.kind).collect();
            check_invariants(&user, &kinds, policy, &requirement, &trusted, &result);

            if result.is_satisfied() {
                // Recency: every window the request names holds a proof.
                let latest = trusted.iter().map(|factor| factor.at).max();
                if let Some(max_age) = requirement.max_age {
                    proptest::prop_assert!(latest.is_some_and(|at| at >= NOW - max_age));
                }
                if let Some(after) = requirement.factor_after {
                    proptest::prop_assert!(latest.is_some_and(|at| at >= after));
                }
                if let Some(window) = requirement.recent {
                    proptest::prop_assert!(latest.is_some_and(|at| at >= NOW - window));
                }
                // Dropping any one step that the session needed (the only
                // first factor, the only second factor) makes it fail.
                for skip in 0..trusted.len() {
                    let kind = trusted[skip].kind;
                    let fewer: Vec<ProvenFactor> = trusted
                        .iter()
                        .enumerate()
                        .filter(|(i, factor)| *i != skip && factor.kind != kind)
                        .map(|(_, factor)| factor.clone())
                        .collect();
                    let fewer_kinds: Vec<FactorKind> =
                        fewer.iter().map(|factor| factor.kind).collect();
                    let fewer_result = assess(&user, &fewer, &policy, &requirement, NOW);
                    check_invariants(
                        &user,
                        &fewer_kinds,
                        policy,
                        &requirement,
                        &fewer,
                        &fewer_result,
                    );
                }
            } else {
                // A refused session stays refused when steps are repeated.
                let mut doubled = factors.clone();
                doubled.extend(factors.iter().cloned());
                proptest::prop_assert_eq!(
                    &assess(&user, &doubled, &policy, &requirement, NOW),
                    &result
                );
            }
        }
    }
}
