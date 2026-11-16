//! A software authenticator for the passkey tests, built on aws-lc-rs (no
//! OpenSSL): P-256 keys, "none" attestation, and the CBOR and client data a
//! browser and an authenticator would produce. Every value that a real
//! ceremony fixes (origin, RP ID, user verification, signature counter) is
//! a parameter, so the tests can get each one wrong on purpose.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use axum::body::Body;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::CONTENT_TYPE;
use http::{Method, Request};
use serde_json::{Value, json};
use weldid_server::testing::{TestApp, TestClient, TestResponse};

/// The origin and RP ID of the test install (`public_url`, `passkeys.rp_id`).
pub const ORIGIN: &str = TestApp::PUBLIC_URL;
pub const RP_ID: &str = "localhost";

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

/// One credential of the authenticator.
pub struct SoftPasskey {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    key: EcdsaKeyPair,
    /// The signature counter the next assertion reports (before adding one).
    pub counter: u32,
    /// Synced (backup eligible and backed up), like a platform passkey.
    pub synced: bool,
}

/// What a ceremony sends, and what it may get wrong.
#[derive(Debug, Clone, Copy)]
pub struct Ceremony<'a> {
    pub origin: &'a str,
    pub rp_id: &'a str,
    pub user_verified: bool,
}

impl Default for Ceremony<'_> {
    fn default() -> Self {
        Ceremony {
            origin: ORIGIN,
            rp_id: RP_ID,
            user_verified: true,
        }
    }
}

// ---- CBOR (just what attestation objects and COSE keys need) -----------

fn cbor_head(out: &mut Vec<u8>, major: u8, len: u64) {
    let major = major << 5;
    if len < 24 {
        out.push(major | u8::try_from(len).unwrap());
    } else if len < 256 {
        out.push(major | 0x18);
        out.push(u8::try_from(len).unwrap());
    } else if len < 65_536 {
        out.push(major | 0x19);
        out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    } else {
        out.push(major | 0x1a);
        out.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
    }
}

fn cbor_int(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        cbor_head(out, 0, value.unsigned_abs());
    } else {
        cbor_head(out, 1, (-1 - value).unsigned_abs());
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, u64::try_from(bytes.len()).unwrap());
    out.extend_from_slice(bytes);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, u64::try_from(text.len()).unwrap());
    out.extend_from_slice(text.as_bytes());
}

/// The COSE key of a P-256 public key (uncompressed point `04 || x || y`).
fn cose_key(public: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(&mut out, 5, 5);
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 2); // kty: EC2
    cbor_int(&mut out, 3);
    cbor_int(&mut out, -7); // alg: ES256
    cbor_int(&mut out, -1);
    cbor_int(&mut out, 1); // crv: P-256
    cbor_int(&mut out, -2);
    cbor_bytes(&mut out, &public[1..33]);
    cbor_int(&mut out, -3);
    cbor_bytes(&mut out, &public[33..65]);
    out
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).expect("base64url")
}

fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
    let challenge = options["publicKey"]["challenge"]
        .as_str()
        .unwrap_or_else(|| panic!("no challenge in {options}"));
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    }))
    .unwrap()
}

fn flags(ceremony: &Ceremony<'_>, synced: bool) -> u8 {
    let mut flags = UP;
    if ceremony.user_verified {
        flags |= UV;
    }
    if synced {
        flags |= BE | BS;
    }
    flags
}

impl SoftPasskey {
    /// Answers registration `options` (`navigator.credentials.create`):
    /// a new key, its credential and the browser's JSON for it.
    pub fn register(
        options: &Value,
        ceremony: &Ceremony<'_>,
        synced: bool,
    ) -> (SoftPasskey, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let mut credential_id = vec![0u8; 32];
        rng.fill(&mut credential_id).unwrap();
        let user_handle = unb64(options["publicKey"]["user"]["id"].as_str().unwrap());
        let passkey = SoftPasskey {
            credential_id,
            user_handle,
            key,
            counter: 1,
            synced,
        };

        let mut auth_data = digest(&SHA256, ceremony.rp_id.as_bytes()).as_ref().to_vec();
        auth_data.push(flags(ceremony, synced) | AT);
        auth_data.extend_from_slice(&passkey.counter.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        auth_data.extend_from_slice(
            &u16::try_from(passkey.credential_id.len())
                .unwrap()
                .to_be_bytes(),
        );
        auth_data.extend_from_slice(&passkey.credential_id);
        auth_data.extend_from_slice(&cose_key(passkey.key.public_key().as_ref()));

        let mut attestation = Vec::new();
        cbor_head(&mut attestation, 5, 3);
        cbor_text(&mut attestation, "fmt");
        cbor_text(&mut attestation, "none");
        cbor_text(&mut attestation, "attStmt");
        cbor_head(&mut attestation, 5, 0);
        cbor_text(&mut attestation, "authData");
        cbor_bytes(&mut attestation, &auth_data);

        let client_data = client_data("webauthn.create", options, ceremony.origin);
        let id = b64(&passkey.credential_id);
        let answer = json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "attestationObject": b64(&attestation),
                "clientDataJSON": b64(&client_data),
                "transports": ["internal"],
            },
            "extensions": {},
        });
        (passkey, answer)
    }

    /// Answers authentication `options` (`navigator.credentials.get`) with
    /// this credential: the counter goes up by one first.
    pub fn assert(&mut self, options: &Value, ceremony: &Ceremony<'_>) -> Value {
        self.counter += 1;
        self.assert_with_counter(options, ceremony, self.counter)
    }

    /// As [`SoftPasskey::assert`], reporting `counter` (a cloned
    /// authenticator reports an old one).
    pub fn assert_with_counter(
        &self,
        options: &Value,
        ceremony: &Ceremony<'_>,
        counter: u32,
    ) -> Value {
        let mut auth_data = digest(&SHA256, ceremony.rp_id.as_bytes()).as_ref().to_vec();
        auth_data.push(flags(ceremony, self.synced));
        auth_data.extend_from_slice(&counter.to_be_bytes());
        let client_data = client_data("webauthn.get", options, ceremony.origin);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest(&SHA256, &client_data).as_ref());
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        let id = b64(&self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "authenticatorData": b64(&auth_data),
                "clientDataJSON": b64(&client_data),
                "signature": b64(signature.as_ref()),
                "userHandle": b64(&self.user_handle),
            },
            "extensions": {},
        })
    }
}

/// The page script's JSON POST to an options endpoint: the CSRF token of
/// the last page in `X-CSRF-Token` (or `csrf`, when given).
pub async fn options(client: &mut TestClient, path: &str, csrf: Option<&str>) -> TestResponse {
    let token = csrf
        .map(str::to_owned)
        .or_else(|| client.csrf().map(str::to_owned))
        .unwrap_or_default();
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(CONTENT_TYPE, "application/json")
        .header("x-csrf-token", token)
        .body(Body::from("{}"))
        .unwrap();
    client.request(request).await
}

/// Posts a ceremony's answer as the page's form does (`credential`, plus
/// `fields`).
pub async fn post_answer(
    client: &mut TestClient,
    path: &str,
    answer: &Value,
    fields: &[(&str, &str)],
) -> TestResponse {
    let credential = answer.to_string();
    let mut all = vec![("credential", credential.as_str())];
    all.extend_from_slice(fields);
    client.post_form(path, &all).await
}
