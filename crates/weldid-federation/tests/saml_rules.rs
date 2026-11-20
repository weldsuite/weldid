//! Rule 7 for SAML (`docs/rules.md`): the strict profile of
//! `saml::verify_response`, one test per rule, against a test identity
//! provider whose responses xmlsec signs here and now. Linux and macOS only
//! (xmlsec1 doesn't build on Windows).
#![cfg(not(windows))]
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::sync::OnceLock;

use time::{Duration, OffsetDateTime};
use weldid_federation::saml::testing::{
    self, NAMEID_EMAIL, NAMEID_TRANSIENT, RSA_SHA1, SHA1, TestIdp, TestResponse,
};
use weldid_federation::saml::{
    Expected, IdpConfig, SamlError, SamlIdentity, SpConfig, parse_idp_metadata, verify_response,
};

const ENTITY: &str = "https://idp.example.com/saml";
const SP_ENTITY: &str = "https://auth.example.com/sso/ssc_acme/saml/metadata";
const ACS: &str = "https://auth.example.com/sso/ssc_acme/saml/acs";
const OTHER_SP_ENTITY: &str = "https://auth.example.com/sso/ssc_globex/saml/metadata";
const OTHER_ACS: &str = "https://auth.example.com/sso/ssc_globex/saml/acs";
const REQUEST: &str = "_request0123456789";
const EMAIL: &str = "ada@acme.example";

fn now() -> OffsetDateTime {
    time::macros::datetime!(2026-01-01 00:00:00 UTC)
}

/// RSA key generation is slow in debug builds: one IdP per key, shared.
fn idp() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::new(ENTITY, "https://idp.example.com/sso"))
}

/// Another IdP's key, for signatures that must not verify.
fn other_key() -> &'static TestIdp {
    static IDP: OnceLock<TestIdp> = OnceLock::new();
    IDP.get_or_init(|| TestIdp::new(ENTITY, "https://idp.example.com/sso"))
}

fn sp() -> SpConfig<'static> {
    SpConfig {
        entity_id: SP_ENTITY,
        acs_url: ACS,
    }
}

fn valid() -> TestResponse {
    TestResponse::valid(ENTITY, &sp(), REQUEST, EMAIL, now())
}

fn verify_at(encoded: &str, at: OffsetDateTime) -> Result<SamlIdentity, SamlError> {
    let certificates = vec![idp().certificate.clone()];
    verify_response(
        encoded,
        &Expected {
            sp: sp(),
            idp: IdpConfig {
                entity_id: ENTITY,
                certificates: &certificates,
            },
            request_id: REQUEST,
            now: at,
        },
    )
}

fn verify(encoded: &str) -> Result<SamlIdentity, SamlError> {
    verify_at(encoded, now())
}

fn verify_xml(xml: &str) -> Result<SamlIdentity, SamlError> {
    verify(&testing::encode(xml))
}

fn check(response: &TestResponse) -> Result<SamlIdentity, SamlError> {
    verify(&idp().response(response))
}

// ---- What passes --------------------------------------------------------------

#[test]
fn rule_07_a_signed_assertion_for_this_connection_and_request_is_accepted() {
    let identity = check(&valid()).unwrap();
    assert_eq!(identity.issuer, ENTITY);
    assert_eq!(identity.subject, "persistent-ada.acme.example");
    assert_eq!(identity.email.as_deref(), Some(EMAIL));
    assert_eq!(identity.given_name.as_deref(), Some("Ada"));
    assert_eq!(identity.family_name.as_deref(), Some("Lovelace"));
    assert_eq!(identity.assertion_id, valid_assertion_id(&identity));
    // Kept in the replay cache until the confirmation's NotOnOrAfter
    // (now + 5 min) plus the skew: no longer would it pass.
    assert_eq!(
        identity.replay_until,
        now() + Duration::minutes(5) + Duration::seconds(60)
    );
}

fn valid_assertion_id(identity: &SamlIdentity) -> String {
    assert!(identity.assertion_id.starts_with('_'));
    identity.assertion_id.clone()
}

#[test]
fn rule_07_a_response_signed_as_well_is_accepted() {
    let mut response = valid();
    response.signed = true;
    assert!(check(&response).is_ok());
}

#[test]
fn rule_07_the_email_comes_from_an_attribute_or_an_email_name_id() {
    let mut response = valid();
    response.assertion().attributes = vec![];
    response.assertion().name_id = EMAIL.to_owned();
    response.assertion().name_id_format = Some(NAMEID_EMAIL.to_owned());
    assert_eq!(check(&response).unwrap().email.as_deref(), Some(EMAIL));

    // A persistent NameID without an email attribute: no email.
    let mut response = valid();
    response.assertion().attributes = vec![];
    assert_eq!(check(&response).unwrap().email, None);

    // Two values of the email attribute: no email (which would it be?).
    let mut response = valid();
    response.assertion().attributes = vec![(
        "email".to_owned(),
        vec![EMAIL.to_owned(), "eve@evil.example".to_owned()],
    )];
    assert_eq!(check(&response).unwrap().email, None);
}

// ---- Signatures ---------------------------------------------------------------

#[test]
fn rule_07_an_assertion_must_carry_its_own_signature() {
    // Neither signed.
    let mut response = valid();
    response.assertion().signed = false;
    assert_eq!(check(&response), Err(SamlError::UnsignedAssertion));
    // Only the response signed (Keycloak's default): still refused.
    response.signed = true;
    assert_eq!(check(&response), Err(SamlError::UnsignedAssertion));
}

#[test]
fn rule_07_a_signature_by_another_key_is_refused() {
    let xml = other_key().response_xml(&valid());
    assert_eq!(verify_xml(&xml), Err(SamlError::Signature));
}

#[test]
fn rule_07_a_changed_assertion_no_longer_verifies() {
    let xml = idp().response_xml(&valid());
    let changed = xml.replace("persistent-ada.acme.example", "persistent-eve.acme.example");
    assert_ne!(xml, changed);
    assert_eq!(verify_xml(&changed), Err(SamlError::Signature));
    let changed = xml.replace(EMAIL, "eve@acme.example");
    assert_eq!(verify_xml(&changed), Err(SamlError::Signature));
}

#[test]
fn rule_07_an_unsigned_response_signature_part_fails_everything() {
    // The response signed too, then its status changed: the response's
    // signature no longer verifies, so nothing passes.
    let mut response = valid();
    response.signed = true;
    let xml = idp().response_xml(&response);
    let changed = xml.replacen(r#"Version="2.0""#, r#"Version="2.0" Consent="x""#, 1);
    assert_eq!(verify_xml(&changed), Err(SamlError::Signature));
}

#[test]
fn rule_07_sha1_and_unlisted_transforms_are_refused() {
    let mut response = valid();
    response.signing.signature_method = RSA_SHA1.to_owned();
    response.signing.digest_method = SHA1.to_owned();
    let xml = idp().response_xml_unsigned(&response);
    assert_eq!(verify_xml(&xml), Err(SamlError::Algorithm));

    let mut response = valid();
    response.signing.transforms = vec![
        testing::ENVELOPED.to_owned(),
        "http://www.w3.org/TR/1999/REC-xslt-19991116".to_owned(),
    ];
    let xml = idp().response_xml_unsigned(&response);
    assert_eq!(verify_xml(&xml), Err(SamlError::Algorithm));

    let mut response = valid();
    response.signing.transforms = vec![
        testing::ENVELOPED.to_owned(),
        "http://www.w3.org/TR/1999/REC-xpath-19991116".to_owned(),
    ];
    let xml = idp().response_xml_unsigned(&response);
    assert_eq!(verify_xml(&xml), Err(SamlError::Algorithm));
}

// ---- Exactly one assertion, no wrapping -----------------------------------------

#[test]
fn rule_07_two_assertions_are_refused() {
    let mut response = valid();
    let mut second = response.assertions[0].clone();
    second.id = "_second".to_owned();
    second.name_id = "persistent-eve".to_owned();
    response.assertions.push(second);
    assert_eq!(check(&response), Err(SamlError::AssertionCount));
}

/// Signature wrapping: the signed assertion stays somewhere in the
/// document, an assertion the attacker wrote is where the SP reads.
#[test]
fn rule_07_signature_wrapping_is_refused() {
    let signed = idp().response_xml(&valid());
    let start = signed.find("<saml:Assertion").unwrap();
    let end = signed.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let original = &signed[start..end];
    let evil = original
        .replace("persistent-ada.acme.example", "persistent-eve.acme.example")
        .replace(EMAIL, "eve@acme.example");

    // 1. The forged assertion next to the signed one.
    let xml = signed.replace(original, &format!("{evil}{original}"));
    assert_eq!(verify_xml(&xml), Err(SamlError::AssertionCount));

    // 2. The signed one hidden in Extensions, the forged one in its place.
    let xml = signed.replace(
        original,
        &format!("<samlp:Extensions>{original}</samlp:Extensions>{evil}"),
    );
    assert_eq!(verify_xml(&xml), Err(SamlError::AssertionCount));

    // 3. The forged one alone, keeping the original's signature (its
    //    reference still names the original ID, which is now the forged
    //    one's): the digest doesn't match.
    let xml = signed.replace(original, &evil);
    assert_eq!(verify_xml(&xml), Err(SamlError::Signature));

    // 4. The forged one with a new ID, carrying the original's signature
    //    (whose reference names another ID): refused by the shape.
    let renamed = evil.replacen(
        &format!(r#"ID="{}""#, valid_id(original)),
        r#"ID="_forged""#,
        1,
    );
    let xml = signed.replace(original, &renamed);
    assert_eq!(
        verify_xml(&xml),
        Err(SamlError::Profile("a signature signs its own element only"))
    );

    // 5. The signed assertion inside the forged one's Advice.
    let advice = evil.replacen(
        "<saml:Conditions",
        &format!("<saml:Advice>{original}</saml:Advice><saml:Conditions"),
        1,
    );
    let xml = signed.replace(original, &advice);
    assert_eq!(verify_xml(&xml), Err(SamlError::AssertionCount));
}

fn valid_id(assertion: &str) -> String {
    let start = assertion.find(r#" ID=""#).unwrap() + 5;
    let end = assertion[start..].find('"').unwrap() + start;
    assertion[start..end].to_owned()
}

#[test]
fn rule_07_encrypted_assertions_are_refused() {
    let signed = idp().response_xml(&valid());
    let start = signed.find("<saml:Assertion").unwrap();
    let end = signed.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let xml = format!(
        "{}<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:EncryptedAssertion>{}",
        &signed[..start],
        &signed[end..]
    );
    assert_eq!(verify_xml(&xml), Err(SamlError::Encrypted));
}

#[test]
fn rule_07_advice_and_unknown_elements_are_refused() {
    let mut response = valid();
    response.assertion().extra =
        "<saml:Advice><saml:AssertionIDRef>_x</saml:AssertionIDRef></saml:Advice>".to_owned();
    assert!(matches!(check(&response), Err(SamlError::Profile(_))));
}

// ---- XML the profile never accepts ----------------------------------------------

#[test]
fn rule_07_comments_doctype_and_entities_are_refused() {
    let xml = idp().response_xml(&valid());
    // The comment-truncation trick: a NameID that reads differently to a
    // parser that drops comments.
    let commented = xml.replace(
        "persistent-ada.acme.example",
        "persistent-ada<!---->.acme.example",
    );
    assert!(matches!(verify_xml(&commented), Err(SamlError::Xml(_))));
    let doctype = format!(r#"<!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>{xml}"#);
    assert!(matches!(verify_xml(&doctype), Err(SamlError::Xml(_))));
    let pi = format!(r#"<?xml-stylesheet href="x"?>{xml}"#);
    assert!(matches!(verify_xml(&pi), Err(SamlError::Xml(_))));
}

#[test]
fn rule_07_xml_id_is_refused() {
    let xml =
        idp()
            .response_xml(&valid())
            .replacen("<samlp:Status>", r#"<samlp:Status xml:id="_x">"#, 1);
    assert_eq!(
        verify_xml(&xml),
        Err(SamlError::Profile("xml:id is not allowed"))
    );
}

/// libxml2 and xmlsec find attributes by local name only, the profile by
/// namespace and name: a qualified twin of an attribute the verifier reads
/// (`ds:URI` before `URI` on the reference, `ds:Algorithm`, an `x:ID` in
/// another namespace) would pass the profile while xmlsec reads the twin,
/// so qualified attributes are refused, all but `xsi:type`, `xsi:nil` and
/// `xml:lang`.
#[test]
fn rule_07_namespace_qualified_attributes_are_refused() {
    let xml = idp().response_xml(&valid());
    for (from, to) in [
        (
            "<ds:Reference URI=",
            r#"<ds:Reference ds:URI="http://127.0.0.1:9/x" URI="#,
        ),
        (
            "<ds:Transform Algorithm=",
            r#"<ds:Transform ds:Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116" Algorithm="#,
        ),
        (
            "<samlp:Status>",
            r#"<samlp:Status xmlns:x="urn:x" x:ID="_x">"#,
        ),
        (
            "<samlp:Status>",
            r#"<samlp:Status xml:base="http://127.0.0.1:9/">"#,
        ),
    ] {
        assert!(xml.contains(from), "{from}");
        let changed = xml.replacen(from, to, 1);
        assert_eq!(
            verify_xml(&changed),
            Err(SamlError::Profile(
                "a namespace-qualified attribute is not allowed"
            )),
            "{to}"
        );
    }
    // What IdPs do put there still passes this rule.
    let lang = xml.replacen("<samlp:Status>", r#"<samlp:Status xml:lang="en">"#, 1);
    assert_ne!(
        verify_xml(&lang),
        Err(SamlError::Profile(
            "a namespace-qualified attribute is not allowed"
        ))
    );
}

#[test]
fn rule_07_garbage_is_refused_without_a_panic() {
    for input in [
        "",
        "not base64 !",
        &testing::encode("<"),
        &testing::encode("\u{0}"),
    ] {
        assert!(verify(input).is_err());
    }
}

// ---- Bound to this connection and this request ----------------------------------

#[test]
fn rule_07_the_audience_must_be_exactly_this_connection() {
    for audiences in [
        vec![vec![OTHER_SP_ENTITY.to_owned()]],
        vec![vec![format!("{SP_ENTITY}/")]],
        vec![vec![SP_ENTITY.to_uppercase()]],
        // Every restriction must hold: a second one without us fails.
        vec![vec![SP_ENTITY.to_owned()], vec![OTHER_SP_ENTITY.to_owned()]],
        // None at all.
        vec![],
    ] {
        let mut response = valid();
        response.assertion().audience_restrictions = audiences.clone();
        assert_eq!(check(&response), Err(SamlError::Audience), "{audiences:?}");
    }
    // Ours among others in one restriction is enough.
    let mut response = valid();
    response.assertion().audience_restrictions =
        vec![vec![OTHER_SP_ENTITY.to_owned(), SP_ENTITY.to_owned()]];
    assert!(check(&response).is_ok());
}

#[test]
fn rule_07_destination_and_recipient_must_be_this_acs() {
    let mut response = valid();
    response.destination = Some(OTHER_ACS.to_owned());
    assert_eq!(check(&response), Err(SamlError::Destination));
    response.destination = None;
    assert_eq!(check(&response), Err(SamlError::Destination));

    let mut response = valid();
    response.assertion().recipient = Some(OTHER_ACS.to_owned());
    assert_eq!(check(&response), Err(SamlError::Recipient));
    response.assertion().recipient = Some(format!("{ACS}?x=1"));
    assert_eq!(check(&response), Err(SamlError::Recipient));
    response.assertion().recipient = None;
    assert_eq!(check(&response), Err(SamlError::Recipient));
}

/// IdP confusion: a response the same IdP made for another connection (or
/// workspace) is refused at this one.
#[test]
fn rule_07_a_response_for_another_connection_is_refused() {
    let other = TestResponse::valid(
        ENTITY,
        &SpConfig {
            entity_id: OTHER_SP_ENTITY,
            acs_url: OTHER_ACS,
        },
        REQUEST,
        EMAIL,
        now(),
    );
    assert_eq!(check(&other), Err(SamlError::Destination));
}

#[test]
fn rule_07_in_response_to_must_be_this_sign_ins_request() {
    let mut response = valid();
    response.in_response_to = Some("_another_request".to_owned());
    assert_eq!(check(&response), Err(SamlError::InResponseTo));
    // Unsolicited (IdP-initiated): no InResponseTo at all.
    response.in_response_to = None;
    assert_eq!(check(&response), Err(SamlError::InResponseTo));

    let mut response = valid();
    response.assertion().in_response_to = Some("_another_request".to_owned());
    assert_eq!(check(&response), Err(SamlError::InResponseTo));
    response.assertion().in_response_to = None;
    assert_eq!(check(&response), Err(SamlError::InResponseTo));
}

#[test]
fn rule_07_the_issuer_must_be_the_connections_idp() {
    // Signed with the right key, but naming another issuer.
    let mut response = valid();
    response.assertion().issuer = "https://other-idp.example.com".to_owned();
    assert_eq!(check(&response), Err(SamlError::Issuer));
    let mut response = valid();
    response.issuer = Some("https://other-idp.example.com".to_owned());
    assert_eq!(check(&response), Err(SamlError::Issuer));
}

#[test]
fn rule_07_the_keys_are_the_connections_only() {
    // The right document checked against another connection's IdP (its
    // certificate): refused, whatever KeyInfo carries.
    let encoded = idp().response(&valid());
    let certificates = vec![other_key().certificate.clone()];
    let result = verify_response(
        &encoded,
        &Expected {
            sp: sp(),
            idp: IdpConfig {
                entity_id: ENTITY,
                certificates: &certificates,
            },
            request_id: REQUEST,
            now: now(),
        },
    );
    assert_eq!(result, Err(SamlError::Signature));
    // No certificate at all: refused, never "unsigned is fine".
    let result = verify_response(
        &encoded,
        &Expected {
            sp: sp(),
            idp: IdpConfig {
                entity_id: ENTITY,
                certificates: &[],
            },
            request_id: REQUEST,
            now: now(),
        },
    );
    assert_eq!(result, Err(SamlError::Signature));
}

// ---- Time ---------------------------------------------------------------------

#[test]
fn rule_07_time_limits_hold() {
    let encoded = idp().response(&valid());
    // Within the skew.
    assert!(verify_at(&encoded, now() - Duration::seconds(59)).is_ok());
    // The confirmation's NotOnOrAfter (+5 min) plus the skew.
    assert!(verify_at(&encoded, now() + Duration::seconds(359)).is_ok());
    assert_eq!(
        verify_at(&encoded, now() + Duration::seconds(360)),
        Err(SamlError::Expired)
    );
    // Issued in the future.
    assert_eq!(
        verify_at(&encoded, now() - Duration::seconds(61)),
        Err(SamlError::IssueInstant)
    );

    // Conditions over before the confirmation.
    let mut response = valid();
    response.assertion().not_on_or_after = Some(now() - Duration::minutes(2));
    assert_eq!(check(&response), Err(SamlError::Expired));
    // Not valid yet.
    let mut response = valid();
    response.assertion().not_before = Some(now() + Duration::minutes(2));
    assert_eq!(check(&response), Err(SamlError::NotYetValid));
    // Issued too long ago (the confirmation's long window doesn't help).
    let mut response = valid();
    response.issue_instant = now() - Duration::minutes(10);
    response.assertion().issue_instant = now() - Duration::minutes(10);
    response.assertion().confirmation_not_on_or_after = Some(now() + Duration::hours(1));
    assert_eq!(check(&response), Err(SamlError::IssueInstant));
}

#[test]
fn rule_07_missing_not_on_or_after_is_refused() {
    let mut response = valid();
    response.assertion().not_on_or_after = None;
    assert_eq!(
        check(&response),
        Err(SamlError::Profile("the conditions need a NotOnOrAfter"))
    );
    let mut response = valid();
    response.assertion().confirmation_not_on_or_after = None;
    assert_eq!(
        check(&response),
        Err(SamlError::Profile("the confirmation needs a NotOnOrAfter"))
    );
}

// ---- Subject and status --------------------------------------------------------

#[test]
fn rule_07_a_transient_name_id_is_refused() {
    let mut response = valid();
    response.assertion().name_id_format = Some(NAMEID_TRANSIENT.to_owned());
    assert_eq!(check(&response), Err(SamlError::Subject));
}

#[test]
fn rule_07_an_idp_refusal_is_reported_and_nothing_else_is_read() {
    let mut response = valid();
    response.status = "urn:oasis:names:tc:SAML:2.0:status:Requester".to_owned();
    response.assertions = vec![];
    assert_eq!(
        check(&response),
        Err(SamlError::Status("Requester".to_owned()))
    );
}

#[test]
fn rule_07_the_test_idps_metadata_reads_back() {
    let metadata = parse_idp_metadata(&idp().metadata()).unwrap();
    assert_eq!(metadata.entity_id, ENTITY);
    assert_eq!(metadata.certificates, vec![idp().certificate.clone()]);
    assert_eq!(metadata.sso_url, "https://idp.example.com/sso");
}

#[test]
fn rule_07_an_unsigned_extra_assertion_attribute_is_never_read() {
    // Attributes are inside the signed assertion; one added after signing
    // breaks the signature.
    let xml = idp().response_xml(&valid()).replacen(
        "</saml:AttributeStatement>",
        r#"<saml:Attribute Name="mail"><saml:AttributeValue>eve@acme.example</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#,
        1,
    );
    assert_eq!(verify_xml(&xml), Err(SamlError::Signature));
}
