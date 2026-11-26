//! The strict profile of a SAML response (see [`crate::saml`]): the shape
//! of the document as received, then the signatures, then the assertion as
//! the signatures cover it, on the server's clock.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use time::{Duration, OffsetDateTime};

use super::xml::{self, Element};
use super::{
    ASSERTION_NS, CLOCK_SKEW_SECONDS, DSIG_NS, Expected, MAX_ENCODED_RESPONSE_BYTES,
    MAX_RESPONSE_AGE_SECONDS, PROTOCOL_NS, SamlError, SamlIdentity, is_saml_id, parse_instant,
    signature,
};

const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// The namespace-qualified attributes a response may carry: the XML
/// Schema type of an attribute value (`xsi:type`, `xsi:nil`, which IdPs
/// put on `AttributeValue`) and a language (`xml:lang`). Any other is
/// refused: see [`check_shape`].
const QUALIFIED_ATTRIBUTES: [(&str, &str); 3] =
    [(XSI_NS, "type"), (XSI_NS, "nil"), (XML_NS, "lang")];
const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const NAMEID_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
const NAMEID_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const NAMEID_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

/// The signature algorithms the profile accepts (the same list goes to
/// xmlsec): RSA and ECDSA with SHA-256, -384 and -512. Never SHA-1.
pub(crate) const SIGNATURE_METHODS: [&str; 6] = [
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
];

/// The digest algorithms of a reference.
pub(crate) const DIGEST_METHODS: [&str; 3] = [
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
];

/// The longest `NameID` the profile takes.
const MAX_NAME_ID_BYTES: usize = 512;
/// The longest attribute value read.
const MAX_ATTRIBUTE_VALUE_BYTES: usize = 512;

/// Attribute names that carry the email address (Entra ID, Google
/// Workspace, ADFS, LDAP's `mail`, Keycloak).
const EMAIL_ATTRIBUTES: [&str; 7] = [
    "email",
    "mail",
    "emailaddress",
    "emailAddress",
    "Email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
];
const GIVEN_NAME_ATTRIBUTES: [&str; 6] = [
    "givenName",
    "given_name",
    "firstName",
    "FirstName",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
    "urn:oid:2.5.4.42",
];
const FAMILY_NAME_ATTRIBUTES: [&str; 7] = [
    "sn",
    "surname",
    "family_name",
    "lastName",
    "LastName",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
    "urn:oid:2.5.4.4",
];
const NAME_ATTRIBUTES: [&str; 4] = [
    "displayName",
    "display_name",
    "http://schemas.microsoft.com/identity/claims/displayname",
    "urn:oid:2.16.840.1.113730.3.1.241",
];

fn profile(rule: &'static str) -> SamlError {
    SamlError::Profile(rule)
}

/// The base64 form value as a UTF-8 document.
fn decode(encoded: &str) -> Result<String, SamlError> {
    if encoded.is_empty() || encoded.len() > MAX_ENCODED_RESPONSE_BYTES {
        return Err(SamlError::Encoding);
    }
    let compact: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = STANDARD.decode(compact).map_err(|_| SamlError::Encoding)?;
    String::from_utf8(bytes).map_err(|_| SamlError::Encoding)
}

/// Verifies a `SAMLResponse` form value (base64) against the connection,
/// the request this sign-in sent and now. CPU work and C code (xmlsec):
/// call it off the async executor (`spawn_blocking`).
pub fn verify_response(encoded: &str, expected: &Expected<'_>) -> Result<SamlIdentity, SamlError> {
    let document = decode(encoded)?;
    // 1. The shape of the document as received.
    let assertion_id = check_shape(&document, expected)?;
    // 2. Every signature verifies with the connection's certificates; what
    //    follows reads only what they cover.
    if expected.idp.certificates.is_empty() {
        return Err(SamlError::Signature);
    }
    // libxml2 (under xmlsec) must read the very document the shape checked.
    signature::libxml2_reads_the_response(&document)?;
    let signed = signature::reduce_to_signed(&document, expected.idp.certificates)?;
    let reduced = xml::parse(&signed).map_err(|problem| SamlError::Xml(problem.as_str()))?;
    let assertion = signed_assertion(&reduced)?;
    check_assertion(assertion, false)?;
    // The assertion whose own signature the shape required, nothing else.
    if assertion.attr("ID") != Some(assertion_id.as_str()) {
        return Err(SamlError::UnsignedAssertion);
    }
    // 3. The assertion's content.
    validate(assertion, expected)
}

/// The assertion of the signed content: its root, or the root response's
/// only assertion.
fn signed_assertion(root: &Element) -> Result<&Element, SamlError> {
    if root.is(ASSERTION_NS, "Assertion") {
        return Ok(root);
    }
    if root.is(PROTOCOL_NS, "Response") {
        return root
            .single_child(ASSERTION_NS, "Assertion")
            .map_err(|()| SamlError::AssertionCount)?
            .ok_or(SamlError::UnsignedAssertion);
    }
    Err(SamlError::UnsignedAssertion)
}

/// Exactly one child `{ns}name`.
fn exactly_one<'a>(
    parent: &'a Element,
    ns: &str,
    name: &str,
    rule: &'static str,
) -> Result<&'a Element, SamlError> {
    match parent.single_child(ns, name) {
        Ok(Some(child)) => Ok(child),
        _ => Err(profile(rule)),
    }
}

/// At most one child `{ns}name`.
fn at_most_one<'a>(
    parent: &'a Element,
    ns: &str,
    name: &str,
    rule: &'static str,
) -> Result<Option<&'a Element>, SamlError> {
    parent.single_child(ns, name).map_err(|()| profile(rule))
}

/// Every child of `parent` is one of `allowed`.
fn only_children(
    parent: &Element,
    allowed: &[(&str, &str)],
    rule: &'static str,
) -> Result<(), SamlError> {
    if parent
        .children
        .iter()
        .all(|child| allowed.iter().any(|(ns, name)| child.is(ns, name)))
    {
        Ok(())
    } else {
        Err(profile(rule))
    }
}

/// No element inside.
fn leaf(element: &Element, rule: &'static str) -> Result<(), SamlError> {
    if element.children.is_empty() {
        Ok(())
    } else {
        Err(profile(rule))
    }
}

/// The attributes of every element. A signature can point only at the
/// response or the assertion: `ID` on nothing else, and no `xml:id`
/// (libxml2 treats it as an ID). And no namespace-qualified attribute but
/// the few IdPs need ([`QUALIFIED_ATTRIBUTES`]): the profile reads
/// attributes by namespace and name, but libxml2, xmlsec and samael look
/// them up by local name alone (`xmlHasProp`), so beside `URI="#id"` a
/// `ds:URI` naming something else, or an `x:ID` or `x:Algorithm`, would be
/// one value to the profile and another to the code that verifies.
fn check_attributes(all: &[&Element]) -> Result<(), SamlError> {
    for element in all {
        for attr in &element.attrs {
            if attr.ns.as_deref() == Some(XML_NS) && attr.name == "id" {
                return Err(profile("xml:id is not allowed"));
            }
            if let Some(ns) = attr.ns.as_deref()
                && !QUALIFIED_ATTRIBUTES.contains(&(ns, attr.name.as_str()))
            {
                return Err(profile("a namespace-qualified attribute is not allowed"));
            }
            if attr.ns.is_none()
                && attr.name == "ID"
                && !(element.is(PROTOCOL_NS, "Response") || element.is(ASSERTION_NS, "Assertion"))
            {
                return Err(profile("ID only on the response and the assertion"));
            }
        }
    }
    Ok(())
}

/// The document as received: one response, one assertion that is signed
/// itself, signatures only where the profile puts them, the binding to this
/// sign-in. Returns the assertion's `ID`.
fn check_shape(document: &str, expected: &Expected<'_>) -> Result<String, SamlError> {
    let root = xml::parse(document).map_err(|problem| SamlError::Xml(problem.as_str()))?;
    if !root.is(PROTOCOL_NS, "Response") {
        return Err(profile("the document is not a samlp:Response"));
    }
    // The IdP's answer first: a refusal carries no assertion worth reading.
    check_status(exactly_one(
        &root,
        PROTOCOL_NS,
        "Status",
        "the response must have one Status",
    )?)?;
    let all = root.descendants();
    // Nothing encrypted: an encrypted assertion, ID or attribute would need
    // an SP key, and the profile has none.
    if all.iter().any(|element| {
        element.ns.as_deref() == Some(XENC_NS)
            || matches!(
                element.name.as_str(),
                "EncryptedAssertion" | "EncryptedID" | "EncryptedAttribute"
            )
    }) {
        return Err(SamlError::Encrypted);
    }
    // Exactly one assertion in the whole document (in any namespace, so no
    // look-alike either), and it is the response's own child.
    let anywhere = all
        .iter()
        .filter(|element| element.name == "Assertion")
        .count();
    if anywhere != 1 || root.children_named(ASSERTION_NS, "Assertion").count() != 1 {
        return Err(SamlError::AssertionCount);
    }
    check_attributes(&all)?;
    only_children(
        &root,
        &[
            (ASSERTION_NS, "Issuer"),
            (DSIG_NS, "Signature"),
            (PROTOCOL_NS, "Status"),
            (ASSERTION_NS, "Assertion"),
        ],
        "the response holds an element the profile refuses",
    )?;
    if root.attr("Version") != Some("2.0") {
        return Err(profile("the response must be SAML 2.0"));
    }
    let response_id = root
        .attr("ID")
        .filter(|id| is_saml_id(id))
        .ok_or_else(|| profile("the response needs an ID"))?;
    if root.attr("Destination") != Some(expected.sp.acs_url) {
        return Err(SamlError::Destination);
    }
    if root.attr("InResponseTo") != Some(expected.request_id) {
        return Err(SamlError::InResponseTo);
    }
    let issued = root
        .attr("IssueInstant")
        .and_then(parse_instant)
        .ok_or_else(|| profile("the response needs an IssueInstant"))?;
    check_issued(issued, expected.now)?;
    if let Some(issuer) = at_most_one(
        &root,
        ASSERTION_NS,
        "Issuer",
        "the response has several issuers",
    )? {
        check_issuer(issuer, expected.idp.entity_id)?;
    }
    let response_signature = at_most_one(
        &root,
        DSIG_NS,
        "Signature",
        "the response has several signatures",
    )?;
    if let Some(signature) = response_signature {
        check_signature(signature, response_id)?;
    }
    let assertion = exactly_one(
        &root,
        ASSERTION_NS,
        "Assertion",
        "the response must have one assertion",
    )?;
    let assertion_id = check_assertion(assertion, true)?;
    // Signatures nowhere else.
    let signatures = all
        .iter()
        .filter(|element| element.is(DSIG_NS, "Signature"))
        .count();
    if signatures != 1 + usize::from(response_signature.is_some()) {
        return Err(profile("a signature where the profile has none"));
    }
    Ok(assertion_id.to_owned())
}

/// `Success`, or the IdP's refusal (its most specific status code).
fn check_status(status: &Element) -> Result<(), SamlError> {
    only_children(
        status,
        &[(PROTOCOL_NS, "StatusCode"), (PROTOCOL_NS, "StatusMessage")],
        "the status holds an element the profile refuses",
    )?;
    let code = exactly_one(
        status,
        PROTOCOL_NS,
        "StatusCode",
        "the status must have one StatusCode",
    )?;
    let value = code.attr("Value").unwrap_or_default();
    if value == STATUS_SUCCESS {
        return Ok(());
    }
    let specific = code
        .children_named(PROTOCOL_NS, "StatusCode")
        .next()
        .and_then(|sub| sub.attr("Value"))
        .unwrap_or(value);
    let short: String = specific
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    Err(SamlError::Status(if short.is_empty() {
        "an error".to_owned()
    } else {
        short
    }))
}

/// The issuer is exactly the connection's IdP, as an entity.
fn check_issuer(issuer: &Element, entity_id: &str) -> Result<(), SamlError> {
    leaf(issuer, "the issuer holds elements")?;
    if issuer
        .attr("Format")
        .is_some_and(|format| format != NAMEID_ENTITY)
    {
        return Err(SamlError::Issuer);
    }
    if issuer.trimmed_text() == entity_id {
        Ok(())
    } else {
        Err(SamlError::Issuer)
    }
}

/// Issued at most [`MAX_RESPONSE_AGE_SECONDS`] ago and not in the future.
fn check_issued(issued: OffsetDateTime, now: OffsetDateTime) -> Result<(), SamlError> {
    let skew = Duration::seconds(CLOCK_SKEW_SECONDS);
    if issued > now + skew || issued + Duration::seconds(MAX_RESPONSE_AGE_SECONDS) + skew < now {
        Err(SamlError::IssueInstant)
    } else {
        Ok(())
    }
}

/// `InclusiveNamespaces` of exclusive canonicalization, nothing else.
fn check_c14n_children(element: &Element) -> Result<(), SamlError> {
    only_children(
        element,
        &[(EXC_C14N, "InclusiveNamespaces")],
        "canonicalization holds an element the profile refuses",
    )?;
    if element.children.len() > 1 || element.children.iter().any(|c| !c.children.is_empty()) {
        return Err(profile(
            "canonicalization holds an element the profile refuses",
        ));
    }
    Ok(())
}

/// One enveloped signature of `parent_id`, in the profile's algorithms.
#[allow(
    clippy::too_many_lines,
    reason = "the grammar of a signature in one place, in document order"
)]
fn check_signature(signature: &Element, parent_id: &str) -> Result<(), SamlError> {
    // No `Object`: a place to hide what a wrapping attack moves around.
    only_children(
        signature,
        &[
            (DSIG_NS, "SignedInfo"),
            (DSIG_NS, "SignatureValue"),
            (DSIG_NS, "KeyInfo"),
        ],
        "the signature holds an element the profile refuses",
    )?;
    let signed_info = exactly_one(signature, DSIG_NS, "SignedInfo", "one SignedInfo")?;
    leaf(
        exactly_one(signature, DSIG_NS, "SignatureValue", "one SignatureValue")?,
        "SignatureValue holds elements",
    )?;
    // The key is the connection's, never the document's; KeyInfo is
    // ignored, but may not ask anything to be fetched.
    if let Some(key_info) = at_most_one(signature, DSIG_NS, "KeyInfo", "one KeyInfo")?
        && key_info.descendants().iter().any(|element| {
            element.ns.as_deref() != Some(DSIG_NS) || element.name == "RetrievalMethod"
        })
    {
        return Err(profile("KeyInfo holds an element the profile refuses"));
    }
    only_children(
        signed_info,
        &[
            (DSIG_NS, "CanonicalizationMethod"),
            (DSIG_NS, "SignatureMethod"),
            (DSIG_NS, "Reference"),
        ],
        "SignedInfo holds an element the profile refuses",
    )?;
    let c14n = exactly_one(
        signed_info,
        DSIG_NS,
        "CanonicalizationMethod",
        "one CanonicalizationMethod",
    )?;
    if c14n.attr("Algorithm") != Some(EXC_C14N) {
        return Err(SamlError::Algorithm);
    }
    check_c14n_children(c14n)?;
    let method = exactly_one(
        signed_info,
        DSIG_NS,
        "SignatureMethod",
        "one SignatureMethod",
    )?;
    if !method
        .attr("Algorithm")
        .is_some_and(|algorithm| SIGNATURE_METHODS.contains(&algorithm))
        || !method.children.is_empty()
    {
        return Err(SamlError::Algorithm);
    }
    let reference = exactly_one(
        signed_info,
        DSIG_NS,
        "Reference",
        "a signature signs exactly one reference",
    )?;
    if reference.attr("URI") != Some(format!("#{parent_id}").as_str()) {
        return Err(profile("a signature signs its own element only"));
    }
    only_children(
        reference,
        &[
            (DSIG_NS, "Transforms"),
            (DSIG_NS, "DigestMethod"),
            (DSIG_NS, "DigestValue"),
        ],
        "the reference holds an element the profile refuses",
    )?;
    let transforms = exactly_one(reference, DSIG_NS, "Transforms", "one Transforms")?;
    only_children(
        transforms,
        &[(DSIG_NS, "Transform")],
        "Transforms holds an element the profile refuses",
    )?;
    let algorithms: Vec<Option<&str>> = transforms
        .children
        .iter()
        .map(|transform| transform.attr("Algorithm"))
        .collect();
    // Enveloped signature, then optionally exclusive canonicalization.
    // Never XPath, XPath Filter 2.0 or XSLT.
    match algorithms.as_slice() {
        [Some(ENVELOPED)] | [Some(ENVELOPED), Some(EXC_C14N)] => {}
        _ => return Err(SamlError::Algorithm),
    }
    for transform in &transforms.children {
        if transform.attr("Algorithm") == Some(EXC_C14N) {
            check_c14n_children(transform)?;
        } else {
            leaf(transform, "a transform holds elements")?;
        }
    }
    let digest = exactly_one(reference, DSIG_NS, "DigestMethod", "one DigestMethod")?;
    if !digest
        .attr("Algorithm")
        .is_some_and(|algorithm| DIGEST_METHODS.contains(&algorithm))
        || !digest.children.is_empty()
    {
        return Err(SamlError::Algorithm);
    }
    leaf(
        exactly_one(reference, DSIG_NS, "DigestValue", "one DigestValue")?,
        "DigestValue holds elements",
    )?;
    Ok(())
}

/// The assertion's grammar: what it may hold and how many of each. With
/// `signed`, it must carry its own signature (the document as received);
/// without, the signature may have been reduced away (the signed content).
/// Returns its `ID`.
#[allow(
    clippy::too_many_lines,
    reason = "the grammar of an assertion in one place, in document order"
)]
fn check_assertion(assertion: &Element, signed: bool) -> Result<&str, SamlError> {
    if assertion.attr("Version") != Some("2.0") {
        return Err(profile("the assertion must be SAML 2.0"));
    }
    let id = assertion
        .attr("ID")
        .filter(|id| is_saml_id(id))
        .ok_or_else(|| profile("the assertion needs an ID"))?;
    // No Advice (it may carry other assertions), no generic or
    // authorization statements.
    only_children(
        assertion,
        &[
            (ASSERTION_NS, "Issuer"),
            (DSIG_NS, "Signature"),
            (ASSERTION_NS, "Subject"),
            (ASSERTION_NS, "Conditions"),
            (ASSERTION_NS, "AuthnStatement"),
            (ASSERTION_NS, "AttributeStatement"),
        ],
        "the assertion holds an element the profile refuses",
    )?;
    exactly_one(
        assertion,
        ASSERTION_NS,
        "Issuer",
        "the assertion needs one issuer",
    )?;
    match at_most_one(
        assertion,
        DSIG_NS,
        "Signature",
        "the assertion has several signatures",
    )? {
        Some(signature) => check_signature(signature, id)?,
        None if signed => return Err(SamlError::UnsignedAssertion),
        None => {}
    }
    let subject = exactly_one(
        assertion,
        ASSERTION_NS,
        "Subject",
        "the assertion needs one subject",
    )?;
    only_children(
        subject,
        &[
            (ASSERTION_NS, "NameID"),
            (ASSERTION_NS, "SubjectConfirmation"),
        ],
        "the subject holds an element the profile refuses",
    )?;
    leaf(
        exactly_one(
            subject,
            ASSERTION_NS,
            "NameID",
            "the subject needs one NameID",
        )?,
        "NameID holds elements",
    )?;
    let confirmation = exactly_one(
        subject,
        ASSERTION_NS,
        "SubjectConfirmation",
        "the subject needs one confirmation",
    )?;
    only_children(
        confirmation,
        &[(ASSERTION_NS, "SubjectConfirmationData")],
        "the confirmation holds an element the profile refuses",
    )?;
    leaf(
        exactly_one(
            confirmation,
            ASSERTION_NS,
            "SubjectConfirmationData",
            "the confirmation needs its data",
        )?,
        "SubjectConfirmationData holds elements",
    )?;
    let conditions = exactly_one(
        assertion,
        ASSERTION_NS,
        "Conditions",
        "the assertion needs conditions",
    )?;
    only_children(
        conditions,
        &[
            (ASSERTION_NS, "AudienceRestriction"),
            (ASSERTION_NS, "OneTimeUse"),
            (ASSERTION_NS, "ProxyRestriction"),
        ],
        "the conditions hold an element the profile refuses",
    )?;
    if conditions
        .children_named(ASSERTION_NS, "AudienceRestriction")
        .next()
        .is_none()
    {
        return Err(SamlError::Audience);
    }
    for restriction in conditions.children_named(ASSERTION_NS, "AudienceRestriction") {
        only_children(
            restriction,
            &[(ASSERTION_NS, "Audience")],
            "an audience restriction holds an element the profile refuses",
        )?;
        for audience in &restriction.children {
            leaf(audience, "an audience holds elements")?;
        }
    }
    if let Some(one_time) = at_most_one(conditions, ASSERTION_NS, "OneTimeUse", "one OneTimeUse")? {
        leaf(one_time, "OneTimeUse holds elements")?;
    }
    if let Some(proxy) = at_most_one(
        conditions,
        ASSERTION_NS,
        "ProxyRestriction",
        "one ProxyRestriction",
    )? {
        only_children(
            proxy,
            &[(ASSERTION_NS, "Audience")],
            "ProxyRestriction holds an element the profile refuses",
        )?;
    }
    let mut authn_statements = 0usize;
    for statement in assertion.children_named(ASSERTION_NS, "AuthnStatement") {
        authn_statements += 1;
        only_children(
            statement,
            &[
                (ASSERTION_NS, "SubjectLocality"),
                (ASSERTION_NS, "AuthnContext"),
            ],
            "AuthnStatement holds an element the profile refuses",
        )?;
        if let Some(locality) = at_most_one(
            statement,
            ASSERTION_NS,
            "SubjectLocality",
            "one SubjectLocality",
        )? {
            leaf(locality, "SubjectLocality holds elements")?;
        }
        let context = exactly_one(statement, ASSERTION_NS, "AuthnContext", "one AuthnContext")?;
        // No AuthnContextDecl: free-form XML.
        only_children(
            context,
            &[
                (ASSERTION_NS, "AuthnContextClassRef"),
                (ASSERTION_NS, "AuthnContextDeclRef"),
                (ASSERTION_NS, "AuthenticatingAuthority"),
            ],
            "AuthnContext holds an element the profile refuses",
        )?;
        for child in &context.children {
            leaf(child, "AuthnContext's parts hold elements")?;
        }
    }
    if authn_statements == 0 {
        return Err(profile("the assertion needs an AuthnStatement"));
    }
    for statement in assertion.children_named(ASSERTION_NS, "AttributeStatement") {
        only_children(
            statement,
            &[(ASSERTION_NS, "Attribute")],
            "AttributeStatement holds an element the profile refuses",
        )?;
        for attribute in &statement.children {
            if attribute.attr("Name").is_none_or(str::is_empty) {
                return Err(profile("an attribute needs a Name"));
            }
            only_children(
                attribute,
                &[(ASSERTION_NS, "AttributeValue")],
                "an attribute holds an element the profile refuses",
            )?;
            for value in &attribute.children {
                leaf(value, "an attribute value holds elements")?;
            }
        }
    }
    Ok(id)
}

/// An instant attribute, if present: `Err` when present but not a UTC
/// `xs:dateTime`.
fn instant(element: &Element, name: &str) -> Result<Option<OffsetDateTime>, SamlError> {
    match element.attr(name) {
        None => Ok(None),
        Some(value) => parse_instant(value)
            .map(Some)
            .ok_or_else(|| profile("a time is not a UTC xs:dateTime")),
    }
}

/// A single-valued attribute among `names` (the first name that has one),
/// trimmed and bounded.
fn attribute_value(assertion: &Element, names: &[&str]) -> Option<String> {
    let attributes: Vec<&Element> = assertion
        .children_named(ASSERTION_NS, "AttributeStatement")
        .flat_map(|statement| statement.children_named(ASSERTION_NS, "Attribute"))
        .collect();
    names.iter().find_map(|name| {
        let values: Vec<&str> = attributes
            .iter()
            .filter(|attribute| attribute.attr("Name") == Some(name))
            .flat_map(|attribute| attribute.children_named(ASSERTION_NS, "AttributeValue"))
            .map(Element::trimmed_text)
            .filter(|value| !value.is_empty())
            .collect();
        match values.as_slice() {
            [value] if value.len() <= MAX_ATTRIBUTE_VALUE_BYTES => Some((*value).to_owned()),
            _ => None,
        }
    })
}

/// The signed assertion's content against the connection, the request and
/// now.
fn validate(assertion: &Element, expected: &Expected<'_>) -> Result<SamlIdentity, SamlError> {
    let now = expected.now;
    let skew = Duration::seconds(CLOCK_SKEW_SECONDS);
    let id = assertion.attr("ID").unwrap_or_default().to_owned();
    // The grammar was checked on this very element: each `exactly_one`
    // below finds its element.
    let issuer = exactly_one(assertion, ASSERTION_NS, "Issuer", "issuer")?;
    check_issuer(issuer, expected.idp.entity_id)?;
    let issue_instant = instant(assertion, "IssueInstant")?
        .ok_or_else(|| profile("the assertion needs an IssueInstant"))?;
    check_issued(issue_instant, now)?;

    let subject = exactly_one(assertion, ASSERTION_NS, "Subject", "subject")?;
    let name_id = exactly_one(subject, ASSERTION_NS, "NameID", "NameID")?;
    let subject_value = name_id.trimmed_text();
    let name_id_format = name_id.attr("Format").map(str::to_owned);
    if subject_value.is_empty()
        || subject_value.len() > MAX_NAME_ID_BYTES
        || subject_value.chars().any(char::is_control)
        || name_id_format.as_deref() == Some(NAMEID_TRANSIENT)
    {
        return Err(SamlError::Subject);
    }

    // The bearer confirmation binds the assertion to this ACS and request.
    let confirmation = exactly_one(subject, ASSERTION_NS, "SubjectConfirmation", "confirmation")?;
    if confirmation.attr("Method") != Some(BEARER) {
        return Err(profile("the confirmation must be bearer"));
    }
    let data = exactly_one(
        confirmation,
        ASSERTION_NS,
        "SubjectConfirmationData",
        "confirmation data",
    )?;
    if data.attr("Recipient") != Some(expected.sp.acs_url) {
        return Err(SamlError::Recipient);
    }
    if data.attr("InResponseTo") != Some(expected.request_id) {
        return Err(SamlError::InResponseTo);
    }
    let confirmation_until = instant(data, "NotOnOrAfter")?
        .ok_or_else(|| profile("the confirmation needs a NotOnOrAfter"))?;
    if now >= confirmation_until + skew {
        return Err(SamlError::Expired);
    }
    if instant(data, "NotBefore")?.is_some_and(|not_before| now + skew < not_before) {
        return Err(SamlError::NotYetValid);
    }

    let conditions = exactly_one(assertion, ASSERTION_NS, "Conditions", "conditions")?;
    if instant(conditions, "NotBefore")?.is_some_and(|not_before| now + skew < not_before) {
        return Err(SamlError::NotYetValid);
    }
    let conditions_until = instant(conditions, "NotOnOrAfter")?
        .ok_or_else(|| profile("the conditions need a NotOnOrAfter"))?;
    if now >= conditions_until + skew {
        return Err(SamlError::Expired);
    }
    // Every restriction names this connection, exactly.
    for restriction in conditions.children_named(ASSERTION_NS, "AudienceRestriction") {
        if !restriction
            .children_named(ASSERTION_NS, "Audience")
            .any(|audience| audience.trimmed_text() == expected.sp.entity_id)
        {
            return Err(SamlError::Audience);
        }
    }

    let email = attribute_value(assertion, &EMAIL_ATTRIBUTES).or_else(|| {
        (name_id_format.as_deref() == Some(NAMEID_EMAIL)).then(|| subject_value.to_owned())
    });
    let replay_until = confirmation_until
        .min(conditions_until)
        .min(issue_instant + Duration::seconds(MAX_RESPONSE_AGE_SECONDS))
        + skew;
    Ok(SamlIdentity {
        issuer: expected.idp.entity_id.to_owned(),
        subject: subject_value.to_owned(),
        name_id_format,
        email,
        name: attribute_value(assertion, &NAME_ATTRIBUTES),
        given_name: attribute_value(assertion, &GIVEN_NAME_ATTRIBUTES),
        family_name: attribute_value(assertion, &FAMILY_NAME_ATTRIBUTES),
        assertion_id: id,
        replay_until,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn decode_takes_wrapped_base64_and_refuses_the_rest() {
        let encoded = STANDARD.encode("<a/>");
        let wrapped = format!("{}\r\n{}", &encoded[..2], &encoded[2..]);
        assert_eq!(decode(&wrapped).unwrap(), "<a/>");
        assert_eq!(decode(""), Err(SamlError::Encoding));
        assert_eq!(decode("!!!"), Err(SamlError::Encoding));
        assert_eq!(
            decode(&STANDARD.encode([0xff, 0xfe])),
            Err(SamlError::Encoding)
        );
        assert_eq!(
            decode(&"A".repeat(MAX_ENCODED_RESPONSE_BYTES + 4)),
            Err(SamlError::Encoding)
        );
    }

    #[test]
    fn status_reports_the_most_specific_code() {
        let status = xml::parse(
            r#"<samlp:Status xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/></samlp:StatusCode></samlp:Status>"#,
        )
        .unwrap();
        assert_eq!(
            check_status(&status),
            Err(SamlError::Status("AuthnFailed".to_owned()))
        );
    }
}
