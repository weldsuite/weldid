//! A strict reader of small XML documents into a tree, for SAML responses
//! and metadata. Namespace-aware: every element and attribute is known by
//! its namespace URI and local name, never by its prefix.
//!
//! It refuses what a SAML document never needs and attacks use: a document
//! type declaration (entities, XXE), processing instructions, comments (the
//! comment-in-NameID truncation, CVE-2017-11427 and kin), CDATA sections,
//! entity references other than the five predefined ones and character
//! references, an unknown namespace prefix, a second root, and anything past
//! the limits below.

use std::borrow::Cow;

use quick_xml::NsReader;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;

/// The most bytes of a document.
pub(crate) const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
/// The deepest nesting of elements.
pub(crate) const MAX_DEPTH: usize = 24;
/// The most elements of a document.
pub(crate) const MAX_ELEMENTS: usize = 2_000;
/// The most attributes of one element (namespace declarations included).
pub(crate) const MAX_ATTRIBUTES: usize = 32;

/// Why a document was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XmlProblem {
    TooLarge,
    TooDeep,
    TooManyElements,
    TooManyAttributes,
    DocType,
    ProcessingInstruction,
    Comment,
    CData,
    Entity,
    UnknownPrefix,
    NotOneRoot,
    Malformed,
}

impl XmlProblem {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            XmlProblem::TooLarge => "document too large",
            XmlProblem::TooDeep => "nested too deep",
            XmlProblem::TooManyElements => "too many elements",
            XmlProblem::TooManyAttributes => "too many attributes",
            XmlProblem::DocType => "document type declaration",
            XmlProblem::ProcessingInstruction => "processing instruction",
            XmlProblem::Comment => "comment",
            XmlProblem::CData => "CDATA section",
            XmlProblem::Entity => "entity reference",
            XmlProblem::UnknownPrefix => "unknown namespace prefix",
            XmlProblem::NotOneRoot => "not exactly one root element",
            XmlProblem::Malformed => "malformed XML",
        }
    }
}

/// An attribute, by namespace and local name. Namespace declarations
/// (`xmlns`, `xmlns:*`) are not attributes here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attr {
    pub ns: Option<String>,
    pub name: String,
    pub value: String,
}

/// An element, by namespace and local name, with its attributes, child
/// elements and the text directly inside it (all its text nodes joined).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Element {
    pub ns: Option<String>,
    pub name: String,
    pub attrs: Vec<Attr>,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    /// Whether this is `{ns}name`.
    pub(crate) fn is(&self, ns: &str, name: &str) -> bool {
        self.ns.as_deref() == Some(ns) && self.name == name
    }

    /// The attribute without a namespace called `name` (SAML's own
    /// attributes are unqualified).
    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|attr| attr.ns.is_none() && attr.name == name)
            .map(|attr| attr.value.as_str())
    }

    /// The children that are `{ns}name`.
    pub(crate) fn children_named<'a>(
        &'a self,
        ns: &str,
        name: &str,
    ) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |child| child.is(ns, name))
    }

    /// The only child `{ns}name`; `Err` when there are several, `Ok(None)`
    /// when there is none.
    pub(crate) fn single_child(&self, ns: &str, name: &str) -> Result<Option<&Element>, ()> {
        let mut found = self.children_named(ns, name);
        match (found.next(), found.next()) {
            (first, None) => Ok(first),
            _ => Err(()),
        }
    }

    /// Every element of the subtree, this one first (depth first).
    pub(crate) fn descendants(&self) -> Vec<&Element> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(element) = stack.pop() {
            out.push(element);
            for child in element.children.iter().rev() {
                stack.push(child);
            }
        }
        out
    }

    /// The text, without surrounding whitespace.
    pub(crate) fn trimmed_text(&self) -> &str {
        self.text.trim()
    }
}

fn utf8(bytes: &[u8]) -> Result<&str, XmlProblem> {
    std::str::from_utf8(bytes).map_err(|_| XmlProblem::Malformed)
}

fn namespace(result: &ResolveResult<'_>) -> Result<Option<String>, XmlProblem> {
    match result {
        ResolveResult::Unbound => Ok(None),
        ResolveResult::Bound(ns) => Ok(Some(utf8(ns.as_ref())?.to_owned())),
        ResolveResult::Unknown(_) => Err(XmlProblem::UnknownPrefix),
    }
}

fn element(
    reader: &NsReader<&[u8]>,
    ns: Option<String>,
    start: &BytesStart<'_>,
) -> Result<Element, XmlProblem> {
    let mut attrs = Vec::new();
    let mut count = 0usize;
    for attr in start.attributes() {
        // Duplicates and malformed attributes are errors here.
        let attr = attr.map_err(|_| XmlProblem::Malformed)?;
        count += 1;
        if count > MAX_ATTRIBUTES {
            return Err(XmlProblem::TooManyAttributes);
        }
        // Not well-formed XML (`AttValue` has no `<`), but quick-xml reads
        // on where libxml2's recovery ends the start tag and parses the rest
        // of the value as markup: the two would read different documents.
        if attr.value.contains(&b'<') {
            return Err(XmlProblem::Malformed);
        }
        if attr.key.as_namespace_binding().is_some() {
            continue;
        }
        let (attr_ns, local) = reader.resolver().resolve_attribute(attr.key);
        let value = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|_| XmlProblem::Entity)?;
        attrs.push(Attr {
            ns: namespace(&attr_ns)?,
            name: utf8(local.as_ref())?.to_owned(),
            value: value.into_owned(),
        });
    }
    Ok(Element {
        ns,
        name: utf8(start.local_name().as_ref())?.to_owned(),
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

/// Reads `xml` into its root element, or says why not.
pub(crate) fn parse(xml: &str) -> Result<Element, XmlProblem> {
    if xml.len() > MAX_DOCUMENT_BYTES {
        return Err(XmlProblem::TooLarge);
    }
    let mut reader = NsReader::from_str(xml);
    let config = reader.config_mut();
    config.check_end_names = true;
    config.check_comments = true;
    config.expand_empty_elements = false;
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut elements = 0usize;
    let mut seen_decl = false;
    loop {
        let (ns, event) = reader
            .read_resolved_event()
            .map_err(|_| XmlProblem::Malformed)?;
        // Owned now, so the reader is free again.
        let ns = namespace(&ns)?;
        match event {
            Event::Decl(decl) => {
                // Only as the very first thing, once, in the grammar's own
                // form and in UTF-8.
                if seen_decl || root.is_some() || !stack.is_empty() || !strict_declaration(&decl) {
                    return Err(XmlProblem::Malformed);
                }
                seen_decl = true;
            }
            Event::Start(_) | Event::Empty(_) if root.is_some() => {
                return Err(XmlProblem::NotOneRoot);
            }
            Event::Start(start) => {
                elements += 1;
                if elements > MAX_ELEMENTS {
                    return Err(XmlProblem::TooManyElements);
                }
                if stack.len() >= MAX_DEPTH {
                    return Err(XmlProblem::TooDeep);
                }
                stack.push(element(&reader, ns, &start)?);
            }
            Event::Empty(start) => {
                elements += 1;
                if elements > MAX_ELEMENTS {
                    return Err(XmlProblem::TooManyElements);
                }
                if stack.len() >= MAX_DEPTH {
                    return Err(XmlProblem::TooDeep);
                }
                let done = element(&reader, ns, &start)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => root = Some(done),
                }
            }
            Event::End(_) => {
                let done = stack.pop().ok_or(XmlProblem::Malformed)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => root = Some(done),
                }
            }
            Event::Text(text) => {
                let text = text.decode().map_err(|_| XmlProblem::Malformed)?;
                push_text(&mut stack, &text)?;
            }
            Event::GeneralRef(reference) => {
                let resolved: Cow<'_, str> = if reference.is_char_ref() {
                    match reference.resolve_char_ref() {
                        Ok(Some(c)) => Cow::Owned(c.to_string()),
                        _ => return Err(XmlProblem::Entity),
                    }
                } else {
                    let name = reference.decode().map_err(|_| XmlProblem::Entity)?;
                    Cow::Borrowed(resolve_predefined_entity(&name).ok_or(XmlProblem::Entity)?)
                };
                if stack.is_empty() {
                    return Err(XmlProblem::Malformed);
                }
                push_text(&mut stack, &resolved)?;
            }
            Event::DocType(_) => return Err(XmlProblem::DocType),
            Event::PI(_) => return Err(XmlProblem::ProcessingInstruction),
            Event::Comment(_) => return Err(XmlProblem::Comment),
            Event::CData(_) => return Err(XmlProblem::CData),
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(XmlProblem::Malformed);
    }
    root.ok_or(XmlProblem::NotOneRoot)
}

/// Whether a declaration's content (`xml version="1.0" …`, between `<?` and
/// `?>`) is the XML grammar's `XMLDecl` and nothing more: `version` "1.0",
/// then optionally `encoding` (UTF-8 only) and `standalone`, in that order,
/// each once, separated by whitespace.
///
/// Strict because quick-xml ends a declaration at the first `?>`, while
/// libxml2 (which samael and xmlsec use) also ends it at a bare `>` and
/// reads what follows as the document. `<?xml version="1.0"><r>…</r>?>` is
/// a declaration to one parser and a root element to the other.
fn strict_declaration(content: &[u8]) -> bool {
    const WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let Ok(content) = std::str::from_utf8(content) else {
        return false;
    };
    let Some(mut rest) = content.strip_prefix("xml") else {
        return false;
    };
    let mut allowed: &[&str] = &["version", "encoding", "standalone"];
    let mut has_version = false;
    loop {
        let trimmed = rest.trim_start_matches(WHITESPACE);
        if trimmed.is_empty() {
            return has_version;
        }
        // Every pseudo-attribute follows whitespace.
        if trimmed.len() == rest.len() {
            return false;
        }
        let Some((name, after)) = trimmed.split_once('=') else {
            return false;
        };
        let name = name.trim_end_matches(WHITESPACE);
        let Some(position) = allowed.iter().position(|known| *known == name) else {
            return false;
        };
        allowed = &allowed[position + 1..];
        let after = after.trim_start_matches(WHITESPACE);
        let quote = match after.chars().next() {
            Some(quote @ ('"' | '\'')) => quote,
            _ => return false,
        };
        let Some((value, tail)) = after[1..].split_once(quote) else {
            return false;
        };
        let valid = match name {
            "version" => {
                has_version = true;
                value == "1.0"
            }
            "encoding" => value.eq_ignore_ascii_case("utf-8"),
            _ => value == "yes" || value == "no",
        };
        if !valid {
            return false;
        }
        rest = tail;
    }
}

/// Text inside the current element; outside the root, only whitespace.
fn push_text(stack: &mut [Element], text: &str) -> Result<(), XmlProblem> {
    match stack.last_mut() {
        Some(current) => {
            current.text.push_str(text);
            Ok(())
        }
        None if text.trim().is_empty() => Ok(()),
        None => Err(XmlProblem::Malformed),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_namespaces_by_uri_not_prefix() {
        let root = parse(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <a:Root xmlns:a="urn:x" xmlns="urn:y" ID="1"><Child b="2">t&amp;u&#65;</Child><a:Empty/></a:Root>"#,
        )
        .unwrap();
        assert!(root.is("urn:x", "Root"));
        assert_eq!(root.attr("ID"), Some("1"));
        assert!(root.children[0].is("urn:y", "Child"));
        assert_eq!(root.children[0].text, "t&uA");
        assert!(root.children[1].is("urn:x", "Empty"));
        assert_eq!(
            root.attrs.len(),
            1,
            "namespace declarations are not attributes"
        );
    }

    #[test]
    fn refuses_what_saml_never_needs() {
        let cases = [
            (
                r#"<!DOCTYPE r [<!ENTITY x "y">]><r>&x;</r>"#,
                XmlProblem::DocType,
            ),
            ("<r><!-- c --></r>", XmlProblem::Comment),
            ("<r>a<!---->b</r>", XmlProblem::Comment),
            ("<r><![CDATA[x]]></r>", XmlProblem::CData),
            (
                r#"<?xml-stylesheet href="x"?><r/>"#,
                XmlProblem::ProcessingInstruction,
            ),
            ("<r><?pi x?></r>", XmlProblem::ProcessingInstruction),
            ("<r>&ext;</r>", XmlProblem::Entity),
            ("<p:r/>", XmlProblem::UnknownPrefix),
            ("<r/><r/>", XmlProblem::NotOneRoot),
            ("", XmlProblem::NotOneRoot),
            ("<r><a></r>", XmlProblem::Malformed),
            ("<r a='1' a='2'/>", XmlProblem::Malformed),
            ("text<r/>", XmlProblem::Malformed),
        ];
        for (xml, problem) in cases {
            assert_eq!(parse(xml), Err(problem), "{xml}");
        }
    }

    #[test]
    fn takes_only_the_grammars_own_declaration() {
        for good in [
            r#"<?xml version="1.0"?><r/>"#,
            r#"<?xml version="1.0" encoding="UTF-8"?><r/>"#,
            r#"<?xml version='1.0' encoding='utf-8' standalone='yes'?><r/>"#,
            "<?xml version = \"1.0\"\n standalone=\"no\" ?><r/>",
        ] {
            assert!(parse(good).is_ok(), "{good}");
        }
        for bad in [
            // libxml2 ends the declaration at the bare `>` and reads `<r>`
            // as the document; quick-xml reads the Response after `?>`.
            r#"<?xml version="1.0"><r><x/></r>?><Response/>"#,
            r#"<?xml version="1.0" <r/>?><r/>"#,
            r#"<?xml version="1.1"?><r/>"#,
            r#"<?xml encoding="UTF-8"?><r/>"#,
            r#"<?xml encoding="UTF-8" version="1.0"?><r/>"#,
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><r/>"#,
            r#"<?xml version="1.0" version="1.0"?><r/>"#,
            r#"<?xml version="1.0" standalone="maybe"?><r/>"#,
            r#"<?xml version="1.0" other="x"?><r/>"#,
            r#"<?xml version="1.0"encoding="UTF-8"?><r/>"#,
            r#"<?xml version=1.0?><r/>"#,
            r#"<?xml version="1.0?><r/>"#,
            "<?xml?><r/>",
        ] {
            assert_eq!(parse(bad), Err(XmlProblem::Malformed), "{bad}");
        }
    }

    #[test]
    fn refuses_a_less_than_sign_in_an_attribute_value() {
        // libxml2's recovery ends the start tag at the `<` and parses the
        // rest of the value as markup.
        for bad in [
            r#"<r a="x<y"/>"#,
            r#"<r a='<s:Signature xmlns:s="urn:x"/>'><c/></r>"#,
        ] {
            assert_eq!(parse(bad), Err(XmlProblem::Malformed), "{bad}");
        }
        assert!(parse(r#"<r a="x&lt;y &gt; z"/>"#).is_ok());
    }

    #[test]
    fn refuses_documents_past_the_limits() {
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 1),
            "</a>".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(parse(&deep), Err(XmlProblem::TooDeep));
        let wide = format!("<r>{}</r>", "<a/>".repeat(MAX_ELEMENTS));
        assert_eq!(parse(&wide), Err(XmlProblem::TooManyElements));
        let large = format!("<r>{}</r>", "x".repeat(MAX_DOCUMENT_BYTES));
        assert_eq!(parse(&large), Err(XmlProblem::TooLarge));
        let attrs: String = (0..=MAX_ATTRIBUTES)
            .map(|i| format!(" a{i}='1'"))
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(
            parse(&format!("<r{attrs}/>")),
            Err(XmlProblem::TooManyAttributes)
        );
    }
}
