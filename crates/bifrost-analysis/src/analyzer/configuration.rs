//! Maintained-parser ingestion for authored configuration documents.

use brokk_bifrost_core::analyzer::configuration::{
    ConfigurationCompleteness, ConfigurationDocumentFacts, ConfigurationFact, ConfigurationFactId,
    ConfigurationFeatureSemantics, ConfigurationFeatureState, ConfigurationFormat,
    ConfigurationKey, ConfigurationMemberRole, ConfigurationModelError, ConfigurationNodeKind,
    ConfigurationPathClassification, ConfigurationRecovery, ConfigurationRecoveryReason,
    ConfigurationRoute, ConfigurationRouteSegment, ConfigurationRouteSelector,
    ConfigurationScalarKind, ConfigurationSourceRange, JsonDialect, classify_configuration_path,
    classify_json_dialect,
};
use quick_xml::Reader;
use quick_xml::events::{BytesRef, BytesStart, Event};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use toml_edit::{Array, ArrayOfTables, ImDocument, Item, Key, TableLike, Value};
use tree_sitter::{Language, Node, Parser, Tree};

// Version 3: brokk-tree-sitter-json accepts positive exponent signs and emits
// recoverable syntax for whitespace outside RFC 8259's four-character set.
// Version 4: a parser-inserted missing value is refused instead of being
// published as an authored scalar.
const JSON_ADAPTER_SCHEMA_VERSION: u32 = 4;
const PROPERTIES_ADAPTER_SCHEMA_VERSION: u32 = 1;
const TOML_ADAPTER_SCHEMA_VERSION: u32 = 1;
const XML_ADAPTER_SCHEMA_VERSION: u32 = 3;
const YAML_ADAPTER_SCHEMA_VERSION: u32 = 1;
const HOCON_ADAPTER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigurationIngestionOutcome {
    /// Boxed because a fact arena with six capability axes is several times
    /// the size of the other outcomes; the query layer moves it into an `Arc`
    /// once per document.
    Facts(Box<ConfigurationDocumentFacts>),
    /// `format` names a registered format that has no adapter yet; `None`
    /// means the path is not a registered configuration document at all.
    Unsupported {
        format: Option<ConfigurationFormat>,
    },
    Incomplete {
        reason: ConfigurationIngestionError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigurationIngestionError {
    InvalidUtf8,
    ParserUnavailable(String),
    InvalidFactModel(String),
}

impl fmt::Display for ConfigurationIngestionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => formatter.write_str("configuration document is not valid UTF-8"),
            Self::ParserUnavailable(message) | Self::InvalidFactModel(message) => {
                formatter.write_str(message)
            }
        }
    }
}

pub fn ingest_configuration_document(path: &Path, bytes: &[u8]) -> ConfigurationIngestionOutcome {
    let format = match classify_configuration_path(path) {
        ConfigurationPathClassification::Supported(format) => format,
        ConfigurationPathClassification::Unsupported => {
            return ConfigurationIngestionOutcome::Unsupported { format: None };
        }
    };
    let Ok(source) = std::str::from_utf8(bytes) else {
        return ConfigurationIngestionOutcome::Incomplete {
            reason: ConfigurationIngestionError::InvalidUtf8,
        };
    };
    let result = match format {
        ConfigurationFormat::Json => ingest_json(source, classify_json_dialect(path)),
        ConfigurationFormat::Properties => ingest_properties(source),
        ConfigurationFormat::Toml => ingest_toml(source),
        ConfigurationFormat::Xml => ingest_xml(source),
        ConfigurationFormat::Yaml => ingest_yaml(source),
        ConfigurationFormat::Hocon => ingest_hocon(source),
    };
    match result {
        Ok(facts) => ConfigurationIngestionOutcome::Facts(Box::new(facts)),
        Err(error) => ConfigurationIngestionOutcome::Incomplete { reason: error },
    }
}

/// One step of a member or element route in a configuration document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DocumentRouteStep {
    Key(String),
    Index(usize),
}

/// Exact spans of every object member and sequence element of one clean
/// configuration document, keyed by route. A dependency producer reads values
/// with a maintained decoder and cites each one through these spans; the map
/// lives no longer than the one document it describes.
#[derive(Debug, Clone, Default)]
pub struct DocumentSpans(
    std::collections::BTreeMap<Vec<DocumentRouteStep>, ConfigurationSourceRange>,
);

impl DocumentSpans {
    /// Spans of `facts`. A repeated key is an error, because a decoder keeps
    /// the last value while the span would cite another member.
    pub fn from_facts(facts: &ConfigurationDocumentFacts) -> Result<Self, String> {
        let mut spans = std::collections::BTreeMap::new();
        for fact in facts.facts() {
            let segments = fact.route().segments();
            let member = matches!(fact.kind(), ConfigurationNodeKind::Member { .. });
            let element = segments.last().is_some_and(|segment| {
                matches!(segment.selector(), ConfigurationRouteSelector::Index(_))
            });
            if !member && !element {
                continue;
            }
            let route = segments
                .iter()
                .map(|segment| match segment.selector() {
                    ConfigurationRouteSelector::Key { occurrence, .. } if *occurrence > 1 => {
                        Err("duplicate mapping key".to_owned())
                    }
                    ConfigurationRouteSelector::Key { name, .. } => {
                        Ok(DocumentRouteStep::Key(name.clone()))
                    }
                    ConfigurationRouteSelector::Index(index) => {
                        Ok(DocumentRouteStep::Index(*index))
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            spans.insert(route, fact.evidence());
        }
        Ok(Self(spans))
    }

    pub fn get(&self, route: &[DocumentRouteStep]) -> Option<ConfigurationSourceRange> {
        self.0.get(route).copied()
    }

    /// The span of the member reached through object keys alone.
    pub fn member(&self, keys: &[&str]) -> Option<ConfigurationSourceRange> {
        self.get(
            &keys
                .iter()
                .map(|key| DocumentRouteStep::Key((*key).to_owned()))
                .collect::<Vec<_>>(),
        )
    }
}

/// Decode one JSON document with `serde_json` for its values and with the
/// configuration ingester for exact member and element spans. `path` selects
/// the parser, so a JSON file without a `.json` name passes a `.json` path.
pub fn decode_json_document(
    path: &Path,
    text: &str,
) -> Result<(serde_json::Value, DocumentSpans), String> {
    let facts = match ingest_configuration_document(path, text.as_bytes()) {
        ConfigurationIngestionOutcome::Facts(facts) if facts.completeness().is_complete() => facts,
        outcome => {
            return Err(format!(
                "JSON parser did not establish clean input: {outcome:?}"
            ));
        }
    };
    let spans = DocumentSpans::from_facts(&facts)?;
    let value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    Ok((value, spans))
}

/// Cache compatibility identity for the TOML adapter and its pinned parser.
pub fn toml_configuration_adapter_epoch() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost-configuration-toml-adapter\n");
    hasher.update(TOML_ADAPTER_SCHEMA_VERSION.to_le_bytes());
    hasher.update(b"toml_edit-0.22.27");
    crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
}

pub fn xml_configuration_adapter_epoch() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost-configuration-xml-adapter\n");
    hasher.update(XML_ADAPTER_SCHEMA_VERSION.to_le_bytes());
    hasher.update(b"quick-xml-0.40.1");
    crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
}

fn raw_scalar_value<'a>(
    document: &ConfigurationDocumentFacts,
    source: &'a str,
    fact_id: ConfigurationFactId,
    format: ConfigurationFormat,
) -> Option<&'a str> {
    if document.format() != format {
        return None;
    }
    let fact = document.fact(fact_id)?;
    let ConfigurationNodeKind::Scalar { .. } = fact.kind() else {
        return None;
    };
    let range = fact.evidence();
    source.get(range.start_byte()..range.end_byte())
}

/// Decode the scalar selected by one XML fact without retaining decoded text
/// in the persistent fact arena. Attribute ranges contain the authored value;
/// element-text ranges contain the authored text between tags. The caller
/// supplies the document source that owns the range, so this remains bounded
/// by the query's existing configuration-document budget.
pub fn decoded_xml_scalar_value(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> Option<String> {
    if document.format() != ConfigurationFormat::Xml {
        return None;
    }
    let fact = document.fact(fact_id)?;
    let ConfigurationNodeKind::Scalar { .. } = fact.kind() else {
        return None;
    };
    let range = fact.evidence();
    let raw = source.get(range.start_byte()..range.end_byte())?;
    let is_element_text = fact
        .parent()
        .and_then(|parent| document.fact(parent))
        .is_some_and(|parent| {
            matches!(
                parent.kind(),
                ConfigurationNodeKind::Section {
                    header: Some(header),
                    ..
                } if *header == fact_id
            )
        });
    if is_element_text {
        decode_xml_element_text(raw).map(|(text, _)| text)
    } else {
        // The fact already selected an attribute value. Delegate XML 1.0
        // sections 2.11 and 3.3.3 to the maintained reader: normalize literal
        // whitespace before expanding references, preserving referenced tabs.
        let attribute = quick_xml::events::attributes::Attribute {
            key: quick_xml::name::QName(b""),
            value: std::borrow::Cow::Borrowed(raw.as_bytes()),
        };
        Some(
            attribute
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()?
                .into_owned(),
        )
    }
}

/// Decode one element-text evidence span as an XML content fragment and
/// return the text with the number of bytes the reader consumed. The reader
/// sees only `fragment`, so the work of one lookup is bounded by the scalar's
/// own length and never by the size of the document that contains it.
fn decode_xml_element_text(fragment: &str) -> Option<(String, usize)> {
    let mut reader = Reader::from_str(fragment);
    let mut decoded = String::new();
    loop {
        match reader.read_event().ok()? {
            // XML 1.0 normalizes CRLF and a lone CR to LF in the document
            // before parsing, CDATA included; a character reference to CR is
            // not part of that input text and keeps its CR.
            Event::Text(text) => decoded.push_str(&normalize_xml_line_ends(&text.decode().ok()?)),
            Event::CData(cdata) => {
                decoded.push_str(&normalize_xml_line_ends(&cdata.decode().ok()?));
            }
            Event::GeneralRef(reference) => decoded.push_str(&xml_reference_text(&reference)?),
            Event::Eof => break,
            _ => {}
        }
    }
    Some((
        decoded.trim().to_owned(),
        usize::try_from(reader.buffer_position()).expect("a fragment offset fits in usize"),
    ))
}

fn normalize_xml_line_ends(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Expand one XML reference: a character reference to a legal XML 1.0
/// character, or one of the five predefined entities. Any other reference
/// names a DTD entity this adapter does not resolve, and an illegal code
/// point is not content, so both answer `None`.
fn xml_reference_text(reference: &BytesRef<'_>) -> Option<String> {
    if reference.is_char_ref() {
        let character = reference.resolve_char_ref().ok().flatten()?;
        return matches!(
            character,
            '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
        )
        .then(|| character.to_string());
    }
    quick_xml::escape::resolve_predefined_entity(&reference.decode().ok()?).map(str::to_owned)
}

/// Decode one authored Java-properties scalar after the maintained grammar has
/// selected its value node. The grammar owns key/value boundaries; this
/// helper only interprets the selected value's format escapes.
pub fn decoded_properties_scalar_value(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> Option<String> {
    let raw = raw_scalar_value(document, source, fact_id, ConfigurationFormat::Properties)?;
    Some(decode_properties_value(raw))
}

/// Decode a JSON string scalar after the maintained grammar has selected its
/// value node. The grammar owns token boundaries; serde_json only interprets
/// the authored JSON string escapes in that already-selected range.
pub fn decoded_json_scalar_value(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> Option<String> {
    let raw = raw_scalar_value(document, source, fact_id, ConfigurationFormat::Json)?;
    if matches!(
        document.fact(fact_id)?.kind(),
        ConfigurationNodeKind::Scalar {
            scalar_kind: ConfigurationScalarKind::Integer | ConfigurationScalarKind::Decimal
        }
    ) {
        return Some(raw.to_owned());
    }
    let value = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    Some(match value {
        serde_json::Value::String(text) => text,
        serde_json::Value::Bool(_) | serde_json::Value::Number(_) | serde_json::Value::Null => {
            raw.to_owned()
        }
        _ => return None,
    })
}

/// Interpret only the TOML token already selected by the configuration fact.
pub fn decoded_toml_scalar_value(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> Option<String> {
    let raw = raw_scalar_value(document, source, fact_id, ConfigurationFormat::Toml)?;
    let value = raw.parse::<toml_edit::Value>().ok()?;
    match value {
        toml_edit::Value::String(text) => Some(text.value().to_owned()),
        toml_edit::Value::Boolean(_)
        | toml_edit::Value::Integer(_)
        | toml_edit::Value::Float(_)
        | toml_edit::Value::Datetime(_) => Some(raw.to_owned()),
        _ => None,
    }
}

/// An exact base-ten configuration number.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigurationNumber {
    negative: bool,
    digits: String,
    exponent: i64,
}

/// How the configuration number grammar reads a token: an optional sign,
/// decimal digits with an optional fraction, and an optional exponent.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigurationNumberToken {
    Number(ConfigurationNumber),
    /// A decimal whose exponent does not fit an `i64`. It denotes a number
    /// the comparison cannot represent, so an answer that needs it is
    /// incomplete.
    OutOfRange,
    /// Not a decimal number.
    NotDecimal,
}

impl ConfigurationNumber {
    /// Read a decimal value selected by the format grammar, or a query bound.
    pub fn parse(text: &str) -> Option<Self> {
        match Self::read(text) {
            ConfigurationNumberToken::Number(number) => Some(number),
            ConfigurationNumberToken::OutOfRange | ConfigurationNumberToken::NotDecimal => None,
        }
    }

    /// [`Self::parse`], telling an out-of-range decimal from a non-number.
    /// Nothing expands an exponent (comparison works on digit counts), so
    /// any exponent that fits an `i64` is read exactly.
    pub fn read(text: &str) -> ConfigurationNumberToken {
        let (negative, text) = if let Some(rest) = text.strip_prefix('-') {
            (true, rest)
        } else {
            (false, text.strip_prefix('+').unwrap_or(text))
        };
        let (mantissa, exponent) = match text.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, Some(exponent)),
            None => (text, None),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        if whole.is_empty() && fraction.is_empty() {
            return ConfigurationNumberToken::NotDecimal;
        }
        if !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
        {
            return ConfigurationNumberToken::NotDecimal;
        }
        let exponent = match exponent {
            None => 0,
            Some(exponent) => {
                let unsigned = exponent.strip_prefix(['-', '+']).unwrap_or(exponent);
                if unsigned.is_empty() || !unsigned.bytes().all(|b| b.is_ascii_digit()) {
                    return ConfigurationNumberToken::NotDecimal;
                }
                let Ok(exponent) = exponent.parse::<i64>() else {
                    return ConfigurationNumberToken::OutOfRange;
                };
                exponent
            }
        };
        let digits = format!("{whole}{fraction}");
        let digits = digits.trim_start_matches('0');
        if digits.is_empty() {
            return ConfigurationNumberToken::Number(Self {
                negative: false,
                digits: "0".into(),
                exponent: 0,
            });
        }
        let normalized = digits.trim_end_matches('0');
        let exponent = i64::try_from(fraction.len())
            .ok()
            .and_then(|fraction| exponent.checked_sub(fraction))
            .and_then(|exponent| {
                i64::try_from(digits.len() - normalized.len())
                    .ok()
                    .and_then(|trailing| exponent.checked_add(trailing))
            });
        let Some(exponent) = exponent else {
            return ConfigurationNumberToken::OutOfRange;
        };
        ConfigurationNumberToken::Number(Self {
            negative,
            exponent,
            digits: normalized.into(),
        })
    }

    /// Compare normalized magnitudes without expanding powers of ten.
    pub fn compare(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        if self.negative != other.negative {
            return other.negative.cmp(&self.negative);
        }
        let magnitude = if self.digits == "0" || other.digits == "0" {
            (self.digits != "0").cmp(&(other.digits != "0"))
        } else {
            let left = self.digits.len() as i128 + i128::from(self.exponent);
            let right = other.digits.len() as i128 + i128::from(other.exponent);
            left.cmp(&right).then_with(|| {
                let width = self.digits.len().max(other.digits.len());
                self.digits
                    .bytes()
                    .chain(std::iter::repeat(b'0'))
                    .take(width)
                    .cmp(
                        other
                            .digits
                            .bytes()
                            .chain(std::iter::repeat(b'0'))
                            .take(width),
                    )
            })
        };
        if self.negative && magnitude != Ordering::Equal {
            magnitude.reverse()
        } else {
            magnitude
        }
    }
}

/// The number the format's own parser reports for one scalar: TOML integers
/// (hexadecimal, octal, binary and underscore spellings included) and
/// floats, JSON and HOCON numbers, and YAML numbers. A scalar the parser
/// reads as a string, boolean, null, date or time has none, and so do XML
/// and properties scalars, which are text. `NotDecimal` means the format reads
/// no number here; the caller may still read a decimal spelling in the
/// decoded text.
pub fn parsed_scalar_number(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> ConfigurationNumberToken {
    use ConfigurationNumberToken::NotDecimal;
    let format = document.format();
    let Some(raw) = (match format {
        ConfigurationFormat::Json
        | ConfigurationFormat::Yaml
        | ConfigurationFormat::Toml
        | ConfigurationFormat::Hocon => raw_scalar_value(document, source, fact_id, format),
        ConfigurationFormat::Xml | ConfigurationFormat::Properties => None,
    }) else {
        return NotDecimal;
    };
    match format {
        ConfigurationFormat::Json => ConfigurationNumber::read(raw),
        ConfigurationFormat::Yaml => {
            let number = match serde_saphyr::from_str::<serde_json::Value>(raw) {
                Ok(value) => match tagged_yaml_scalar(raw) {
                    TaggedYamlScalar::NoScalar => exact_yaml_number(raw, &value),
                    TaggedYamlScalar::Untagged(token) | TaggedYamlScalar::OtherTag(token) => {
                        exact_yaml_number(&token, &value)
                    }
                    TaggedYamlScalar::Core(token, value) => exact_yaml_number(&token, &value),
                    TaggedYamlScalar::Invalid => NotDecimal,
                },
                // A number `serde_saphyr` cannot represent (`1e5000`) is read
                // from its decoded text by the caller.
                Err(_) => match tagged_yaml_scalar(raw) {
                    TaggedYamlScalar::Core(token, value) => exact_yaml_number(&token, &value),
                    TaggedYamlScalar::NoScalar
                    | TaggedYamlScalar::Untagged(_)
                    | TaggedYamlScalar::OtherTag(_)
                    | TaggedYamlScalar::Invalid => NotDecimal,
                },
            };
            // An infinity or NaN is a number no comparison here represents.
            if number == NotDecimal && yaml_scalar_is_non_finite_float(raw) {
                ConfigurationNumberToken::OutOfRange
            } else {
                number
            }
        }
        ConfigurationFormat::Toml => match raw.parse::<toml_edit::Value>() {
            Ok(toml_edit::Value::Integer(integer)) => {
                ConfigurationNumber::read(&integer.value().to_string())
            }
            // `inf` and `nan` are numbers no exact comparison represents.
            Ok(toml_edit::Value::Float(float)) if !float.value().is_finite() => {
                ConfigurationNumberToken::OutOfRange
            }
            // The TOML parser accepted this float token; its underscores
            // separate digits.
            Ok(toml_edit::Value::Float(_)) => ConfigurationNumber::read(&raw.replace('_', "")),
            _ => NotDecimal,
        },
        // The HOCON grammar reads a number token only when the whole scalar
        // is one JSON number; a concatenation such as `10 s` is a string.
        ConfigurationFormat::Hocon => match document.fact(fact_id).map(ConfigurationFact::kind) {
            Some(ConfigurationNodeKind::Scalar {
                scalar_kind: ConfigurationScalarKind::Integer | ConfigurationScalarKind::Decimal,
            }) => ConfigurationNumber::read(raw),
            _ => NotDecimal,
        },
        ConfigurationFormat::Xml | ConfigurationFormat::Properties => {
            unreachable!("XML and properties scalars have no format number")
        }
    }
}

/// Preserve decimal token precision; non-decimal YAML integers use the
/// format parser's integer conversion.
fn exact_yaml_number(token: &str, value: &serde_json::Value) -> ConfigurationNumberToken {
    let serde_json::Value::Number(number) = value else {
        return ConfigurationNumberToken::NotDecimal;
    };
    match ConfigurationNumber::read(token.trim()) {
        ConfigurationNumberToken::NotDecimal if !number.is_f64() => {
            ConfigurationNumber::read(&number.to_string())
        }
        read => read,
    }
}

/// Decode a YAML string scalar after the maintained grammar has selected its
/// value node. This deliberately delegates quoting, escapes, and folded
/// scalar handling to the maintained YAML decoder; no source-text parser is
/// layered over the tree-sitter fact.
pub fn decoded_yaml_scalar_value(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> Option<String> {
    let raw = raw_scalar_value(document, source, fact_id, ConfigurationFormat::Yaml)?;
    if let Ok(text) = serde_saphyr::from_str::<String>(raw) {
        return Some(text);
    }
    // A null, boolean or number that the string decoder rejects (`null`,
    // `~`, an empty value, or a scalar with a core-schema tag) is still a
    // known scalar, so its decoded text is its own token, without the anchor
    // or tag the fact's evidence can include (`&a null` decodes to `null`).
    // Only a scalar the YAML decoder itself rejects stays undecodable.
    match serde_saphyr::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_)) => {
            match tagged_yaml_scalar(raw) {
                TaggedYamlScalar::NoScalar => Some(raw.trim().to_owned()),
                TaggedYamlScalar::Untagged(token)
                | TaggedYamlScalar::OtherTag(token)
                | TaggedYamlScalar::Core(token, _) => Some(token),
                // `!!null not-null` decodes to null whatever its token says.
                TaggedYamlScalar::Invalid => None,
            }
        }
        Ok(
            serde_json::Value::String(_)
            | serde_json::Value::Array(_)
            | serde_json::Value::Object(_),
        ) => None,
        Err(_) => match tagged_yaml_scalar(raw) {
            TaggedYamlScalar::Core(token, _) => Some(token),
            // A plain decimal `serde_saphyr` cannot represent (`1e5000`) is
            // still a number; its token is its text, and numeric bounds read
            // that exactly.
            TaggedYamlScalar::Untagged(token)
                if ConfigurationNumber::read(&token) != ConfigurationNumberToken::NotDecimal =>
            {
                Some(token)
            }
            TaggedYamlScalar::NoScalar
            | TaggedYamlScalar::Untagged(_)
            | TaggedYamlScalar::OtherTag(_)
            | TaggedYamlScalar::Invalid => None,
        },
    }
}

/// How a YAML scalar's tag decides its value. `serde_saphyr` reads
/// `!!int 42` into neither text nor a JSON value, so its YAML event parser
/// supplies the scalar's own escape-processed token, without any anchor or
/// tag, and its resolved tag.
enum TaggedYamlScalar {
    /// The parser reports no scalar: an empty document or an alias.
    NoScalar,
    /// No tag: the scalar's token.
    Untagged(String),
    /// A tag outside the core schema's int, float, bool and null: the
    /// scalar's token.
    OtherTag(String),
    /// A core-schema int, float, bool or null tag whose token, decoded
    /// untagged, is a value of that type: the token and its value.
    Core(String, serde_json::Value),
    /// A core-schema tag whose token is not of the tagged type: `!!int abc`,
    /// `!!int 4.5`, `!!float 0x2A` or `!!null not-null`.
    Invalid,
}

/// Whether a YAML float token is an infinity or NaN (`.inf`, `-.inf`, `.nan`).
fn yaml_float_is_non_finite(token: &str) -> bool {
    serde_saphyr::from_str::<f64>(token).is_ok_and(|number| !number.is_finite())
}

/// Whether a YAML scalar is a core-schema infinity or NaN: a plain untagged
/// token or a `!!float` one. `serde_saphyr` reads a plain `.inf` as the
/// string ".inf", so without this a numeric bound would treat it as no number
/// at all; a quoted '.inf' stays a string.
fn yaml_scalar_is_non_finite_float(raw: &str) -> bool {
    use serde_saphyr::granit_parser::{Event, Parser, ScalarStyle};
    Parser::new_from_str(raw)
        .find_map(|event| match event.ok()?.0 {
            Event::Scalar(token, style, _, tag) => Some((token, style, tag)),
            _ => None,
        })
        .is_some_and(|(token, style, tag)| {
            let float = match tag {
                None => style == ScalarStyle::Plain,
                Some(tag) => format!("{}{}", tag.handle, tag.suffix) == "tag:yaml.org,2002:float",
            };
            float && yaml_float_is_non_finite(&token)
        })
}

fn tagged_yaml_scalar(raw: &str) -> TaggedYamlScalar {
    use serde_saphyr::granit_parser::{Event, Parser};
    let Some((token, tag)) = Parser::new_from_str(raw).find_map(|event| match event.ok()?.0 {
        Event::Scalar(token, _, _, tag) => Some((token.into_owned(), tag)),
        _ => None,
    }) else {
        return TaggedYamlScalar::NoScalar;
    };
    let Some(tag) = tag else {
        return TaggedYamlScalar::Untagged(token);
    };
    let resolved = format!("{}{}", tag.handle, tag.suffix);
    let Some(kind @ ("int" | "float" | "bool" | "null")) =
        resolved.strip_prefix("tag:yaml.org,2002:")
    else {
        return TaggedYamlScalar::OtherTag(token);
    };
    let Ok(value) = serde_saphyr::from_str::<serde_json::Value>(&token) else {
        return TaggedYamlScalar::Invalid;
    };
    let typed = match (kind, &value) {
        ("int", serde_json::Value::Number(number)) => !number.is_f64(),
        // The core schema's float forms are a decimal (any exponent) and the
        // infinities and NaN; a hex integer is not one.
        ("float", _) => {
            !matches!(
                ConfigurationNumber::read(token.trim()),
                ConfigurationNumberToken::NotDecimal
            ) || yaml_float_is_non_finite(&token)
        }
        ("bool", serde_json::Value::Bool(_)) | ("null", serde_json::Value::Null) => true,
        _ => false,
    };
    if typed {
        TaggedYamlScalar::Core(token, value)
    } else {
        TaggedYamlScalar::Invalid
    }
}

fn decode_properties_value(raw: &str) -> String {
    let mut units = Vec::with_capacity(raw.len());
    let mut characters = raw.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '\\' {
            let mut encoded = [0; 2];
            units.extend(character.encode_utf16(&mut encoded).iter().copied());
            continue;
        }
        let Some(escaped) = characters.next() else {
            units.push(u16::from(b'\\'));
            break;
        };
        match escaped {
            't' => units.push(u16::from(b'\t')),
            'n' => units.push(u16::from(b'\n')),
            'r' => units.push(u16::from(b'\r')),
            'f' => units.push(u16::from(b'\x0c')),
            'u' => {
                let mut digits = String::with_capacity(4);
                for _ in 0..4 {
                    let Some(digit) = characters.next() else {
                        units.extend("\\u".encode_utf16());
                        units.extend(digits.encode_utf16());
                        return String::from_utf16(&units)
                            .unwrap_or_else(|_| String::from_utf16_lossy(&units));
                    };
                    digits.push(digit);
                }
                match u16::from_str_radix(&digits, 16) {
                    Ok(unit) => units.push(unit),
                    Err(_) => {
                        units.extend("\\u".encode_utf16());
                        units.extend(digits.encode_utf16());
                    }
                }
            }
            '\n' => {
                while characters
                    .peek()
                    .is_some_and(|character| matches!(character, ' ' | '\t' | '\x0c'))
                {
                    characters.next();
                }
            }
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                while characters
                    .peek()
                    .is_some_and(|character| matches!(character, ' ' | '\t' | '\x0c'))
                {
                    characters.next();
                }
            }
            other => {
                let mut encoded = [0; 2];
                units.extend(other.encode_utf16(&mut encoded).iter().copied());
            }
        }
    }
    String::from_utf16(&units).unwrap_or_else(|_| String::from_utf16_lossy(&units))
}

/// Cache compatibility identity for the JSON adapter and its live grammar.
pub fn json_configuration_adapter_epoch() -> String {
    grammar_adapter_epoch(
        b"bifrost-configuration-json-adapter\n",
        JSON_ADAPTER_SCHEMA_VERSION,
        tree_sitter_json::GRAMMAR_VERSION.as_bytes(),
        &tree_sitter_json::LANGUAGE.into(),
    )
}

/// Cache compatibility identity for the Java `.properties` adapter and its
/// live grammar.
pub fn properties_configuration_adapter_epoch() -> String {
    grammar_adapter_epoch(
        b"bifrost-configuration-properties-adapter\n",
        PROPERTIES_ADAPTER_SCHEMA_VERSION,
        b"tree-sitter-properties-0.3.0",
        &tree_sitter_properties::LANGUAGE.into(),
    )
}

/// Cache compatibility identity for the YAML adapter and its live grammar.
pub fn yaml_configuration_adapter_epoch() -> String {
    grammar_adapter_epoch(
        b"bifrost-configuration-yaml-adapter\n",
        YAML_ADAPTER_SCHEMA_VERSION,
        b"tree-sitter-yaml-0.7.2",
        &tree_sitter_yaml::LANGUAGE.into(),
    )
}

/// The digest of an adapter's schema revision plus the fingerprint of the
/// tree-sitter grammar it walks: every node kind and field name the grammar
/// can produce, so a grammar upgrade rotates the epoch even when the adapter
/// source is unchanged.
fn grammar_adapter_epoch(
    domain: &[u8],
    schema_version: u32,
    grammar_identity: &[u8],
    language: &Language,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(schema_version.to_le_bytes());
    // Lexer-only grammar changes do not necessarily move node kinds, fields,
    // or ABI. Include the published grammar identity explicitly so a crate
    // update cannot reuse facts produced by different parser tables.
    hasher.update(grammar_identity);
    hasher.update(language.abi_version().to_le_bytes());
    for id in 0..language.node_kind_count() {
        if let Some(name) = language.node_kind_for_id(id as u16) {
            hasher.update(name.as_bytes());
        }
        hasher.update([language.node_kind_is_named(id as u16) as u8, 0]);
    }
    for id in 1..=language.field_count() {
        if let Some(name) = language.field_name_for_id(id as u16) {
            hasher.update(name.as_bytes());
        }
        hasher.update([0]);
    }
    crate::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into())
}

#[derive(Debug)]
struct PendingFact {
    parent: Option<usize>,
    route: ConfigurationRoute,
    range: ConfigurationSourceRange,
    kind: PendingKind,
}

#[derive(Debug)]
enum PendingKind {
    Document(Option<usize>),
    Object(Vec<usize>),
    Section {
        header: Option<usize>,
        members: Vec<usize>,
    },
    Sequence(Vec<usize>),
    Member {
        role: ConfigurationMemberRole,
        key: ConfigurationKey,
        value: Option<usize>,
    },
    Scalar(ConfigurationScalarKind),
}

#[derive(Clone, Copy)]
enum Link {
    DocumentRoot,
    ObjectMember,
    SectionMember,
    SectionHeader,
    SequenceItem,
    MemberValue,
}

struct Work<'tree> {
    node: Node<'tree>,
    parent: usize,
    link: Link,
    route: ConfigurationRoute,
}

/// Parse one document with a tree-sitter grammar.
fn parse_tree(
    language: &Language,
    grammar: &str,
    source: &str,
) -> Result<Tree, ConfigurationIngestionError> {
    let mut parser = Parser::new();
    parser.set_language(language).map_err(|error| {
        ConfigurationIngestionError::ParserUnavailable(format!(
            "failed to load {grammar} grammar: {error}"
        ))
    })?;
    parser.parse(source, None).ok_or_else(|| {
        ConfigurationIngestionError::ParserUnavailable(format!(
            "{grammar} parser did not return a tree"
        ))
    })
}

fn ingest_json(
    source: &str,
    dialect: JsonDialect,
) -> Result<ConfigurationDocumentFacts, ConfigurationIngestionError> {
    let tree = parse_tree(&tree_sitter_json::LANGUAGE.into(), "JSON", source)?;
    let root = tree.root_node();
    let document_range = source_range(root)?;
    let mut pending = vec![PendingFact {
        parent: None,
        route: ConfigurationRoute::root(),
        range: document_range,
        kind: PendingKind::Document(None),
    }];
    // Comments are grammar extras; strict JSON still reports them as malformed.
    let mut recoveries = collect_recoveries(root, |node| {
        node.is_error()
            || node.is_missing()
            || (node.kind() == "comment"
                && (dialect == JsonDialect::Strict || line_comment_hides_line_break(node, source)))
    })?;
    // RFC 8259 admits exactly one top-level value, but the grammar's document
    // rule repeats values, so a document with none or with more than one is
    // authored evidence this model cannot represent as a single root.
    let mut cursor = root.walk();
    let mut values = root
        .named_children(&mut cursor)
        .filter(|node| !node.is_error() && !node.is_missing() && node.kind() != "comment");
    match values.next() {
        Some(value) => {
            let mut stack = vec![Work {
                node: value,
                parent: 0,
                link: Link::DocumentRoot,
                route: ConfigurationRoute::root(),
            }];
            while let Some(work) = stack.pop() {
                add_node(source, work, &mut pending, &mut stack, &mut recoveries)?;
            }
            for extra in values {
                recoveries.push(ConfigurationRecovery::new(
                    ConfigurationRecoveryReason::MalformedSyntax,
                    source_range(extra)?,
                ));
            }
        }
        None => recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::MalformedSyntax,
            document_range,
        )),
    }
    let facts = finalize(pending)?;
    recoveries.sort_by_key(|recovery| {
        (
            recovery.evidence().start_byte(),
            recovery.evidence().end_byte(),
        )
    });
    recoveries.dedup();
    let completeness = if recoveries.is_empty() {
        ConfigurationCompleteness::Complete
    } else {
        ConfigurationCompleteness::Incomplete { recoveries }
    };
    ConfigurationDocumentFacts::new(
        ConfigurationFormat::Json,
        facts,
        completeness,
        ConfigurationFeatureSemantics::not_applicable(),
    )
    .map_err(model_error)
}

/// Map one tree-sitter node onto the shared fact model.
///
/// The parent link is recorded only after the node maps to a fact. A node the
/// adapter does not represent (recovered syntax, or a grammar extra such as a
/// comment reached through a value position) contributes typed recovery
/// evidence and no arena entry, so the parent can never reference a fact that
/// was never pushed.
fn add_node<'tree>(
    source: &str,
    work: Work<'tree>,
    pending: &mut Vec<PendingFact>,
    stack: &mut Vec<Work<'tree>>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<(), ConfigurationIngestionError> {
    // The parser inserts a missing node where authored syntax is absent
    // (`{"x":}`). The node covers no source byte, so no authored fact can
    // describe it: it gets no arena entry, and the `x` member keeps its
    // authored key with no value. `collect_recoveries` in `ingest_json`
    // already recorded its typed MalformedSyntax recovery.
    if work.node.is_missing() {
        return Ok(());
    }
    let range = source_range(work.node)?;
    let id = pending.len();
    let mut children = Vec::new();
    let kind = match work.node.kind() {
        "object" => {
            let mut occurrences = HashMap::<String, usize>::new();
            let mut cursor = work.node.walk();
            for pair in work.node.named_children(&mut cursor) {
                if pair.kind() == "comment" {
                    continue;
                }
                let Some(key_node) = pair.child_by_field_name("key") else {
                    recoveries.push(ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::MalformedSyntax,
                        source_range(pair)?,
                    ));
                    continue;
                };
                let key_range = source_range(key_node)?;
                let key = decode_json_key(source, key_node, key_range, recoveries)?;
                let occurrence = occurrences.entry(key.clone()).or_default();
                *occurrence += 1;
                children.push(Work {
                    node: pair,
                    parent: id,
                    link: Link::ObjectMember,
                    route: work.route.clone().child(ConfigurationRouteSegment::key(
                        key,
                        *occurrence,
                        key_range,
                    )),
                });
            }
            PendingKind::Object(Vec::new())
        }
        "array" => {
            let mut cursor = work.node.walk();
            // Comments are grammar extras and hold no element position; every
            // other child occupies one, so a recovered element keeps the
            // authored indexes of the elements after it.
            for (index, child) in work
                .node
                .named_children(&mut cursor)
                .filter(|node| node.kind() != "comment")
                .enumerate()
            {
                children.push(Work {
                    node: child,
                    parent: id,
                    link: Link::SequenceItem,
                    route: work.route.clone().child(ConfigurationRouteSegment::index(
                        index,
                        source_range(child)?,
                    )),
                });
            }
            PendingKind::Sequence(Vec::new())
        }
        "pair" => {
            // The object arm queues every pair with its own decoded key
            // segment, so the authored key never needs a second decode.
            let Some(segment) = work.route.segments().last() else {
                unreachable!("a JSON pair is only queued with its own key route segment");
            };
            let ConfigurationRouteSelector::Key { name, .. } = segment.selector() else {
                unreachable!("a JSON pair route segment is always an authored key");
            };
            let key = ConfigurationKey::new(name.clone(), segment.evidence());
            if let Some(value) = work.node.child_by_field_name("value") {
                children.push(Work {
                    node: value,
                    parent: id,
                    link: Link::MemberValue,
                    route: work.route.clone(),
                });
            }
            PendingKind::Member {
                role: ConfigurationMemberRole::ObjectMember,
                key,
                value: None,
            }
        }
        "string" => PendingKind::Scalar(json_string_scalar_kind(source, work.node, recoveries)?),
        "number" => PendingKind::Scalar(json_number_scalar_kind(source, work.node, recoveries)?),
        "true" | "false" => PendingKind::Scalar(ConfigurationScalarKind::Boolean),
        "null" => PendingKind::Scalar(ConfigurationScalarKind::Null),
        "ERROR" => {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::MalformedSyntax,
                range,
            ));
            return Ok(());
        }
        _ => {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedScalar,
                range,
            ));
            return Ok(());
        }
    };
    attach(&mut pending[work.parent].kind, work.link, id)?;
    pending.push(PendingFact {
        parent: Some(work.parent),
        route: work.route,
        range,
        kind,
    });
    // The stack is LIFO, so queueing in reverse keeps authored order.
    stack.extend(children.into_iter().rev());
    Ok(())
}

/// Whether one authored token is a valid JSON token.
///
/// `serde::de::IgnoredAny` is the maintained parser's syntax verdict without
/// its representation limits: it rejects the constructs tree-sitter-json's
/// tolerant grammar accepts (`1.`, `01`, `"\u"`, an unescaped control
/// character) while accepting a number outside `f64` range and an unpaired
/// surrogate escape, which are authored JSON that Rust's own `f64` and
/// `String` cannot hold.
fn json_token_is_valid(token: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(token).is_ok()
}

fn token_text<'source>(
    source: &'source str,
    node: Node<'_>,
) -> Result<&'source str, ConfigurationIngestionError> {
    brokk_bifrost_core::analyzer::common::try_node_source_text(node, source).ok_or_else(|| {
        ConfigurationIngestionError::InvalidFactModel("tree-sitter token range is not UTF-8".into())
    })
}

/// tree-sitter-json emits `number` as one opaque token, so the authored form
/// is the only structure available for the integer/decimal distinction. The
/// maintained parser still supplies the validity verdict, because the grammar
/// also accepts numbers JSON does not.
fn validated_json_scalar_token<'source>(
    source: &'source str,
    node: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<Option<&'source str>, ConfigurationIngestionError> {
    let text = token_text(source, node)?;
    if json_token_is_valid(text) {
        Ok(Some(text))
    } else {
        recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::UnsupportedScalar,
            source_range(node)?,
        ));
        Ok(None)
    }
}

fn json_number_scalar_kind(
    source: &str,
    node: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<ConfigurationScalarKind, ConfigurationIngestionError> {
    let Some(text) = validated_json_scalar_token(source, node, recoveries)? else {
        return Ok(ConfigurationScalarKind::Opaque);
    };
    Ok(if text.contains(['.', 'e', 'E']) {
        ConfigurationScalarKind::Decimal
    } else {
        ConfigurationScalarKind::Integer
    })
}

fn json_string_scalar_kind(
    source: &str,
    node: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<ConfigurationScalarKind, ConfigurationIngestionError> {
    Ok(
        if validated_json_scalar_token(source, node, recoveries)?.is_some() {
            ConfigurationScalarKind::String
        } else {
            ConfigurationScalarKind::Opaque
        },
    )
}

/// The authored text of one object key.
///
/// A key that the maintained parser cannot decode into a Rust `String` is
/// typed recovery evidence, never a whole-document failure: the member keeps
/// the authored content the grammar recorded in the token's `string_content`
/// and `escape_sequence` children.
fn decode_json_key(
    source: &str,
    node: Node<'_>,
    range: ConfigurationSourceRange,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<String, ConfigurationIngestionError> {
    let token = token_text(source, node)?;
    if let Ok(text) = serde_json::from_str::<String>(token) {
        return Ok(text);
    }
    recoveries.push(ConfigurationRecovery::new(
        ConfigurationRecoveryReason::UnsupportedScalar,
        range,
    ));
    let mut cursor = node.walk();
    let mut authored = String::new();
    for child in node.named_children(&mut cursor) {
        authored.push_str(token_text(source, child)?);
    }
    Ok(authored)
}

fn attach(
    parent: &mut PendingKind,
    link: Link,
    child: usize,
) -> Result<(), ConfigurationIngestionError> {
    match (parent, link) {
        (PendingKind::Document(root), Link::DocumentRoot) => *root = Some(child),
        (PendingKind::Object(members), Link::ObjectMember) => members.push(child),
        (PendingKind::Section { members, .. }, Link::SectionMember) => members.push(child),
        (PendingKind::Section { header, .. }, Link::SectionHeader) => *header = Some(child),
        (PendingKind::Sequence(items), Link::SequenceItem) => items.push(child),
        (PendingKind::Member { value, .. }, Link::MemberValue) => *value = Some(child),
        _ => {
            return Err(ConfigurationIngestionError::InvalidFactModel(
                "configuration fact parent/child relation is invalid".into(),
            ));
        }
    }
    Ok(())
}

fn finalize(
    pending: Vec<PendingFact>,
) -> Result<Vec<ConfigurationFact>, ConfigurationIngestionError> {
    pending
        .into_iter()
        .map(|fact| {
            let parent = fact.parent.map(fact_id).transpose()?;
            let kind = match fact.kind {
                PendingKind::Document(root) => ConfigurationNodeKind::Document {
                    root: root.map(fact_id).transpose()?,
                },
                PendingKind::Object(members) => ConfigurationNodeKind::Object {
                    members: members.into_iter().map(fact_id).collect::<Result<_, _>>()?,
                },
                PendingKind::Section { header, members } => ConfigurationNodeKind::Section {
                    header: header.map(fact_id).transpose()?,
                    members: members.into_iter().map(fact_id).collect::<Result<_, _>>()?,
                },
                PendingKind::Sequence(items) => ConfigurationNodeKind::Sequence {
                    items: items.into_iter().map(fact_id).collect::<Result<_, _>>()?,
                },
                PendingKind::Member { role, key, value } => ConfigurationNodeKind::Member {
                    role,
                    key,
                    value: value.map(fact_id).transpose()?,
                },
                PendingKind::Scalar(scalar_kind) => ConfigurationNodeKind::Scalar { scalar_kind },
            };
            Ok(ConfigurationFact::new(parent, fact.route, fact.range, kind))
        })
        .collect()
}

fn fact_id(index: usize) -> Result<ConfigurationFactId, ConfigurationIngestionError> {
    ConfigurationFactId::new(index).ok_or_else(|| {
        ConfigurationIngestionError::InvalidFactModel("configuration fact arena overflow".into())
    })
}

fn source_range(node: Node<'_>) -> Result<ConfigurationSourceRange, ConfigurationIngestionError> {
    ConfigurationSourceRange::new(node.start_byte(), node.end_byte()).map_err(model_error)
}

/// Malformed-syntax recovery evidence for every node of the tree that the
/// grammar-specific predicate names, walked with an explicit stack.
/// The JSON grammar ends a `//` comment only at LF, while TypeScript also ends
/// it at CR, U+2028 and U+2029. A line comment that holds one of those before
/// its end may have absorbed members the tool reads, so JSONC reports it as
/// malformed. A CR as the comment's last byte is part of a CRLF line ending.
fn line_comment_hides_line_break(node: Node<'_>, source: &str) -> bool {
    let text = &source[node.byte_range()];
    let body = text.strip_suffix('\r').unwrap_or(text);
    text.starts_with("//") && body.contains(['\r', '\u{2028}', '\u{2029}'])
}

fn collect_recoveries(
    root: Node<'_>,
    is_malformed: impl Fn(Node<'_>) -> bool,
) -> Result<Vec<ConfigurationRecovery>, ConfigurationIngestionError> {
    let mut recoveries = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if is_malformed(node) {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::MalformedSyntax,
                source_range(node)?,
            ));
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    recoveries.sort_by_key(|recovery| {
        (
            recovery.evidence().start_byte(),
            recovery.evidence().end_byte(),
        )
    });
    recoveries.dedup();
    Ok(recoveries)
}

fn model_error(error: ConfigurationModelError) -> ConfigurationIngestionError {
    ConfigurationIngestionError::InvalidFactModel(error.to_string())
}

/// One TOML subtree waiting to become a fact.
///
/// The adapter walks the parsed document with this explicit stack rather than
/// with Rust recursion, so a deeply nested authored document cannot exhaust
/// the thread stack.
struct TomlWork<'doc> {
    node: TomlNode<'doc>,
    parent: usize,
    link: Link,
    route: ConfigurationRoute,
    /// Exact evidence for the fact this work item creates.
    range: ConfigurationSourceRange,
}

enum TomlNode<'doc> {
    /// One authored key and the item it names.
    Entry {
        key: &'doc Key,
        item: &'doc Item,
    },
    /// A standard table, a `[parent.child]` header table, a dotted-key proxy,
    /// or an inline table: every one of them is an ordered key/value
    /// container, so they share this arm.
    Table(&'doc dyn TableLike),
    /// An inline array such as `ciphers = ["a", "b"]`.
    Array(&'doc Array),
    /// An array of tables declared with repeated `[[header]]` blocks.
    ArrayOfTables(&'doc ArrayOfTables),
    Scalar(ConfigurationScalarKind),
}

fn ingest_toml(source: &str) -> Result<ConfigurationDocumentFacts, ConfigurationIngestionError> {
    let document_range = ConfigurationSourceRange::new(0, source.len()).map_err(model_error)?;
    let mut pending = vec![PendingFact {
        parent: None,
        route: ConfigurationRoute::root(),
        range: document_range,
        kind: PendingKind::Document(None),
    }];
    // TOML has no partial document: the format rejects a duplicate key, a
    // redefined table, a dotted key that reopens a header table, and malformed
    // syntax outright. A rejected document therefore recovers no root and
    // reports the parser's own byte range as its recovery evidence, so its
    // absent rows can never read as a clean empty answer.
    let document = match ImDocument::parse(source) {
        Ok(document) => document,
        Err(error) => {
            let evidence = match error.span() {
                Some(span) => {
                    ConfigurationSourceRange::new(span.start, span.end).map_err(model_error)?
                }
                None => document_range,
            };
            return ConfigurationDocumentFacts::new(
                ConfigurationFormat::Toml,
                finalize(pending)?,
                ConfigurationCompleteness::Incomplete {
                    recoveries: vec![ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::MalformedSyntax,
                        evidence,
                    )],
                },
                ConfigurationFeatureSemantics::not_applicable(),
            )
            .map_err(model_error);
        }
    };
    // A TOML document is its root table. The parser's own root span covers
    // only the bare top-level keys, so the whole buffer is the exact evidence.
    let mut stack = vec![TomlWork {
        node: TomlNode::Table(document.as_table()),
        parent: 0,
        link: Link::DocumentRoot,
        route: ConfigurationRoute::root(),
        range: document_range,
    }];
    while let Some(work) = stack.pop() {
        add_toml_node(work, &mut pending, &mut stack)?;
    }
    ConfigurationDocumentFacts::new(
        ConfigurationFormat::Toml,
        finalize(pending)?,
        ConfigurationCompleteness::Complete,
        // TOML has no anchors, aliases, includes, interpolation, or document
        // merge: none of them can be structurally authored in the format, so
        // every axis is not applicable rather than unresolved.
        ConfigurationFeatureSemantics::not_applicable(),
    )
    .map_err(model_error)
}

fn add_toml_node<'doc>(
    work: TomlWork<'doc>,
    pending: &mut Vec<PendingFact>,
    stack: &mut Vec<TomlWork<'doc>>,
) -> Result<(), ConfigurationIngestionError> {
    let id = pending.len();
    attach(&mut pending[work.parent].kind, work.link, id)?;
    match work.node {
        TomlNode::Entry { key, item } => {
            let key_range = toml_span(key.span(), "key")?;
            pending.push(PendingFact {
                parent: Some(work.parent),
                route: work.route.clone(),
                range: work.range,
                kind: PendingKind::Member {
                    // Every TOML key/value pair is an entry of some table: a
                    // header table, a dotted-key proxy, or an inline table.
                    role: ConfigurationMemberRole::TableEntry,
                    key: ConfigurationKey::new(key.get().to_owned(), key_range),
                    value: None,
                },
            });
            let (node, range) = match item {
                Item::Table(table) => (TomlNode::Table(table), table.span()),
                Item::ArrayOfTables(tables) => (TomlNode::ArrayOfTables(tables), tables.span()),
                Item::Value(value) => (toml_value_node(value), value.span()),
                Item::None => return Ok(()),
            };
            // A table the parser synthesised was never authored as a header or
            // a brace of its own, so the key that named it is its exact
            // evidence. That covers an implicit `[parent.child]` parent, a
            // dotted-key proxy under a header, and a dotted-key proxy inside
            // an inline table, which is an unspanned value rather than a
            // table item.
            let range = toml_span_or(range, key_range)?;
            stack.push(TomlWork {
                node,
                parent: id,
                link: Link::MemberValue,
                route: work.route,
                range,
            });
        }
        TomlNode::Table(table) => {
            pending.push(PendingFact {
                parent: Some(work.parent),
                route: work.route.clone(),
                range: work.range,
                kind: PendingKind::Object(Vec::new()),
            });
            let mut entries = Vec::new();
            for (name, _) in table.iter() {
                let (key, item) = table.get_key_value(name).ok_or_else(|| {
                    ConfigurationIngestionError::InvalidFactModel(format!(
                        "toml_edit listed key {name:?} that its own table does not hold"
                    ))
                })?;
                let key_range = toml_span(key.span(), "key")?;
                // A member spans from its key to the end of the value it
                // names, the same extent a JSON pair covers.
                let member_end = item.span().map_or(key_range.end_byte(), |span| span.end);
                let member_range =
                    ConfigurationSourceRange::new(key_range.start_byte(), member_end)
                        .map_err(model_error)?;
                entries.push(TomlWork {
                    node: TomlNode::Entry { key, item },
                    parent: id,
                    link: Link::ObjectMember,
                    // TOML rejects a duplicate key, so a name occurs at most
                    // once per table and every occurrence is the first.
                    route: work.route.clone().child(ConfigurationRouteSegment::key(
                        key.get(),
                        1,
                        key_range,
                    )),
                    range: member_range,
                });
            }
            stack.extend(entries.into_iter().rev());
        }
        TomlNode::Array(array) => {
            pending.push(PendingFact {
                parent: Some(work.parent),
                route: work.route.clone(),
                range: work.range,
                kind: PendingKind::Sequence(Vec::new()),
            });
            let mut items = Vec::new();
            for (index, value) in array.iter().enumerate() {
                let range = toml_span(value.span(), "array item")?;
                items.push(TomlWork {
                    node: toml_value_node(value),
                    parent: id,
                    link: Link::SequenceItem,
                    route: work
                        .route
                        .clone()
                        .child(ConfigurationRouteSegment::index(index, range)),
                    range,
                });
            }
            stack.extend(items.into_iter().rev());
        }
        TomlNode::ArrayOfTables(tables) => {
            pending.push(PendingFact {
                parent: Some(work.parent),
                route: work.route.clone(),
                range: work.range,
                kind: PendingKind::Sequence(Vec::new()),
            });
            let mut items = Vec::new();
            for (index, table) in tables.iter().enumerate() {
                let range = toml_span(table.span(), "array-of-tables element")?;
                items.push(TomlWork {
                    node: TomlNode::Table(table),
                    parent: id,
                    link: Link::SequenceItem,
                    route: work
                        .route
                        .clone()
                        .child(ConfigurationRouteSegment::index(index, range)),
                    range,
                });
            }
            stack.extend(items.into_iter().rev());
        }
        TomlNode::Scalar(scalar_kind) => pending.push(PendingFact {
            parent: Some(work.parent),
            route: work.route,
            range: work.range,
            kind: PendingKind::Scalar(scalar_kind),
        }),
    }
    Ok(())
}

fn toml_value_node(value: &Value) -> TomlNode<'_> {
    match value {
        Value::String(_) => TomlNode::Scalar(ConfigurationScalarKind::String),
        Value::Integer(_) => TomlNode::Scalar(ConfigurationScalarKind::Integer),
        Value::Float(_) => TomlNode::Scalar(ConfigurationScalarKind::Decimal),
        Value::Boolean(_) => TomlNode::Scalar(ConfigurationScalarKind::Boolean),
        // A TOML date-time is a first-class scalar that the format-neutral
        // kind registry does not name. Opaque keeps its route, its kind, and
        // its exact bytes queryable; it is not a gap the parser left behind.
        Value::Datetime(_) => TomlNode::Scalar(ConfigurationScalarKind::Opaque),
        Value::Array(array) => TomlNode::Array(array),
        Value::InlineTable(table) => TomlNode::Table(table),
    }
}

fn toml_span(
    span: Option<std::ops::Range<usize>>,
    node: &'static str,
) -> Result<ConfigurationSourceRange, ConfigurationIngestionError> {
    let span = span.ok_or_else(|| {
        ConfigurationIngestionError::InvalidFactModel(format!(
            "toml_edit recorded no source span for a parsed {node}"
        ))
    })?;
    ConfigurationSourceRange::new(span.start, span.end).map_err(model_error)
}

fn toml_span_or(
    span: Option<std::ops::Range<usize>>,
    authored_by: ConfigurationSourceRange,
) -> Result<ConfigurationSourceRange, ConfigurationIngestionError> {
    match span {
        Some(span) => ConfigurationSourceRange::new(span.start, span.end).map_err(model_error),
        None => Ok(authored_by),
    }
}

/// `tree-sitter-properties` 0.3.0 keeps its external scanner's one-bit
/// end-of-input state in a C static (`static bool reached_eof` in the crate's
/// `src/scanner.c`) rather than in the scanner payload. tree-sitter rewrites
/// that state from the parse's own serialised buffer before every external
/// scan, so one parse at a time is correct, but parses on different threads
/// interleave between the rewrite and the read: at eight concurrent parsers
/// the lexer stops terminating. Every parse holds this lock until the grammar
/// moves the flag into its payload.
static PROPERTIES_PARSE_LOCK: Mutex<()> = Mutex::new(());

/// Ingest a Java `.properties` document through the tree-sitter-properties
/// grammar.
///
/// The grammar's `file` is a sequence of `property` and `comment` lines. A
/// `property` is a `key`, an optional `=` or `:` separator, and an optional
/// `value`; a key stops at the first unescaped separator or whitespace, and a
/// value runs to the end of its logical line, across `\`-continued physical
/// lines. Every backslash sequence the format defines (`\uXXXX`, `\t`, `\n`,
/// `\r`, `\f`, and `\` before any other character) is an `escape` token, and
/// a `${...}` placeholder inside a value is a `substitution` node, so no byte
/// of a key or value is interpreted outside the grammar's own tokens.
///
/// The format is flat: every logical line is one member of the root object
/// with role `Property`, its route is the one authored key with a same-key
/// occurrence ordinal, and a dotted key stays one authored name because the
/// shared contract defines no structural dotted expansion. Every value is a
/// string; the format has no other scalar kind. The format itself neither
/// includes other files nor interpolates, so a placeholder is recorded as
/// unresolved interpolation evidence and never expanded.
fn ingest_properties(
    source: &str,
) -> Result<ConfigurationDocumentFacts, ConfigurationIngestionError> {
    let tree = {
        let _parse = PROPERTIES_PARSE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        parse_tree(
            &tree_sitter_properties::LANGUAGE.into(),
            "Java properties",
            source,
        )?
    };
    let root = tree.root_node();
    // The grammar skips a byte-order mark, so the parse tree can start after
    // byte zero; the document and its root object are still the whole buffer.
    let document_range = ConfigurationSourceRange::new(0, source.len()).map_err(model_error)?;
    let mut pending = vec![
        PendingFact {
            parent: None,
            route: ConfigurationRoute::root(),
            range: document_range,
            kind: PendingKind::Document(Some(1)),
        },
        PendingFact {
            parent: Some(0),
            route: ConfigurationRoute::root(),
            range: document_range,
            kind: PendingKind::Object(Vec::new()),
        },
    ];
    let mut recoveries = collect_recoveries(root, |node| node.is_error() || node.is_missing())?;
    let mut occurrences = HashMap::<String, usize>::new();
    let mut interpolation = Vec::new();
    let mut cursor = root.walk();
    for line in root.named_children(&mut cursor) {
        match line.kind() {
            "property" => add_property(
                source,
                line,
                &mut pending,
                &mut occurrences,
                &mut recoveries,
                &mut interpolation,
            )?,
            "comment" => {
                if let Some(range) = bare_carriage_return(source, line, &[])? {
                    recoveries.push(ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::ParserLimit,
                        range,
                    ));
                }
            }
            // Error nodes are already recovery evidence.
            _ => {}
        }
    }
    recoveries.sort_by_key(|recovery| {
        (
            recovery.evidence().start_byte(),
            recovery.evidence().end_byte(),
        )
    });
    recoveries.dedup();
    let completeness = if recoveries.is_empty() {
        ConfigurationCompleteness::Complete
    } else {
        ConfigurationCompleteness::Incomplete { recoveries }
    };
    let interpolation = if interpolation.is_empty() {
        ConfigurationFeatureState::NotApplicable
    } else {
        ConfigurationFeatureState::Unresolved {
            evidence: interpolation,
        }
    };
    ConfigurationDocumentFacts::new(
        ConfigurationFormat::Properties,
        finalize(pending)?,
        completeness,
        ConfigurationFeatureSemantics::new(
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
            interpolation,
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
        ),
    )
    .map_err(model_error)
}

/// Map one grammar `property` line onto a `Property` member of the root
/// object and its string value.
///
/// The grammar is a superset of the format in four places where its tokens
/// do not follow `java.util.Properties`, and a line the grammar tokenized
/// differently from the format is typed `ParserLimit` recovery evidence with
/// no fact, because the key the grammar produced would be a false fact: an
/// unescaped separator as the first key byte (the format reads an empty key,
/// the grammar cannot produce one); a value that starts at the key's own end
/// (the key continued across a line break, which the grammar only joins
/// inside a value); a `[...]` index that swallowed a separator, whitespace,
/// or backslash the format would have honoured; and a bare carriage return
/// inside a token (the format ends a line there, the grammar does not).
fn add_property(
    source: &str,
    property: Node<'_>,
    pending: &mut Vec<PendingFact>,
    occurrences: &mut HashMap<String, usize>,
    recoveries: &mut Vec<ConfigurationRecovery>,
    interpolation: &mut Vec<ConfigurationSourceRange>,
) -> Result<(), ConfigurationIngestionError> {
    let property_range = source_range(property)?;
    let mut key = None;
    let mut value = None;
    let mut cursor = property.walk();
    for child in property.named_children(&mut cursor) {
        match child.kind() {
            "key" => key = Some(child),
            "value" => value = Some(child),
            _ => {}
        }
    }
    let Some(key) = key.filter(|key| key.end_byte() > key.start_byte()) else {
        // The grammar's `property` rule begins with a mandatory, non-empty
        // key, so only error recovery reaches here, and that error is
        // already recorded.
        assert!(
            property.has_error(),
            "a properties line without a key must carry the parser's own error: {property:?}"
        );
        return Ok(());
    };
    let key_range = source_range(key)?;
    let first_key_byte = source.as_bytes()[key_range.start_byte()];
    let mut key_cursor = key.walk();
    let first_escape_starts_key = key
        .named_children(&mut key_cursor)
        .next()
        .is_some_and(|child| child.kind() == "escape" && child.start_byte() == key.start_byte());
    let empty_key = matches!(first_key_byte, b'=' | b':') && !first_escape_starts_key;
    let continued_key = value.is_some_and(|value| value.start_byte() == key.end_byte());
    let index_swallowed_terminator = key.named_children(&mut key_cursor).any(|child| {
        child.kind() == "index"
            && child.byte_range().any(|offset| {
                matches!(
                    source.as_bytes()[offset],
                    b'\\' | b'=' | b':' | b' ' | b'\t' | b'\x0c'
                )
            })
    });
    let mut bare_cr = bare_carriage_return(source, key, &[])?;
    if let (None, Some(value)) = (bare_cr, value) {
        bare_cr = bare_carriage_return(source, value, &value_continuations(value))?;
    }
    if empty_key || continued_key || index_swallowed_terminator || bare_cr.is_some() {
        recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::ParserLimit,
            bare_cr.unwrap_or(property_range),
        ));
        return Ok(());
    }

    let key_text = decode_properties_key(source, key, recoveries)?;
    let occurrence = occurrences.entry(key_text.clone()).or_default();
    *occurrence += 1;
    let route = ConfigurationRoute::root().child(ConfigurationRouteSegment::key(
        key_text.clone(),
        *occurrence,
        key_range,
    ));
    let member = pending.len();
    attach(&mut pending[1].kind, Link::ObjectMember, member)?;
    pending.push(PendingFact {
        parent: Some(1),
        route: route.clone(),
        range: property_range,
        kind: PendingKind::Member {
            role: ConfigurationMemberRole::Property,
            key: ConfigurationKey::new(key_text, key_range),
            value: None,
        },
    });
    // A line with no value token still authors the empty string as its
    // value, at the point where the value would have started.
    let value_range = match value {
        Some(value) => {
            inspect_properties_value(source, value, recoveries, interpolation)?;
            source_range(value)?
        }
        None => ConfigurationSourceRange::new(property_range.end_byte(), property_range.end_byte())
            .map_err(model_error)?,
    };
    let scalar = pending.len();
    attach(&mut pending[member].kind, Link::MemberValue, scalar)?;
    pending.push(PendingFact {
        parent: Some(member),
        route,
        range: value_range,
        kind: PendingKind::Scalar(ConfigurationScalarKind::String),
    });
    Ok(())
}

/// The end offsets of the `\` continuation tokens of a value: the grammar
/// honours a carriage return as a line terminator there and nowhere else.
fn value_continuations(value: Node<'_>) -> Vec<usize> {
    let mut cursor = value.walk();
    value
        .children(&mut cursor)
        .filter(|child| !child.is_named() && child.kind() == "\\")
        .map(|child| child.end_byte())
        .collect()
}

/// The first carriage return inside a token that the format reads as a line
/// terminator but the grammar read as token content: one not followed by a
/// line feed and not the terminator of a `\` continuation.
fn bare_carriage_return(
    source: &str,
    token: Node<'_>,
    continuation_ends: &[usize],
) -> Result<Option<ConfigurationSourceRange>, ConfigurationIngestionError> {
    let bytes = source.as_bytes();
    for offset in token.byte_range() {
        if bytes[offset] == b'\r'
            && bytes.get(offset + 1) != Some(&b'\n')
            && !continuation_ends.contains(&offset)
        {
            return ConfigurationSourceRange::new(offset, offset + 1)
                .map(Some)
                .map_err(model_error);
        }
    }
    Ok(None)
}

/// The authored key text, decoded the way `java.util.Properties` decodes it:
/// the bytes between the grammar's `escape` tokens are literal, and each
/// escape token yields the UTF-16 code unit or character it names. The units
/// are assembled as UTF-16 because a `\uXXXX` pair spells one supplementary
/// character across two tokens.
///
/// A `\u` escape that the grammar could not complete with four hex digits is
/// the format's "Malformed \uxxxx encoding" error: typed malformed evidence
/// at the token, with the authored bytes kept as the key text. A decoded
/// unpaired surrogate is a key Rust cannot hold exactly, so it is typed
/// unsupported evidence with the lossy text.
fn decode_properties_key(
    source: &str,
    key: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<String, ConfigurationIngestionError> {
    let mut units = Vec::<u16>::new();
    let mut literal_start = key.start_byte();
    let mut cursor = key.walk();
    for child in key.named_children(&mut cursor) {
        if child.kind() != "escape" {
            // An `index` token is literal key text; an error node's bytes are
            // authored text whose recovery is already recorded.
            continue;
        }
        units.extend(source[literal_start..child.start_byte()].encode_utf16());
        let token = token_text(source, child)?;
        if properties_escape_is_malformed(token) {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::MalformedSyntax,
                source_range(child)?,
            ));
            units.extend(token.encode_utf16());
        } else {
            push_properties_escape(token, &mut units);
        }
        literal_start = child.end_byte();
    }
    units.extend(source[literal_start..key.end_byte()].encode_utf16());
    match String::from_utf16(&units) {
        Ok(text) => Ok(text),
        Err(_) => {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedScalar,
                source_range(key)?,
            ));
            Ok(String::from_utf16_lossy(&units))
        }
    }
}

/// The two-byte `\u` token the grammar emits when fewer than four hex digits
/// follow: the format's "Malformed \uxxxx encoding" error, and the only
/// escape it rejects.
fn properties_escape_is_malformed(token: &str) -> bool {
    token == "\\u"
}

/// Decode one well-formed grammar `escape` token into UTF-16 code units, the
/// way `java.util.Properties.loadConvert` does.
fn push_properties_escape(token: &str, units: &mut Vec<u16>) {
    debug_assert!(!properties_escape_is_malformed(token));
    let mut characters = token.chars();
    assert_eq!(
        characters.next(),
        Some('\\'),
        "a properties escape token begins with a backslash: {token:?}"
    );
    let Some(escaped) = characters.next() else {
        unreachable!("a properties escape token names the character it escapes: {token:?}");
    };
    if escaped == 'u' {
        let Ok(unit) = u16::from_str_radix(characters.as_str(), 16) else {
            unreachable!("the grammar only completes a \\u escape with four hex digits: {token:?}");
        };
        units.push(unit);
        return;
    }
    let decoded = match escaped {
        't' => '\t',
        'n' => '\n',
        'r' => '\r',
        'f' => '\x0c',
        other => other,
    };
    units.extend(decoded.encode_utf16(&mut [0; 2]).iter());
}

/// Walk a value subtree for the evidence it carries: a `\u` escape the
/// grammar could not complete is typed malformed, and each outermost
/// `${...}` placeholder is unresolved interpolation evidence. The walk uses
/// an explicit stack that carries whether a node is inside a placeholder,
/// because placeholders nest without bound and asking tree-sitter for a
/// node's parent costs the node's depth.
fn inspect_properties_value(
    source: &str,
    value: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
    interpolation: &mut Vec<ConfigurationSourceRange>,
) -> Result<(), ConfigurationIngestionError> {
    let mut stack = vec![(value, false)];
    while let Some((node, inside_placeholder)) = stack.pop() {
        let mut inside_placeholder = inside_placeholder;
        match node.kind() {
            "escape" => {
                if properties_escape_is_malformed(token_text(source, node)?) {
                    recoveries.push(ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::MalformedSyntax,
                        source_range(node)?,
                    ));
                }
            }
            "substitution" => {
                if !inside_placeholder {
                    interpolation.push(source_range(node)?);
                }
                inside_placeholder = true;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node
            .named_children(&mut cursor)
            .map(|child| (child, inside_placeholder))
            .collect();
        stack.extend(children.into_iter().rev());
    }
    Ok(())
}

struct XmlFrame {
    section: usize,
    route: ConfigurationRoute,
    occurrences: HashMap<String, usize>,
    text_interrupted: bool,
}

fn ingest_xml(source: &str) -> Result<ConfigurationDocumentFacts, ConfigurationIngestionError> {
    let document_range = ConfigurationSourceRange::new(0, source.len()).map_err(model_error)?;
    let mut pending = vec![PendingFact {
        parent: None,
        route: ConfigurationRoute::root(),
        range: document_range,
        kind: PendingKind::Document(None),
    }];
    let mut reader = Reader::from_str(source);
    reader.config_mut().check_end_names = true;
    let mut stack = Vec::<XmlFrame>::new();
    let mut root_occurrences = HashMap::<String, usize>::new();
    let mut recoveries = Vec::new();
    let mut entity_evidence = Vec::new();

    loop {
        let start = reader.buffer_position() as usize;
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => {
                let start = (reader.error_position() as usize).min(source.len());
                recoveries.push(ConfigurationRecovery::new(
                    ConfigurationRecoveryReason::MalformedSyntax,
                    ConfigurationSourceRange::new(start, source.len()).map_err(model_error)?,
                ));
                break;
            }
        };
        let end = (reader.buffer_position() as usize).min(source.len());
        let range = ConfigurationSourceRange::new(start.min(end), end).map_err(model_error)?;
        match event {
            Event::Start(element) => {
                if let Some(parent) = stack.last_mut() {
                    parent.text_interrupted = true;
                }
                add_xml_element(
                    source,
                    &element,
                    range,
                    &mut pending,
                    &mut stack,
                    &mut root_occurrences,
                    &mut recoveries,
                )?;
            }
            Event::Empty(element) => {
                if let Some(parent) = stack.last_mut() {
                    parent.text_interrupted = true;
                }
                add_xml_element(
                    source,
                    &element,
                    range,
                    &mut pending,
                    &mut stack,
                    &mut root_occurrences,
                    &mut recoveries,
                )?;
                stack.pop();
            }
            Event::End(_) => {
                if stack.pop().is_none() {
                    recoveries.push(ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::MalformedSyntax,
                        range,
                    ));
                }
            }
            Event::Text(text) => {
                let content = text.xml10_content().map_err(|_| {
                    ConfigurationIngestionError::InvalidFactModel(
                        "XML text could not be decoded without expansion".into(),
                    )
                })?;
                let content_range = borrowed_xml_range(source, &text)?;
                add_xml_text(
                    content.trim().is_empty(),
                    content_range,
                    &stack,
                    &mut pending,
                    &mut recoveries,
                )?;
            }
            Event::CData(cdata) => {
                let content = cdata.decode().map_err(|_| {
                    ConfigurationIngestionError::InvalidFactModel(
                        "XML CDATA could not be decoded".into(),
                    )
                })?;
                // The span keeps the section markers: a span must read as a
                // content fragment on its own, and CDATA content alone is not
                // one (`a&b`, `<literal>`).
                add_xml_text(
                    content.trim().is_empty(),
                    range,
                    &stack,
                    &mut pending,
                    &mut recoveries,
                )?;
            }
            Event::GeneralRef(reference) => {
                // A reference is element content: it extends the scalar span
                // so decoding sees it. Only a reference the decoder cannot
                // expand (a DTD entity) leaves the document incomplete.
                add_xml_text(false, range, &stack, &mut pending, &mut recoveries)?;
                if xml_reference_text(&reference).is_none() {
                    entity_evidence.push(range);
                    recoveries.push(ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::UnsupportedScalar,
                        range,
                    ));
                }
            }
            Event::DocType(_) => {
                entity_evidence.push(range);
                recoveries.push(ConfigurationRecovery::new(
                    ConfigurationRecoveryReason::UnsupportedScalar,
                    range,
                ));
            }
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
    }
    if !stack.is_empty() {
        recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::MalformedSyntax,
            document_range,
        ));
    }
    if matches!(pending[0].kind, PendingKind::Document(None)) {
        recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::MalformedSyntax,
            document_range,
        ));
    }
    recoveries.sort_by_key(|item| (item.evidence().start_byte(), item.evidence().end_byte()));
    recoveries.dedup();
    let completeness = if recoveries.is_empty() {
        ConfigurationCompleteness::Complete
    } else {
        ConfigurationCompleteness::Incomplete { recoveries }
    };
    let entity_state = if entity_evidence.is_empty() {
        ConfigurationFeatureState::NotApplicable
    } else {
        ConfigurationFeatureState::Unresolved {
            evidence: entity_evidence,
        }
    };
    ConfigurationDocumentFacts::new(
        ConfigurationFormat::Xml,
        finalize(pending)?,
        completeness,
        ConfigurationFeatureSemantics::new(
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
            entity_state,
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
        ),
    )
    .map_err(model_error)
}

fn add_xml_element(
    source: &str,
    element: &BytesStart<'_>,
    range: ConfigurationSourceRange,
    pending: &mut Vec<PendingFact>,
    stack: &mut Vec<XmlFrame>,
    root_occurrences: &mut HashMap<String, usize>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<(), ConfigurationIngestionError> {
    let name_bytes = element.name();
    let name_range = borrowed_xml_range(source, name_bytes.as_ref())?;
    let name = std::str::from_utf8(name_bytes.as_ref())
        .map_err(|_| ConfigurationIngestionError::InvalidUtf8)?
        .to_owned();
    let (parent, route, occurrence, link) = if let Some(frame) = stack.last_mut() {
        let occurrence = frame.occurrences.entry(name.clone()).or_default();
        *occurrence += 1;
        (
            frame.section,
            frame.route.clone(),
            *occurrence,
            Link::SectionMember,
        )
    } else {
        if !matches!(pending[0].kind, PendingKind::Document(None)) {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::MalformedSyntax,
                range,
            ));
            return Ok(());
        }
        let occurrence = root_occurrences.entry(name.clone()).or_default();
        *occurrence += 1;
        (
            0,
            ConfigurationRoute::root(),
            *occurrence,
            Link::DocumentRoot,
        )
    };
    let route = route.child(ConfigurationRouteSegment::key(
        name.clone(),
        occurrence,
        name_range,
    ));
    let member = pending.len();
    attach(&mut pending[parent].kind, link, member)?;
    pending.push(PendingFact {
        parent: Some(parent),
        route: route.clone(),
        range: name_range,
        kind: PendingKind::Member {
            role: ConfigurationMemberRole::XmlElement,
            key: ConfigurationKey::new(name, name_range),
            value: None,
        },
    });
    let section = pending.len();
    pending.push(PendingFact {
        parent: Some(member),
        route: route.clone(),
        range,
        kind: PendingKind::Section {
            header: None,
            members: Vec::new(),
        },
    });
    if let PendingKind::Member { value, .. } = &mut pending[member].kind {
        *value = Some(section);
    }

    let mut occurrences = HashMap::<String, usize>::new();
    for attribute in element.attributes().with_checks(true) {
        let attribute = match attribute {
            Ok(attribute) => attribute,
            Err(_) => {
                recoveries.push(ConfigurationRecovery::new(
                    ConfigurationRecoveryReason::MalformedSyntax,
                    range,
                ));
                continue;
            }
        };
        let key_range = borrowed_xml_range(source, attribute.key.as_ref())?;
        let value_range = borrowed_xml_range(source, attribute.value.as_ref())?;
        if attribute
            .decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, element.decoder())
            .is_err()
        {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedScalar,
                value_range,
            ));
        }
        let qualified_name = std::str::from_utf8(attribute.key.as_ref())
            .map_err(|_| ConfigurationIngestionError::InvalidUtf8)?;
        let (role, key) = match attribute.key.as_namespace_binding() {
            Some(quick_xml::name::PrefixDeclaration::Default) => {
                (ConfigurationMemberRole::XmlNamespaceDeclaration, "")
            }
            Some(quick_xml::name::PrefixDeclaration::Named(prefix)) => (
                ConfigurationMemberRole::XmlNamespaceDeclaration,
                std::str::from_utf8(prefix)
                    .map_err(|_| ConfigurationIngestionError::InvalidUtf8)?,
            ),
            None => (ConfigurationMemberRole::XmlAttribute, qualified_name),
        };
        let occurrence = occurrences.entry(qualified_name.to_owned()).or_default();
        *occurrence += 1;
        let attribute_route = route.clone().child(ConfigurationRouteSegment::key(
            qualified_name.to_owned(),
            *occurrence,
            key_range,
        ));
        let attribute_member = pending.len();
        if let PendingKind::Section { members, .. } = &mut pending[section].kind {
            members.push(attribute_member);
        }
        pending.push(PendingFact {
            parent: Some(section),
            route: attribute_route.clone(),
            range: key_range,
            kind: PendingKind::Member {
                role,
                key: ConfigurationKey::new(key.to_owned(), key_range),
                value: None,
            },
        });
        let scalar = pending.len();
        pending.push(PendingFact {
            parent: Some(attribute_member),
            route: attribute_route,
            range: value_range,
            kind: PendingKind::Scalar(ConfigurationScalarKind::String),
        });
        if let PendingKind::Member { value, .. } = &mut pending[attribute_member].kind {
            *value = Some(scalar);
        }
    }
    stack.push(XmlFrame {
        section,
        route,
        occurrences: HashMap::new(),
        text_interrupted: false,
    });
    Ok(())
}

fn borrowed_xml_range(
    source: &str,
    bytes: &[u8],
) -> Result<ConfigurationSourceRange, ConfigurationIngestionError> {
    let source_start = source.as_ptr() as usize;
    let source_end = source_start + source.len();
    let bytes_start = bytes.as_ptr() as usize;
    let bytes_end = bytes_start + bytes.len();
    if bytes_start < source_start || bytes_end > source_end {
        return Err(ConfigurationIngestionError::InvalidFactModel(
            "quick-xml returned source evidence outside the input buffer".into(),
        ));
    }
    ConfigurationSourceRange::new(bytes_start - source_start, bytes_end - source_start)
        .map_err(model_error)
}

fn add_xml_text(
    is_whitespace: bool,
    range: ConfigurationSourceRange,
    stack: &[XmlFrame],
    pending: &mut Vec<PendingFact>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<(), ConfigurationIngestionError> {
    if is_whitespace {
        return Ok(());
    }
    let Some(frame) = stack.last() else {
        recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::MalformedSyntax,
            range,
        ));
        return Ok(());
    };
    let has_header = matches!(
        pending[frame.section].kind,
        PendingKind::Section {
            header: Some(_),
            ..
        }
    );
    if has_header {
        if frame.text_interrupted {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedScalar,
                range,
            ));
        } else if let PendingKind::Section {
            header: Some(header),
            ..
        } = &pending[frame.section].kind
        {
            let header = *header;
            let previous = pending[header].range;
            pending[header].range =
                ConfigurationSourceRange::new(previous.start_byte(), range.end_byte())
                    .map_err(model_error)?;
        }
        return Ok(());
    }
    let scalar = pending.len();
    attach(
        &mut pending[frame.section].kind,
        Link::SectionHeader,
        scalar,
    )?;
    pending.push(PendingFact {
        parent: Some(frame.section),
        route: frame.route.clone(),
        range,
        kind: PendingKind::Scalar(ConfigurationScalarKind::String),
    });
    Ok(())
}

/// One YAML subtree waiting to become a fact.
///
/// The adapter walks the tree-sitter tree with this explicit stack rather
/// than with Rust recursion, so a deeply nested authored document cannot
/// exhaust the thread stack.
struct YamlWork<'tree> {
    node: YamlNode<'tree>,
    parent: usize,
    link: Link,
    route: ConfigurationRoute,
}

enum YamlNode<'tree> {
    /// A `block_node` or `flow_node`: optional anchor and tag properties
    /// around one content node, or around nothing at all when only the
    /// properties were authored (`key: !!str`).
    Node(Node<'tree>),
    /// A node the author left implicit and the grammar therefore never
    /// produced: `key:` with nothing after the colon, `-` with nothing after
    /// the dash, or `---` opening an otherwise empty document. YAML resolves
    /// an empty node to null; the evidence is the empty range at the position
    /// the value would have occupied.
    Empty(ConfigurationSourceRange),
    /// One mapping entry: a `block_mapping_pair`, a `flow_pair`, or a bare
    /// `flow_node` inside a flow mapping, which is a key with an empty value
    /// (`{c, d: 1}`). `entry` is the node whose range the member covers.
    Entry {
        entry: Node<'tree>,
        value: Option<Node<'tree>>,
    },
    /// A `flow_pair` used directly as a sequence item: `[k: v]` is a sequence
    /// whose element is a one-entry mapping.
    SinglePairMapping(Node<'tree>),
}

/// The three parts the grammar wraps around every authored YAML node.
struct YamlNodeParts<'tree> {
    anchor: Option<Node<'tree>>,
    tag: Option<Node<'tree>>,
    content: Option<Node<'tree>>,
}

fn yaml_node_parts(node: Node<'_>) -> YamlNodeParts<'_> {
    let mut parts = YamlNodeParts {
        anchor: None,
        tag: None,
        content: None,
    };
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "anchor" => parts.anchor = Some(child),
            "tag" => parts.tag = Some(child),
            "comment" => {}
            _ if child.is_error() || child.is_missing() => {}
            _ => parts.content = Some(child),
        }
    }
    parts
}

/// What the grammar found inside a node, as the shape a tag must agree with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum YamlShape {
    Scalar,
    Sequence,
    Mapping,
    Alias,
}

enum YamlTagResolution {
    /// A core-schema scalar tag on a scalar: the kind it names wins over the
    /// grammar's plain-scalar resolution (`!!str 123` is a string).
    Scalar(ConfigurationScalarKind),
    /// `!!seq` on a sequence or `!!map` on a mapping: the shape was already
    /// what the tag names.
    Collection,
    /// A local tag (`!Ref`), a named-handle tag (`!e!foo`), a non-core
    /// `tag:yaml.org` type (`!!binary`, `!!timestamp`), or a core tag on a
    /// shape it cannot type. The application that consumes the document
    /// defines what the value means, so the fact layer leaves it unresolved.
    Unresolved,
}

/// YAML 1.2 core-schema tags, in their shorthand and verbatim spellings.
/// The grammar emits a tag as one opaque token, so the whole token is the
/// structure available; each entry is compared as a complete token.
const YAML_CORE_SCALAR_TAGS: [(&str, &str, ConfigurationScalarKind); 5] = [
    (
        "!!str",
        "!<tag:yaml.org,2002:str>",
        ConfigurationScalarKind::String,
    ),
    (
        "!!int",
        "!<tag:yaml.org,2002:int>",
        ConfigurationScalarKind::Integer,
    ),
    (
        "!!float",
        "!<tag:yaml.org,2002:float>",
        ConfigurationScalarKind::Decimal,
    ),
    (
        "!!bool",
        "!<tag:yaml.org,2002:bool>",
        ConfigurationScalarKind::Boolean,
    ),
    (
        "!!null",
        "!<tag:yaml.org,2002:null>",
        ConfigurationScalarKind::Null,
    ),
];

/// The prefix YAML binds to the `!!` handle unless a `%TAG` directive rebinds it.
const YAML_NAMESPACE_PREFIX: &str = "tag:yaml.org,2002:";

/// `secondary_handle_is_yaml` is false when the document's `%TAG !! prefix`
/// directive rebinds the `!!` handle away from the YAML namespace, in which
/// case `!!int` is an application tag and only the verbatim spelling names
/// the core type.
fn yaml_tag_resolution(
    tag: &str,
    shape: YamlShape,
    secondary_handle_is_yaml: bool,
) -> YamlTagResolution {
    let names = |shorthand: &str, verbatim: &str| {
        (secondary_handle_is_yaml && tag == shorthand) || tag == verbatim
    };
    match shape {
        YamlShape::Scalar => YAML_CORE_SCALAR_TAGS
            .iter()
            .find(|(shorthand, verbatim, _)| names(shorthand, verbatim))
            .map_or(YamlTagResolution::Unresolved, |(_, _, kind)| {
                YamlTagResolution::Scalar(*kind)
            }),
        YamlShape::Sequence if names("!!seq", "!<tag:yaml.org,2002:seq>") => {
            YamlTagResolution::Collection
        }
        YamlShape::Mapping if names("!!map", "!<tag:yaml.org,2002:map>") => {
            YamlTagResolution::Collection
        }
        YamlShape::Sequence | YamlShape::Mapping | YamlShape::Alias => {
            YamlTagResolution::Unresolved
        }
    }
}

/// Exact ranges of every capability construct the document authors, gathered
/// during the walk and folded into [`ConfigurationFeatureSemantics`] once the
/// arena is complete.
#[derive(Default)]
struct YamlFeatureEvidence {
    anchors: Vec<ConfigurationSourceRange>,
    aliases: Vec<ConfigurationSourceRange>,
    merge_keys: Vec<ConfigurationSourceRange>,
    resolved_tags: Vec<ConfigurationSourceRange>,
    unresolved_tags: Vec<ConfigurationSourceRange>,
}

impl YamlFeatureEvidence {
    fn into_semantics(self) -> ConfigurationFeatureSemantics {
        fn authored(evidence: Vec<ConfigurationSourceRange>) -> ConfigurationFeatureState {
            if evidence.is_empty() {
                ConfigurationFeatureState::NotApplicable
            } else {
                ConfigurationFeatureState::Authored { evidence }
            }
        }
        fn unresolved(evidence: Vec<ConfigurationSourceRange>) -> ConfigurationFeatureState {
            if evidence.is_empty() {
                ConfigurationFeatureState::NotApplicable
            } else {
                ConfigurationFeatureState::Unresolved { evidence }
            }
        }
        let tags = if self.unresolved_tags.is_empty() {
            authored(self.resolved_tags)
        } else {
            ConfigurationFeatureState::Unresolved {
                evidence: self.unresolved_tags,
            }
        };
        ConfigurationFeatureSemantics::new(
            // An anchor labels a node the arena represents in full.
            authored(self.anchors),
            // An alias is authored as a reference and never expanded here.
            unresolved(self.aliases),
            // YAML defines no include construct; an `!include`-style local tag
            // is an unresolved tag, because its meaning is the consuming
            // application's, not the format's.
            ConfigurationFeatureState::NotApplicable,
            // YAML defines no interpolation; `${VAR}` inside a scalar is an
            // application convention that the effective-configuration layer
            // interprets with knowledge of the consuming framework.
            ConfigurationFeatureState::NotApplicable,
            // A `<<` merge key is authored, and the merge is not applied here.
            unresolved(self.merge_keys),
            tags,
        )
    }
}

struct YamlIngestion<'source> {
    source: &'source str,
    pending: Vec<PendingFact>,
    recoveries: Vec<ConfigurationRecovery>,
    features: YamlFeatureEvidence,
    /// Whether `!!` still means the YAML namespace in the ingested document.
    secondary_handle_is_yaml: bool,
}

fn ingest_yaml(source: &str) -> Result<ConfigurationDocumentFacts, ConfigurationIngestionError> {
    let tree = parse_tree(&tree_sitter_yaml::LANGUAGE.into(), "YAML", source)?;
    let root = tree.root_node();
    // A YAML stream is its whole buffer; the grammar's stream node shrinks to
    // the authored tokens and is empty for a blank file.
    let document_range = ConfigurationSourceRange::new(0, source.len()).map_err(model_error)?;
    let mut ingestion = YamlIngestion {
        source,
        pending: vec![PendingFact {
            parent: None,
            route: ConfigurationRoute::root(),
            range: document_range,
            kind: PendingKind::Document(None),
        }],
        // Comments are authored YAML, so only recovered and missing nodes are
        // malformed syntax.
        recoveries: collect_recoveries(root, |node| node.is_error() || node.is_missing())?,
        features: YamlFeatureEvidence::default(),
        secondary_handle_is_yaml: true,
    };
    // On a fatal error the grammar stops consuming input; whatever follows the
    // recovered root was never parsed and must not read as a clean absence.
    if root.end_byte() < source.len() && !source[root.end_byte()..].trim().is_empty() {
        ingestion.recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::MalformedSyntax,
            ConfigurationSourceRange::new(root.end_byte(), source.len()).map_err(model_error)?,
        ));
    }
    if root.kind() == "stream" {
        let mut cursor = root.walk();
        let mut documents = root
            .named_children(&mut cursor)
            .filter(|node| node.kind() == "document");
        match documents.next() {
            Some(first) => {
                ingestion.secondary_handle_is_yaml = yaml_secondary_handle_is_yaml(source, first)?;
                let mut stack = vec![YamlWork {
                    node: yaml_document_node(first),
                    parent: 0,
                    link: Link::DocumentRoot,
                    route: ConfigurationRoute::root(),
                }];
                while let Some(work) = stack.pop() {
                    ingestion.add(work, &mut stack)?;
                }
            }
            // An empty stream is well-formed YAML with no document at all, so
            // there is nothing the single-root model can present as its root.
            None => ingestion.recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedConstruct,
                document_range,
            )),
        }
        // The fact model roots one document. Every later document in the
        // stream is well-formed authored evidence it cannot represent, so the
        // first document's facts are retained and the rest are a typed gap.
        for extra in documents {
            ingestion.recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedConstruct,
                source_range(extra)?,
            ));
        }
    } else {
        assert!(
            root.is_error(),
            "tree-sitter-yaml roots are streams or recovered errors, not {}",
            root.kind()
        );
    }
    let YamlIngestion {
        pending,
        mut recoveries,
        features,
        ..
    } = ingestion;
    recoveries.sort_by_key(|recovery| {
        (
            recovery.evidence().start_byte(),
            recovery.evidence().end_byte(),
        )
    });
    recoveries.dedup();
    let completeness = if recoveries.is_empty() {
        ConfigurationCompleteness::Complete
    } else {
        ConfigurationCompleteness::Incomplete { recoveries }
    };
    ConfigurationDocumentFacts::new(
        ConfigurationFormat::Yaml,
        finalize(pending)?,
        completeness,
        features.into_semantics(),
    )
    .map_err(model_error)
}

/// Whether the document's `%TAG` directives leave `!!` bound to the YAML
/// namespace. The grammar exposes each directive's handle and prefix as their
/// own nodes, so the check compares whole tokens.
fn yaml_secondary_handle_is_yaml(
    source: &str,
    document: Node<'_>,
) -> Result<bool, ConfigurationIngestionError> {
    let mut cursor = document.walk();
    for directive in document
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "tag_directive")
    {
        let mut parts = directive.walk();
        let mut handle = None;
        let mut prefix = None;
        for part in directive.named_children(&mut parts) {
            match part.kind() {
                "tag_handle" => handle = Some(token_text(source, part)?),
                "tag_prefix" => prefix = Some(token_text(source, part)?),
                _ => {}
            }
        }
        if handle == Some("!!") && prefix != Some(YAML_NAMESPACE_PREFIX) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The node a `document` holds, or the empty node an explicit `---` opens.
fn yaml_document_node(document: Node<'_>) -> YamlNode<'_> {
    let mut cursor = document.walk();
    document
        .named_children(&mut cursor)
        .find(|child| matches!(child.kind(), "block_node" | "flow_node"))
        .map_or_else(
            || YamlNode::Empty(empty_range_at(document.end_byte())),
            YamlNode::Node,
        )
}

fn empty_range_at(position: usize) -> ConfigurationSourceRange {
    ConfigurationSourceRange::new(position, position)
        .expect("an empty range at one position is always ordered")
}

impl YamlIngestion<'_> {
    /// Map one work item onto the shared fact model.
    ///
    /// As in the JSON adapter, the parent link is recorded only once the item
    /// maps to a fact, so a recovered subtree contributes typed evidence and
    /// no dangling child id.
    fn add<'tree>(
        &mut self,
        work: YamlWork<'tree>,
        stack: &mut Vec<YamlWork<'tree>>,
    ) -> Result<(), ConfigurationIngestionError> {
        let id = self.pending.len();
        let mut children = Vec::new();
        let (range, kind) = match work.node {
            YamlNode::Empty(range) => (range, PendingKind::Scalar(ConfigurationScalarKind::Null)),
            YamlNode::Node(node) => {
                let range = source_range(node)?;
                let parts = yaml_node_parts(node);
                if let Some(anchor) = parts.anchor {
                    self.features.anchors.push(source_range(anchor)?);
                }
                let shape = match parts.content.map(|content| content.kind()) {
                    Some("block_mapping" | "flow_mapping") => YamlShape::Mapping,
                    Some("block_sequence" | "flow_sequence") => YamlShape::Sequence,
                    Some("alias") => YamlShape::Alias,
                    // A node with only properties (`key: !!str`) is an empty
                    // scalar the tag types.
                    Some(_) | None => YamlShape::Scalar,
                };
                let tagged_kind = match parts.tag {
                    Some(tag) => {
                        let tag_range = source_range(tag)?;
                        match yaml_tag_resolution(
                            token_text(self.source, tag)?,
                            shape,
                            self.secondary_handle_is_yaml,
                        ) {
                            YamlTagResolution::Scalar(kind) => {
                                self.features.resolved_tags.push(tag_range);
                                Some(kind)
                            }
                            YamlTagResolution::Collection => {
                                self.features.resolved_tags.push(tag_range);
                                None
                            }
                            YamlTagResolution::Unresolved => {
                                self.features.unresolved_tags.push(tag_range);
                                Some(ConfigurationScalarKind::Opaque)
                            }
                        }
                    }
                    None => None,
                };
                let kind = match parts.content {
                    Some(content) if shape == YamlShape::Mapping => {
                        self.queue_mapping_entries(content, id, &work.route, &mut children)?;
                        PendingKind::Object(Vec::new())
                    }
                    Some(content) if shape == YamlShape::Sequence => {
                        self.queue_sequence_items(content, id, &work.route, &mut children)?;
                        PendingKind::Sequence(Vec::new())
                    }
                    Some(content) if shape == YamlShape::Alias => {
                        // The alias token is authored; the node it names is
                        // not expanded into this arena.
                        self.features.aliases.push(source_range(content)?);
                        PendingKind::Scalar(tagged_kind.unwrap_or(ConfigurationScalarKind::Opaque))
                    }
                    Some(content) => {
                        PendingKind::Scalar(tagged_kind.unwrap_or(yaml_scalar_kind(content)))
                    }
                    None => {
                        PendingKind::Scalar(tagged_kind.unwrap_or(ConfigurationScalarKind::Null))
                    }
                };
                (range, kind)
            }
            YamlNode::Entry { entry, value } => {
                // The mapping arm queues every entry with its own decoded key
                // segment, so the authored key never needs a second decode.
                let Some(segment) = work.route.segments().last() else {
                    unreachable!(
                        "a YAML mapping entry is only queued with its own key route segment"
                    );
                };
                let ConfigurationRouteSelector::Key { name, .. } = segment.selector() else {
                    unreachable!("a YAML mapping entry route segment is always an authored key");
                };
                let key = ConfigurationKey::new(name.clone(), segment.evidence());
                let entry_range = source_range(entry)?;
                children.push(YamlWork {
                    node: value.map_or_else(
                        || YamlNode::Empty(empty_range_at(entry_range.end_byte())),
                        YamlNode::Node,
                    ),
                    parent: id,
                    link: Link::MemberValue,
                    route: work.route.clone(),
                });
                (
                    entry_range,
                    PendingKind::Member {
                        // A YAML mapping is the same ordered key/value
                        // container a JSON object is; YAML is a superset of
                        // JSON and `{"a": 1}` is authored identically in both.
                        role: ConfigurationMemberRole::ObjectMember,
                        key,
                        value: None,
                    },
                )
            }
            YamlNode::SinglePairMapping(pair) => {
                let range = source_range(pair)?;
                let (key_text, key_range) =
                    self.yaml_key(pair.child_by_field_name("key"), range)?;
                children.push(YamlWork {
                    node: YamlNode::Entry {
                        entry: pair,
                        value: pair.child_by_field_name("value"),
                    },
                    parent: id,
                    link: Link::ObjectMember,
                    route: work
                        .route
                        .clone()
                        .child(ConfigurationRouteSegment::key(key_text, 1, key_range)),
                });
                (range, PendingKind::Object(Vec::new()))
            }
        };
        attach(&mut self.pending[work.parent].kind, work.link, id)?;
        self.pending.push(PendingFact {
            parent: Some(work.parent),
            route: work.route,
            range,
            kind,
        });
        // The stack is LIFO, so queueing in reverse keeps authored order.
        stack.extend(children.into_iter().rev());
        Ok(())
    }

    fn queue_mapping_entries<'tree>(
        &mut self,
        mapping: Node<'tree>,
        parent: usize,
        route: &ConfigurationRoute,
        children: &mut Vec<YamlWork<'tree>>,
    ) -> Result<(), ConfigurationIngestionError> {
        let mut occurrences = HashMap::<String, usize>::new();
        let mut cursor = mapping.walk();
        for child in mapping.named_children(&mut cursor) {
            let (entry, key, value) = match child.kind() {
                "block_mapping_pair" | "flow_pair" => (
                    child,
                    child.child_by_field_name("key"),
                    child.child_by_field_name("value"),
                ),
                // A bare node inside a flow mapping is a key whose value the
                // author left empty: `{c, d: 1}`.
                "flow_node" => (child, Some(child), None),
                // Comments are authored extras; recovered nodes were already
                // collected as malformed syntax.
                _ => continue,
            };
            let (key_text, key_range) = self.yaml_key(key, source_range(entry)?)?;
            let occurrence = occurrences.entry(key_text.clone()).or_default();
            *occurrence += 1;
            children.push(YamlWork {
                node: YamlNode::Entry { entry, value },
                parent,
                link: Link::ObjectMember,
                route: route.clone().child(ConfigurationRouteSegment::key(
                    key_text,
                    *occurrence,
                    key_range,
                )),
            });
        }
        Ok(())
    }

    fn queue_sequence_items<'tree>(
        &mut self,
        sequence: Node<'tree>,
        parent: usize,
        route: &ConfigurationRoute,
        children: &mut Vec<YamlWork<'tree>>,
    ) -> Result<(), ConfigurationIngestionError> {
        let mut cursor = sequence.walk();
        // Comments are grammar extras and hold no element position; every
        // other child occupies one, so a recovered element keeps the authored
        // indexes of the elements after it.
        for (index, child) in sequence
            .named_children(&mut cursor)
            .filter(|node| node.kind() != "comment")
            .enumerate()
        {
            let node = match child.kind() {
                // `- value`: the item is its node, or empty after the dash.
                "block_sequence_item" => {
                    let mut item_cursor = child.walk();
                    child
                        .named_children(&mut item_cursor)
                        .find(|node| matches!(node.kind(), "block_node" | "flow_node"))
                        .map_or_else(
                            || YamlNode::Empty(empty_range_at(child.end_byte())),
                            YamlNode::Node,
                        )
                }
                "flow_node" => YamlNode::Node(child),
                "flow_pair" => YamlNode::SinglePairMapping(child),
                _ => continue,
            };
            let range = match &node {
                YamlNode::Empty(range) => *range,
                YamlNode::Node(node) | YamlNode::SinglePairMapping(node) => source_range(*node)?,
                YamlNode::Entry { .. } => {
                    unreachable!("a sequence item is never queued as a mapping entry")
                }
            };
            children.push(YamlWork {
                node,
                parent,
                link: Link::SequenceItem,
                route: route
                    .clone()
                    .child(ConfigurationRouteSegment::index(index, range)),
            });
        }
        Ok(())
    }

    /// The authored text and exact range of one mapping key.
    ///
    /// A single-line plain scalar is its own text: it has no escapes, and the
    /// grammar's token already excludes the surrounding indicators. A quoted
    /// scalar, a block scalar, and the multi-line plain scalar only an
    /// explicit `? ` key can author are decoded by the maintained YAML parser,
    /// so escapes, doubled quotes, and line folding follow the specification
    /// rather than a local decoder; a token it rejects keeps its authored
    /// bytes as text and is typed recovery evidence. A plain null spelling
    /// (`~`, `null`) has no string value, so its spelling is its textual
    /// identity. An alias key keeps its authored `*name` and is unresolved
    /// alias state. A collection key keeps its authored bytes as text, and the
    /// structure inside it is an unsupported construct because the model's
    /// keys are text. A missing key (a pair the grammar recovered around) is
    /// the empty key at the entry's start.
    fn yaml_key(
        &mut self,
        key: Option<Node<'_>>,
        entry_range: ConfigurationSourceRange,
    ) -> Result<(String, ConfigurationSourceRange), ConfigurationIngestionError> {
        let Some(key) = key else {
            return Ok((String::new(), empty_range_at(entry_range.start_byte())));
        };
        let key_range = source_range(key)?;
        let parts = yaml_node_parts(key);
        if let Some(anchor) = parts.anchor {
            self.features.anchors.push(source_range(anchor)?);
        }
        let Some(content) = parts.content else {
            if let Some(tag) = parts.tag {
                self.record_tag(tag, YamlShape::Scalar)?;
            }
            return Ok((String::new(), key_range));
        };
        let text = match content.kind() {
            "plain_scalar" | "single_quote_scalar" | "double_quote_scalar" | "block_scalar" => {
                let token = token_text(self.source, content)?;
                // The YAML 1.1 merge key is the plain scalar `<<`; the fact
                // layer records the entry and leaves the merge unapplied.
                if content.kind() == "plain_scalar" && token == "<<" {
                    self.features.merge_keys.push(key_range);
                }
                if let Some(tag) = parts.tag {
                    self.record_tag(tag, YamlShape::Scalar)?;
                }
                // A plain token is re-read only when it spans lines: out of
                // its context a single-line plain scalar ending in `:` would
                // read as a mapping, while its text is simply the token.
                let single_line_plain = content.kind() == "plain_scalar"
                    && content.start_position().row == content.end_position().row;
                let decoded = if single_line_plain {
                    Ok(token.to_owned())
                } else {
                    serde_saphyr::from_str::<String>(token)
                };
                match decoded {
                    Ok(text) => text,
                    Err(_) => {
                        self.recoveries.push(ConfigurationRecovery::new(
                            ConfigurationRecoveryReason::UnsupportedScalar,
                            key_range,
                        ));
                        token.to_owned()
                    }
                }
            }
            "alias" => {
                self.features.aliases.push(source_range(content)?);
                if let Some(tag) = parts.tag {
                    self.record_tag(tag, YamlShape::Alias)?;
                }
                token_text(self.source, content)?.to_owned()
            }
            "block_mapping" | "flow_mapping" | "block_sequence" | "flow_sequence" => {
                let shape = if content.kind().ends_with("mapping") {
                    YamlShape::Mapping
                } else {
                    YamlShape::Sequence
                };
                if let Some(tag) = parts.tag {
                    self.record_tag(tag, shape)?;
                }
                self.recoveries.push(ConfigurationRecovery::new(
                    ConfigurationRecoveryReason::UnsupportedConstruct,
                    key_range,
                ));
                token_text(self.source, content)?.to_owned()
            }
            other => {
                return Err(ConfigurationIngestionError::InvalidFactModel(format!(
                    "tree-sitter-yaml produced an unexpected key node {other:?}"
                )));
            }
        };
        Ok((text, key_range))
    }

    fn record_tag(
        &mut self,
        tag: Node<'_>,
        shape: YamlShape,
    ) -> Result<(), ConfigurationIngestionError> {
        let tag_range = source_range(tag)?;
        match yaml_tag_resolution(
            token_text(self.source, tag)?,
            shape,
            self.secondary_handle_is_yaml,
        ) {
            YamlTagResolution::Scalar(_) | YamlTagResolution::Collection => {
                self.features.resolved_tags.push(tag_range);
            }
            YamlTagResolution::Unresolved => self.features.unresolved_tags.push(tag_range),
        }
        Ok(())
    }
}

/// The scalar kind the grammar resolved for one content node.
///
/// A plain scalar carries its YAML 1.2 core-schema resolution as a typed
/// child, so `true` is a boolean, `~` is null, `0x1F` is an integer, and `yes`
/// is a string. Quoted and block scalars are always strings.
fn yaml_scalar_kind(content: Node<'_>) -> ConfigurationScalarKind {
    match content.kind() {
        "plain_scalar" => {
            let mut cursor = content.walk();
            let resolved = content
                .named_children(&mut cursor)
                .find(|child| child.kind().ends_with("_scalar"))
                .map(|child| child.kind());
            match resolved {
                Some("integer_scalar") => ConfigurationScalarKind::Integer,
                Some("float_scalar") => ConfigurationScalarKind::Decimal,
                Some("boolean_scalar") => ConfigurationScalarKind::Boolean,
                Some("null_scalar") => ConfigurationScalarKind::Null,
                Some("string_scalar") => ConfigurationScalarKind::String,
                // The grammar's optional legacy schema names timestamps; the
                // format-neutral registry does not, as with TOML date-times.
                Some("timestamp_scalar") => ConfigurationScalarKind::Opaque,
                Some(_) | None => ConfigurationScalarKind::Opaque,
            }
        }
        "single_quote_scalar" | "double_quote_scalar" | "block_scalar" => {
            ConfigurationScalarKind::String
        }
        _ => ConfigurationScalarKind::Opaque,
    }
}

/// One HOCON subtree waiting to become a fact, walked with an explicit stack.
struct HoconWork<'tree> {
    node: HoconNode<'tree>,
    parent: usize,
    link: Link,
    route: ConfigurationRoute,
    range: ConfigurationSourceRange,
}

enum HoconNode<'tree> {
    /// A braced `object`, or the `document` itself when the root braces are
    /// omitted: both hold `field` and `include` children.
    Object(Node<'tree>),
    /// The member that path element `element` of `field` names. Its key
    /// segment is already in the work item's route.
    Member { field: Node<'tree>, element: usize },
    /// The object that a dotted path implies after element `element - 1`:
    /// `a.b = 1` authors member `a` whose value is an object holding `b`.
    ImpliedObject { field: Node<'tree>, element: usize },
    /// A `value` node: one piece, or several concatenated on one line.
    Value(Node<'tree>),
}

/// Byte ranges of the HOCON constructs whose effect on the effective
/// configuration this authored-fact layer leaves unresolved.
#[derive(Default)]
struct HoconFeatureEvidence {
    includes: Vec<ConfigurationSourceRange>,
    interpolation: Vec<ConfigurationSourceRange>,
    format_merge: Vec<ConfigurationSourceRange>,
}

impl HoconFeatureEvidence {
    fn into_semantics(self) -> ConfigurationFeatureSemantics {
        fn state(mut evidence: Vec<ConfigurationSourceRange>) -> ConfigurationFeatureState {
            if evidence.is_empty() {
                ConfigurationFeatureState::NotApplicable
            } else {
                evidence.sort();
                evidence.dedup();
                ConfigurationFeatureState::Unresolved { evidence }
            }
        }
        ConfigurationFeatureSemantics::new(
            ConfigurationFeatureState::NotApplicable,
            ConfigurationFeatureState::NotApplicable,
            state(self.includes),
            state(self.interpolation),
            state(self.format_merge),
            ConfigurationFeatureState::NotApplicable,
        )
    }
}

/// Cache compatibility identity for the HOCON adapter and its live grammar.
pub fn hocon_configuration_adapter_epoch() -> String {
    grammar_adapter_epoch(
        b"bifrost-configuration-hocon-adapter\n",
        HOCON_ADAPTER_SCHEMA_VERSION,
        tree_sitter_hocon::GRAMMAR_VERSION.as_bytes(),
        &tree_sitter_hocon::LANGUAGE.into(),
    )
}

/// Ingest a Lightbend HOCON document through brokk-tree-sitter-hocon.
///
/// The root is the document's braced object or array, or, when the root
/// braces are omitted, an object spanning the whole document. A dotted path
/// authors one member per element, each holding an implied object, the shape
/// TOML's dotted keys produce: `akka.remote.port = 1` routes as
/// `["akka","remote","port"]`, and every element's key evidence is that
/// element's own bytes. A repeated key keeps its same-key occurrence ordinal.
///
/// Facts describe authored source only. HOCON merges a repeated object key,
/// appends with `+=`, splices `include` files and expands `${...}`; each is
/// recorded as unresolved feature evidence for the effective layer, never
/// applied. A concatenated scalar (`10 s`, `foo ${bar}`) is one string
/// scalar whose evidence covers every piece, `Opaque` when it holds a
/// substitution. Object or array concatenation (`${base} { x = 1 }`) is an
/// effective merge the single-value member cannot represent, so it is typed
/// `UnsupportedConstruct` recovery and the member keeps no value.
fn ingest_hocon(source: &str) -> Result<ConfigurationDocumentFacts, ConfigurationIngestionError> {
    let tree = parse_tree(&tree_sitter_hocon::LANGUAGE.into(), "HOCON", source)?;
    let root = tree.root_node();
    let document_range = source_range(root)?;
    let mut recoveries = collect_recoveries(root, |node| node.is_error() || node.is_missing())?;
    let mut features = HoconFeatureEvidence::default();
    let mut pending = vec![PendingFact {
        parent: None,
        route: ConfigurationRoute::root(),
        range: document_range,
        kind: PendingKind::Document(None),
    }];
    let mut cursor = root.walk();
    let braced = root
        .named_children(&mut cursor)
        .find(|node| matches!(node.kind(), "object" | "array"));
    let mut stack = vec![HoconWork {
        node: match braced {
            Some(node) if node.kind() == "object" => HoconNode::Object(node),
            // A root array is a value the grammar did not wrap.
            Some(node) => HoconNode::Value(node),
            None => HoconNode::Object(root),
        },
        parent: 0,
        link: Link::DocumentRoot,
        route: ConfigurationRoute::root(),
        range: braced.map_or(Ok(document_range), source_range)?,
    }];
    while let Some(work) = stack.pop() {
        add_hocon_node(
            source,
            work,
            &mut pending,
            &mut stack,
            &mut recoveries,
            &mut features,
        )?;
    }
    recoveries.sort_by_key(|recovery| {
        (
            recovery.evidence().start_byte(),
            recovery.evidence().end_byte(),
        )
    });
    recoveries.dedup();
    let completeness = if recoveries.is_empty() {
        ConfigurationCompleteness::Complete
    } else {
        ConfigurationCompleteness::Incomplete { recoveries }
    };
    ConfigurationDocumentFacts::new(
        ConfigurationFormat::Hocon,
        finalize(pending)?,
        completeness,
        features.into_semantics(),
    )
    .map_err(model_error)
}

fn add_hocon_node<'tree>(
    source: &str,
    work: HoconWork<'tree>,
    pending: &mut Vec<PendingFact>,
    stack: &mut Vec<HoconWork<'tree>>,
    recoveries: &mut Vec<ConfigurationRecovery>,
    features: &mut HoconFeatureEvidence,
) -> Result<(), ConfigurationIngestionError> {
    let id = pending.len();
    let mut children = Vec::new();
    let kind = match work.node {
        HoconNode::Object(object) => {
            let mut occurrences = HashMap::<String, usize>::new();
            let mut cursor = object.walk();
            for member in object.named_children(&mut cursor) {
                match member.kind() {
                    "field" => {
                        let Some(element) = hocon_path_elements(member).next() else {
                            unreachable!("a HOCON path has at least one element");
                        };
                        let key_range = source_range(element)?;
                        let key = hocon_key_text(source, element, recoveries)?;
                        let occurrence = occurrences.entry(key.clone()).or_default();
                        *occurrence += 1;
                        // A repeated key merges with, or replaces, the earlier
                        // member in the effective configuration.
                        if *occurrence > 1 {
                            features.format_merge.push(key_range);
                        }
                        children.push(HoconWork {
                            node: HoconNode::Member {
                                field: member,
                                element: 0,
                            },
                            parent: id,
                            link: Link::ObjectMember,
                            route: work.route.clone().child(ConfigurationRouteSegment::key(
                                key,
                                *occurrence,
                                key_range,
                            )),
                            range: source_range(member)?,
                        });
                    }
                    "include" => features.includes.push(source_range(member)?),
                    // Comments hold no member, and error nodes are already
                    // recovery evidence.
                    _ => {}
                }
            }
            PendingKind::Object(Vec::new())
        }
        HoconNode::Member { field, element } => {
            let Some(segment) = work.route.segments().last() else {
                unreachable!("a HOCON member is only queued with its own key route segment");
            };
            let ConfigurationRouteSelector::Key { name, .. } = segment.selector() else {
                unreachable!("a HOCON member route segment is always an authored key");
            };
            let key = ConfigurationKey::new(name.clone(), segment.evidence());
            match hocon_path_elements(field).nth(element + 1) {
                Some(next) => children.push(HoconWork {
                    node: HoconNode::ImpliedObject {
                        field,
                        element: element + 1,
                    },
                    parent: id,
                    link: Link::MemberValue,
                    route: work.route.clone(),
                    range: ConfigurationSourceRange::new(next.start_byte(), field.end_byte())
                        .map_err(model_error)?,
                }),
                None => {
                    if field
                        .child_by_field_name("operator")
                        .is_some_and(|operator| operator.kind() == "+=")
                    {
                        features.format_merge.push(source_range(field)?);
                    }
                    if let Some(value) = field.child_by_field_name("value") {
                        children.push(HoconWork {
                            node: HoconNode::Value(value),
                            parent: id,
                            link: Link::MemberValue,
                            route: work.route.clone(),
                            range: source_range(value)?,
                        });
                    }
                }
            }
            PendingKind::Member {
                role: ConfigurationMemberRole::ObjectMember,
                key,
                value: None,
            }
        }
        HoconNode::ImpliedObject { field, element } => {
            let Some(path_element) = hocon_path_elements(field).nth(element) else {
                unreachable!("an implied HOCON object is only queued for an authored element");
            };
            let key_range = source_range(path_element)?;
            let key = hocon_key_text(source, path_element, recoveries)?;
            children.push(HoconWork {
                node: HoconNode::Member { field, element },
                parent: id,
                link: Link::ObjectMember,
                route: work
                    .route
                    .clone()
                    .child(ConfigurationRouteSegment::key(key, 1, key_range)),
                range: work.range,
            });
            PendingKind::Object(Vec::new())
        }
        HoconNode::Value(value) => {
            let mut cursor = value.walk();
            let pieces = if value.kind() == "value" {
                value
                    .named_children(&mut cursor)
                    .filter(|piece| piece.kind() != "comment")
                    .collect::<Vec<_>>()
            } else {
                // The root array is its own single piece.
                vec![value]
            };
            for piece in &pieces {
                if piece.kind() == "substitution" {
                    features.interpolation.push(source_range(*piece)?);
                }
            }
            match pieces.as_slice() {
                [piece] if piece.kind() == "object" => {
                    stack.push(HoconWork {
                        node: HoconNode::Object(*piece),
                        ..work
                    });
                    return Ok(());
                }
                [piece] if piece.kind() == "array" => {
                    let mut cursor = piece.walk();
                    for (index, item) in piece
                        .named_children(&mut cursor)
                        .filter(|item| item.kind() == "value")
                        .enumerate()
                    {
                        let range = source_range(item)?;
                        children.push(HoconWork {
                            node: HoconNode::Value(item),
                            parent: id,
                            link: Link::SequenceItem,
                            route: work
                                .route
                                .clone()
                                .child(ConfigurationRouteSegment::index(index, range)),
                            range,
                        });
                    }
                    PendingKind::Sequence(Vec::new())
                }
                [piece] => PendingKind::Scalar(hocon_scalar_kind(source, *piece, recoveries)?),
                pieces
                    if pieces
                        .iter()
                        .any(|piece| matches!(piece.kind(), "object" | "array")) =>
                {
                    features.format_merge.push(work.range);
                    recoveries.push(ConfigurationRecovery::new(
                        ConfigurationRecoveryReason::UnsupportedConstruct,
                        work.range,
                    ));
                    return Ok(());
                }
                pieces => {
                    let mut kind = ConfigurationScalarKind::String;
                    for piece in pieces {
                        if hocon_scalar_kind(source, *piece, recoveries)?
                            == ConfigurationScalarKind::Opaque
                        {
                            kind = ConfigurationScalarKind::Opaque;
                        }
                    }
                    PendingKind::Scalar(kind)
                }
            }
        }
    };
    attach(&mut pending[work.parent].kind, work.link, id)?;
    pending.push(PendingFact {
        parent: Some(work.parent),
        route: work.route,
        range: work.range,
        kind,
    });
    stack.extend(children.into_iter().rev());
    Ok(())
}

fn hocon_path_elements(field: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let Some(path) = field.child_by_field_name("key") else {
        unreachable!("a HOCON field always has a key path");
    };
    let mut cursor = path.walk();
    path.named_children(&mut cursor)
        .filter(|element| element.kind() == "path_element")
        .collect::<Vec<_>>()
        .into_iter()
}

/// The scalar kind of one value piece. A quoted string the JSON string
/// decoder rejects (an invalid escape) is typed recovery evidence and an
/// `Opaque` scalar, as in the JSON adapter.
fn hocon_scalar_kind(
    source: &str,
    piece: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<ConfigurationScalarKind, ConfigurationIngestionError> {
    Ok(match piece.kind() {
        "string" => {
            if serde_json::from_str::<String>(token_text(source, piece)?).is_ok() {
                ConfigurationScalarKind::String
            } else {
                recoveries.push(ConfigurationRecovery::new(
                    ConfigurationRecoveryReason::UnsupportedScalar,
                    source_range(piece)?,
                ));
                ConfigurationScalarKind::Opaque
            }
        }
        "multiline_string" | "unquoted_string" => ConfigurationScalarKind::String,
        // The grammar's number token is a JSON number; its spelling is the
        // only structure that separates an integer from a decimal.
        "number" => {
            if token_text(source, piece)?.contains(['.', 'e', 'E']) {
                ConfigurationScalarKind::Decimal
            } else {
                ConfigurationScalarKind::Integer
            }
        }
        "true" | "false" => ConfigurationScalarKind::Boolean,
        "null" => ConfigurationScalarKind::Null,
        // The effective value of a substitution is unknown here.
        "substitution" => ConfigurationScalarKind::Opaque,
        // An error node inside a value is already recovery evidence.
        _ => ConfigurationScalarKind::Opaque,
    })
}

/// The authored text of one path element. Its pieces are joined with the
/// whitespace between them, which the specification keeps as part of the
/// key. A key the grammar continued onto another line is malformed: a
/// newline ends a HOCON key. A quoted piece the JSON string decoder rejects
/// keeps its authored element text as recovery evidence.
fn hocon_key_text(
    source: &str,
    element: Node<'_>,
    recoveries: &mut Vec<ConfigurationRecovery>,
) -> Result<String, ConfigurationIngestionError> {
    if element.start_position().row != element.end_position().row {
        recoveries.push(ConfigurationRecovery::new(
            ConfigurationRecoveryReason::MalformedSyntax,
            source_range(element)?,
        ));
    }
    match hocon_pieces_text(source, element) {
        Ok(text) => Ok(text),
        Err(piece) => {
            recoveries.push(ConfigurationRecovery::new(
                ConfigurationRecoveryReason::UnsupportedScalar,
                source_range(piece)?,
            ));
            Ok(token_text(source, element)?.to_owned())
        }
    }
}

/// The decoded text of a `path_element` or `value` node: its pieces in
/// order, joined by the source text between them. The grammar ends a key
/// and a value at a newline and comments run to a newline, so that text is
/// only the inline whitespace HOCON keeps inside a concatenation. `Err`
/// names the first piece with no decoded text: a substitution, whose value
/// is unresolved, or a quoted string the JSON decoder rejects.
fn hocon_pieces_text<'tree>(source: &str, node: Node<'tree>) -> Result<String, Node<'tree>> {
    let mut text = String::new();
    let mut previous_end = None;
    let mut cursor = node.walk();
    for piece in node.named_children(&mut cursor) {
        if piece.kind() == "comment" {
            continue;
        }
        let token = source.get(piece.byte_range()).ok_or(piece)?;
        if let Some(end) = previous_end {
            text.push_str(source.get(end..piece.start_byte()).ok_or(piece)?);
        }
        match piece.kind() {
            "string" => text.push_str(&serde_json::from_str::<String>(token).map_err(|_| piece)?),
            // The token is `"""`, raw content, and a closing run of at least
            // three quotes, of which all but the last three are content.
            "multiline_string" => text.push_str(&token[3..token.len() - 3]),
            "unquoted_key" | "unquoted_string" | "number" | "true" | "false" | "null" => {
                text.push_str(token);
            }
            _ => return Err(piece),
        }
        previous_end = Some(piece.end_byte());
    }
    Ok(text)
}

/// Decode one HOCON scalar fact. The fact's evidence is re-parsed alone as
/// the single element of an array, so the grammar, not a text scan, selects
/// its pieces, and the work is bounded by the scalar's own length. A scalar
/// that holds a substitution has no decoded text here.
pub fn decoded_hocon_scalar_value(
    document: &ConfigurationDocumentFacts,
    source: &str,
    fact_id: ConfigurationFactId,
) -> Option<String> {
    let raw = raw_scalar_value(document, source, fact_id, ConfigurationFormat::Hocon)?;
    let wrapped = format!("[{raw}]");
    let tree = parse_tree(&tree_sitter_hocon::LANGUAGE.into(), "HOCON", &wrapped).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let array = root.named_child(0).filter(|node| node.kind() == "array")?;
    let mut cursor = array.walk();
    let mut values = array
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "value");
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    hocon_pieces_text(&wrapped, value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        assert_properties_parser_limit, assert_same_configuration_stable_id,
        configuration_scalar_kind,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::path::PathBuf;

    fn facts(source: &str) -> ConfigurationDocumentFacts {
        crate::test_support::configuration_facts(Path::new("config.JSON"), source)
    }

    fn xml_facts(source: &str) -> ConfigurationDocumentFacts {
        crate::test_support::configuration_facts(Path::new("config.XML"), source)
    }

    fn properties_facts(source: &str) -> ConfigurationDocumentFacts {
        let path = PathBuf::from("src")
            .join("main")
            .join("application.Properties");
        crate::test_support::configuration_facts(&path, source)
    }

    fn slice(source: &str, range: ConfigurationSourceRange) -> &str {
        &source[range.start_byte()..range.end_byte()]
    }

    /// Each member's key text, occurrence, key token, and value token, in
    /// authored order.
    fn properties_members(
        source: &str,
        document: &ConfigurationDocumentFacts,
    ) -> Vec<(String, usize, String, String)> {
        crate::test_support::properties_members(source, document)
            .into_iter()
            .map(|(key, occurrence, key_token, value_token)| {
                (
                    key,
                    occurrence,
                    key_token.to_owned(),
                    value_token.to_owned(),
                )
            })
            .collect()
    }

    const PROPERTIES_WITNESS: &str = "# Service settings\n\
! legacy comment marker\n\
server.host = primary.example\n\
server.host: backup.example\n\
server.port=8080\n\
key\\ with\\ spaces\\=and\\:colons = escaped\n\
ttl-ms 250\n\
message.greeting = Hello, \\\n    world\\u0021\n\
empty.value =\n\
bare.key\n\
datasource.url=jdbc:postgresql://${db.host}:${db.port:5432}/app\n\
caf\\u00e9.mode=on\n";

    #[test]
    fn properties_ingestion_preserves_escaped_keys_continuations_duplicates_and_ranges() {
        let source = PROPERTIES_WITNESS;
        let document = properties_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(document.format(), ConfigurationFormat::Properties);
        arena_children_are_exclusive(&document);
        let members = properties_members(source, &document);
        let expected: Vec<(&str, usize, &str, &str)> = vec![
            ("server.host", 1, "server.host", "primary.example"),
            ("server.host", 2, "server.host", "backup.example"),
            ("server.port", 1, "server.port", "8080"),
            (
                "key with spaces=and:colons",
                1,
                "key\\ with\\ spaces\\=and\\:colons",
                "escaped",
            ),
            ("ttl-ms", 1, "ttl-ms", "250"),
            (
                "message.greeting",
                1,
                "message.greeting",
                "Hello, \\\n    world\\u0021",
            ),
            ("empty.value", 1, "empty.value", ""),
            ("bare.key", 1, "bare.key", ""),
            (
                "datasource.url",
                1,
                "datasource.url",
                "jdbc:postgresql://${db.host}:${db.port:5432}/app",
            ),
            ("caf\u{e9}.mode", 1, "caf\\u00e9.mode", "on"),
        ];
        assert_eq!(
            members
                .iter()
                .map(|(key, occurrence, token, value)| (
                    key.as_str(),
                    *occurrence,
                    token.as_str(),
                    value.as_str()
                ))
                .collect::<Vec<_>>(),
            expected,
            "{document:#?}"
        );

        // A member spans its whole logical line, and duplicate occurrences
        // keep distinct identities under one parent.
        let hosts: Vec<_> = document
            .facts()
            .iter()
            .filter(|fact| {
                matches!(fact.kind(), ConfigurationNodeKind::Member { key, .. } if key.text() == "server.host")
            })
            .collect();
        assert_eq!(
            slice(source, hosts[0].evidence()),
            "server.host = primary.example"
        );
        assert_eq!(
            slice(source, hosts[1].evidence()),
            "server.host: backup.example"
        );
        assert_eq!(hosts[0].parent(), hosts[1].parent());
        assert_ne!(
            hosts[0].stable_id(ConfigurationFormat::Properties),
            hosts[1].stable_id(ConfigurationFormat::Properties)
        );

        // A placeholder is unresolved interpolation evidence, never expanded;
        // the format itself has no includes, anchors, aliases, or merges.
        let features = document.features();
        let ConfigurationFeatureState::Unresolved { evidence } = features.interpolation() else {
            panic!("{features:#?}");
        };
        assert_eq!(
            evidence
                .iter()
                .map(|range| slice(source, *range))
                .collect::<Vec<_>>(),
            vec!["${db.host}", "${db.port:5432}"]
        );
        for state in [
            features.anchors(),
            features.aliases(),
            features.includes(),
            features.format_merge(),
        ] {
            assert!(
                matches!(state, ConfigurationFeatureState::NotApplicable),
                "{features:#?}"
            );
        }
    }

    #[test]
    fn properties_malformed_escapes_and_grammar_limits_are_typed_incomplete() {
        // A `\u` escape without four hex digits is the format's own load
        // error; the authored member survives with typed malformed evidence.
        let source = "kept=1\nbad.value=\\u00zz\nbad\\uXYZkey=2\n";
        let document = properties_facts(source);
        assert_eq!(
            recovery_reasons(&document),
            vec![
                ConfigurationRecoveryReason::MalformedSyntax,
                ConfigurationRecoveryReason::MalformedSyntax
            ],
            "{document:#?}"
        );
        assert_eq!(
            member_keys(&document),
            vec!["kept", "bad.value", "bad\\uXYZkey"]
        );

        // Input the format accepts but the grammar tokenizes differently is
        // a typed parser limit with no false fact: an empty key, a key that
        // continues across a line break, an index that swallowed a separator,
        // and a bare carriage return.
        for (source, lost) in [
            ("kept=1\n=empty-key\n", "=empty-key"),
            ("kept=1\nke\\\ny=split\n", "ke\\\ny=split"),
            ("kept=1\nmap[a=b]=c\n", "map[a=b]=c"),
            ("kept=1\ra=b\r", "\r"),
        ] {
            let document = properties_facts(source);
            assert_properties_parser_limit(source, &document, lost);
            assert!(
                !member_keys(&document)
                    .iter()
                    .any(|key| key.starts_with('=') || *key == "ke" || key.contains('[')),
                "{source:?}: {document:#?}"
            );
        }

        // An unterminated placeholder and a trailing backslash at end of
        // input are the grammar's own error nodes.
        for source in ["kept=1\na=${b\n", "kept=1\na=b\\"] {
            let document = properties_facts(source);
            assert!(
                recovery_reasons(&document).contains(&ConfigurationRecoveryReason::MalformedSyntax),
                "{source:?}: {document:#?}"
            );
            assert!(member_keys(&document).contains(&"kept"), "{source:?}");
        }

        // A comment-only document is a complete, empty root object.
        let document = properties_facts("# nothing authored\n\n");
        assert!(document.completeness().is_complete());
        assert!(matches!(
            document.facts()[1].kind(),
            ConfigurationNodeKind::Object { members } if members.is_empty()
        ));
    }

    #[test]
    fn json_ingestion_preserves_structure_duplicates_scalars_and_ranges() {
        let source = r#"{"a":1,"a":2.5,"nested":[true,null,"x"]}"#;
        let document = facts(source);
        assert!(document.completeness().is_complete());
        assert_eq!(document.format(), ConfigurationFormat::Json);
        assert_eq!(document.facts().len(), 11);
        let members: Vec<_> = document
            .facts()
            .iter()
            .filter(|fact| matches!(fact.kind(), ConfigurationNodeKind::Member { .. }))
            .collect();
        assert_eq!(members.len(), 3);
        assert_ne!(
            members[0].stable_id(ConfigurationFormat::Json),
            members[1].stable_id(ConfigurationFormat::Json)
        );
        for fact in document.facts() {
            assert!(fact.evidence().end_byte() <= source.len());
            assert_eq!(
                fact.provenance(),
                brokk_bifrost_core::analyzer::configuration::ConfigurationValueProvenance::Authored
            );
        }
        assert!(matches!(
            document.features().aliases(),
            brokk_bifrost_core::analyzer::configuration::ConfigurationFeatureState::NotApplicable
        ));
    }

    #[test]
    fn stable_identity_ignores_unrelated_sibling_edits() {
        let before = facts(r#"{"target":{"enabled":true},"other":1}"#);
        let after = facts(r#"{"target":{"enabled":true},"unrelated":[1,2,3],"other":1}"#);
        let enabled = |facts: &ConfigurationDocumentFacts| {
            facts.facts().iter().find(|fact| fact.route().segments().iter().any(|segment| matches!(segment.selector(), brokk_bifrost_core::analyzer::configuration::ConfigurationRouteSelector::Key { name, .. } if name == "enabled"))).unwrap().stable_id(ConfigurationFormat::Json)
        };
        assert_same_configuration_stable_id(enabled(&before), enabled(&after));
    }

    #[test]
    fn malformed_and_unsupported_are_typed() {
        assert!(
            !facts(r#"{"ok":true,"broken":}"#)
                .completeness()
                .is_complete()
        );
        // Every ConfigurationFormat variant now has an adapter, so an
        // unclassified path is the only remaining source of an Unsupported
        // outcome.
        assert!(matches!(
            ingest_configuration_document(Path::new("config.txt"), b"a=1"),
            ConfigurationIngestionOutcome::Unsupported { format: None }
        ));
        assert!(matches!(
            ingest_configuration_document(Path::new("config.json"), b"{\xff}"),
            ConfigurationIngestionOutcome::Incomplete {
                reason: ConfigurationIngestionError::InvalidUtf8
            }
        ));
    }

    #[test]
    #[hardwon("8e93a37229cb: JSON recovery discarded a valid root after a malformed prefix")]
    fn malformed_json_prefix_keeps_the_following_root() {
        let document = facts(r#"@ {"kept":true}"#);
        assert!(!document.completeness().is_complete());
        assert_eq!(member_keys(&document), vec!["kept"]);
    }

    #[test]
    #[hardwon(
        "8e93a37229cb: JSON comment recovery discarded neighboring facts instead of reporting exact malformed bytes"
    )]
    fn json_comments_keep_facts_with_exact_malformed_evidence() {
        let source = "// header\n{\"kept\":true}";
        let document = facts(source);
        assert_eq!(member_keys(&document), vec!["kept"]);
        let ConfigurationCompleteness::Incomplete { recoveries } = document.completeness() else {
            panic!("a JSON comment is malformed syntax: {document:#?}");
        };
        assert!(
            recoveries.iter().any(|recovery| {
                recovery.reason() == ConfigurationRecoveryReason::MalformedSyntax
                    && &source[recovery.evidence().start_byte()..recovery.evidence().end_byte()]
                        == "// header"
            }),
            "{recoveries:#?}"
        );
    }

    #[test]
    fn jsonc_comments_preserve_facts_and_ranges() {
        let source = "// header\n{\"url\":\"http://x//y\", /* middle */ \"block\":\"/* */\", \"line\":\"//\"} // end";
        let strict = facts(source);
        let jsonc = crate::test_support::configuration_facts(Path::new("tsconfig.json"), source);
        assert!(!strict.completeness().is_complete());
        assert!(jsonc.completeness().is_complete(), "{jsonc:#?}");
        assert_eq!(strict.facts(), jsonc.facts());
        let ranges = crate::test_support::configuration_scalar_ranges(&jsonc);
        let values: Vec<_> = ranges
            .iter()
            .map(|(_, range)| &source[range.clone()])
            .collect();
        assert!(values.contains(&"\"http://x//y\""), "{values:?}");
        assert!(values.contains(&"\"/* */\""), "{values:?}");
        assert!(values.contains(&"\"//\""), "{values:?}");
        let crlf = crate::test_support::configuration_facts(
            Path::new("tsconfig.json"),
            "// header\r\n{\"a\": 1, // note\r\n\"b\": 2}\r\n",
        );
        assert!(crlf.completeness().is_complete(), "{crlf:#?}");
    }

    #[test]
    fn jsonc_recovery_remains_incomplete() {
        for source in [
            r#"{"a":1,}"#,
            "[1,2,]",
            r#"{"a":[1,],}"#,
            "[1, /* c */ ]",
            r#"{"a":1,"b"}"#,
            "{} /* unterminated",
            "{} {}",
            "{\"host\":\"example\" // note\r,\"required\":true\n}",
            "{\"host\":\"example\" // note\u{2028},\"required\":true\n}",
        ] {
            let document =
                crate::test_support::configuration_facts(Path::new("tsconfig.json"), source);
            let ConfigurationCompleteness::Incomplete { recoveries } = document.completeness()
            else {
                panic!("expected incomplete: {source}");
            };
            assert!(
                recoveries
                    .iter()
                    .any(|r| r.reason() == ConfigurationRecoveryReason::MalformedSyntax),
                "{source}: {recoveries:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "97a35feae74c: quicksilver round 12 on brokk-bifrost-analysis: XML attribute whitespace was not normalized"
    )]
    fn xml_attribute_normalization_preserves_character_references() {
        // XML 1.0 sections 2.11 and 3.3.3: literal whitespace becomes a
        // space (CRLF is one line ending); character references retain value.
        for (authored, expected) in [
            ("a\tb", "a b"),
            ("a\nb", "a b"),
            ("a\rb", "a b"),
            ("a\r\nb", "a b"),
            ("a&#x9;b", "a\tb"),
            ("a&#10;b", "a\nb"),
            ("a&#13;b", "a\rb"),
        ] {
            let source = format!("<server host=\"{authored}\"/>");
            let document = xml_facts(&source);
            let (index, _) = document
                .facts()
                .iter()
                .enumerate()
                .find(|(_, fact)| matches!(fact.kind(), ConfigurationNodeKind::Scalar { .. }))
                .unwrap();
            assert_eq!(
                decoded_xml_scalar_value(
                    &document,
                    &source,
                    ConfigurationFactId::new(index).unwrap()
                ),
                Some(expected.to_owned()),
                "{authored:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "97a35feae74c: quicksilver round 12 on brokk-bifrost-analysis: YAML block decoding discarded significant trailing whitespace"
    )]
    fn yaml_block_scalars_preserve_content_and_chomping() {
        // YAML 1.2.2 sections 8.1.1.2, 8.1.2 and 8.1.3. Trailing spaces
        // are content; strip/clip/keep govern only the final line breaks.
        for (header, expected) in [
            ("|-", "a  "),
            ("|", "a  \n"),
            ("|+", "a  \n\n\n"),
            (">-", "a  "),
            (">", "a  \n"),
            (">+", "a  \n\n\n"),
        ] {
            let source = format!("value: {header}\n  a  \n\n\n");
            let entire: std::collections::BTreeMap<String, String> =
                serde_saphyr::from_str(&source).unwrap();
            assert_eq!(entire["value"], expected, "{header}");
            let document = yaml_facts(&source);
            let (index, _) = document
                .facts()
                .iter()
                .enumerate()
                .find(|(_, fact)| matches!(fact.kind(), ConfigurationNodeKind::Scalar { .. }))
                .unwrap();
            assert_eq!(
                decoded_yaml_scalar_value(
                    &document,
                    &source,
                    ConfigurationFactId::new(index).unwrap()
                ),
                Some(expected.to_owned()),
                "{header}"
            );
        }
    }

    #[test]
    fn yaml_property_only_nodes_follow_empty_scalar_resolution() {
        // YAML 1.2.2 sections 7.2 and 10.3: an untagged empty node is null;
        // an explicit string tag selects an empty string instead.
        for (source, kind, property) in [
            (
                "key: &anchor\n",
                ConfigurationScalarKind::Null,
                Some("anchor"),
            ),
            ("key: !!str\n", ConfigurationScalarKind::String, Some("tag")),
            ("key:\n", ConfigurationScalarKind::Null, None),
        ] {
            let tree = parse_tree(&tree_sitter_yaml::LANGUAGE.into(), "YAML", source).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut pair = None;
            while let Some(node) = stack.pop() {
                if node.kind() == "block_mapping_pair" {
                    pair = Some(node);
                    break;
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            let value = pair.unwrap().child_by_field_name("value");
            if let Some(property) = property {
                let value = value.unwrap();
                assert_eq!(value.kind(), "flow_node");
                let parts = yaml_node_parts(value);
                assert!(parts.content.is_none());
                assert_eq!(value.named_child(0).unwrap().kind(), property);
            } else {
                assert!(value.is_none());
            }
            let document = yaml_facts(source);
            assert!(recovery_reasons(&document).is_empty());
            assert!(document.facts().iter().any(|fact|
                matches!(fact.kind(), ConfigurationNodeKind::Scalar { scalar_kind: actual } if *actual == kind)
            ), "{source}: {:?}", document.facts());
        }
    }

    #[test]
    fn string_decoders_agree_on_specification_escape_vectors() {
        // RFC 8259 section 7, YAML 1.2.2 section 5.7, Properties.load.
        for (escape, expected) in [
            (r"\t", "a\tb"),
            (r"\n", "a\nb"),
            (r"\r", "a\rb"),
            (r"\f", "a\x0cb"),
            (r"\u263a", "a\u{263a}b"),
        ] {
            for (path, source, decode) in [
                (
                    "config.json",
                    format!(r#"{{"host":"a{escape}b"}}"#),
                    decoded_json_scalar_value
                        as fn(
                            &ConfigurationDocumentFacts,
                            &str,
                            ConfigurationFactId,
                        ) -> Option<String>,
                ),
                (
                    "config.yaml",
                    format!("host: \"a{escape}b\"\n"),
                    decoded_yaml_scalar_value,
                ),
                (
                    "config.properties",
                    format!("host=a{escape}b\n"),
                    decoded_properties_scalar_value,
                ),
            ] {
                let ConfigurationIngestionOutcome::Facts(document) =
                    ingest_configuration_document(Path::new(path), source.as_bytes())
                else {
                    panic!("{path}")
                };
                let (index, _) = document
                    .facts()
                    .iter()
                    .enumerate()
                    .find(|(_, fact)| matches!(fact.kind(), ConfigurationNodeKind::Scalar { .. }))
                    .unwrap();
                assert_eq!(
                    decode(&document, &source, ConfigurationFactId::new(index).unwrap()).as_deref(),
                    Some(expected),
                    "{path}: {escape}"
                );
            }
        }
    }

    #[test]
    fn recovered_json_keys_preserve_all_grammar_children() {
        let source = r#"{" a\ud800 z ":1,"a\ud800z":2}"#;
        let tree = parse_tree(&tree_sitter_json::LANGUAGE.into(), "JSON", source).unwrap();
        let root = tree.root_node().named_child(0).unwrap();
        let mut cursor = root.walk();
        let keys: Vec<_> = root
            .named_children(&mut cursor)
            .map(|pair| pair.child_by_field_name("key").unwrap())
            .collect();
        let document = facts(source);
        for (node, key) in keys.iter().zip(member_keys(&document)) {
            let mut cursor = node.walk();
            assert_eq!(
                node.named_children(&mut cursor)
                    .map(|child| child.kind())
                    .collect::<Vec<_>>(),
                ["string_content", "escape_sequence", "string_content"]
            );
            assert_eq!(key, &source[node.start_byte() + 1..node.end_byte() - 1]);
        }
        assert_ne!(member_keys(&document)[0], member_keys(&document)[1]);
        assert!(
            recovery_reasons(&document).contains(&ConfigurationRecoveryReason::UnsupportedScalar)
        );
    }

    #[test]
    fn json_missing_punctuation_matches_grammar_recovery_evidence() {
        for source in [r#"{"a":1"#, r#"[1"#] {
            let tree = parse_tree(&tree_sitter_json::LANGUAGE.into(), "JSON", source).unwrap();
            let mut cursor = tree.walk();
            let mut missing = Vec::new();
            loop {
                let node = cursor.node();
                if node.is_missing() && !node.is_named() {
                    missing.push(source_range(node).unwrap());
                }
                if cursor.goto_first_child() {
                    continue;
                }
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        break;
                    }
                }
                if cursor.node() == tree.root_node() {
                    break;
                }
            }
            assert!(!missing.is_empty(), "{}", tree.root_node().to_sexp());
            let document = facts(source);
            let recoveries = crate::test_support::configuration_recovery_ranges(&document);
            for range in missing {
                assert!(
                    recoveries.contains(&(
                        ConfigurationRecoveryReason::MalformedSyntax,
                        range.start_byte()..range.end_byte()
                    )),
                    "{recoveries:?}"
                );
            }
        }
    }

    #[test]
    fn synthesized_toml_objects_retain_the_authored_key_span() {
        let source = "a = { a.b = 1 }";
        let parsed = source.parse::<ImDocument<String>>().unwrap();
        let inline = parsed
            .as_table()
            .get("a")
            .unwrap()
            .as_value()
            .unwrap()
            .as_inline_table()
            .unwrap();
        assert!(inline.get("a").unwrap().span().is_none());
        let document = crate::test_support::configuration_facts(Path::new("config.toml"), source);
        let member = member_at(&document, &["a", "a"]);
        let ConfigurationNodeKind::Member {
            key,
            value: Some(value),
            ..
        } = member.kind()
        else {
            panic!("{member:?}")
        };
        let object = document.fact(*value).unwrap();
        assert!(matches!(
            object.kind(),
            ConfigurationNodeKind::Object { .. }
        ));
        assert_eq!(slice(source, key.evidence()), "a");
        assert_eq!(object.evidence(), key.evidence());
    }

    #[test]
    fn yaml_key_properties_match_grammar_tag_evidence() {
        // YAML 1.2.2 sections 6.8.2 and 6.9.1: secondary handles can be
        // rebound, verbatim core tags cannot; collection tags require shape.
        for (directive, key, tag, resolved) in [
            ("", "!!str caf\u{e9}", "!!str", true),
            (
                "",
                "!<tag:yaml.org,2002:str> caf\u{e9}",
                "!<tag:yaml.org,2002:str>",
                true,
            ),
            ("", "!custom caf\u{e9}", "!custom", false),
            ("", "!!str", "!!str", true),
            ("", "!!seq [a, b]", "!!seq", true),
            ("", "!!str [a, b]", "!!str", false),
            (
                "%TAG !! tag:example.com,2000:app/\r\n---\r\n",
                "!!str caf\u{e9}",
                "!!str",
                false,
            ),
            (
                "%TAG !! tag:example.com,2000:app/\r\n---\r\n",
                "!<tag:yaml.org,2002:str> caf\u{e9}",
                "!<tag:yaml.org,2002:str>",
                true,
            ),
        ] {
            let source = format!(
                "{directive}pr\u{e9}fix: &anchor value\r\n? {key}\r\n: result\r\n? *anchor\r\n: alias\r\n"
            );
            let tree = parse_tree(&tree_sitter_yaml::LANGUAGE.into(), "YAML", &source).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "{}",
                tree.root_node().to_sexp()
            );
            let mut stack = vec![tree.root_node()];
            let mut tags = Vec::new();
            while let Some(node) = stack.pop() {
                if node.kind() == "block_mapping_pair" {
                    let key = node.child_by_field_name("key").unwrap();
                    let mut cursor = key.walk();
                    for property in key.named_children(&mut cursor) {
                        if property.kind() == "tag" {
                            assert_eq!(key.kind(), "flow_node");
                            tags.push(source_range(property).unwrap());
                        }
                    }
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            assert_eq!(tags.len(), 1, "{}", tree.root_node().to_sexp());
            assert_eq!(slice(&source, tags[0]), tag);
            let document = yaml_facts(&source);
            let (ConfigurationFeatureState::Authored { evidence }
            | ConfigurationFeatureState::Unresolved { evidence }) = document.features().tags()
            else {
                panic!("{document:#?}")
            };
            assert_eq!(evidence, &tags);
            assert_eq!(
                document.features().tags().is_resolved(),
                resolved,
                "{source}"
            );
        }
    }

    #[test]
    fn adapter_epochs_are_stable_and_distinct_per_adapter() {
        let epochs = [
            json_configuration_adapter_epoch(),
            properties_configuration_adapter_epoch(),
            toml_configuration_adapter_epoch(),
            xml_configuration_adapter_epoch(),
            yaml_configuration_adapter_epoch(),
            hocon_configuration_adapter_epoch(),
        ];
        for epoch in &epochs {
            assert_eq!(epoch.len(), 64, "{epoch}");
            assert!(
                epoch
                    .chars()
                    .all(|digit| digit.is_ascii_hexdigit() && !digit.is_ascii_uppercase()),
                "{epoch}"
            );
        }
        assert_eq!(
            epochs,
            [
                json_configuration_adapter_epoch(),
                properties_configuration_adapter_epoch(),
                toml_configuration_adapter_epoch(),
                xml_configuration_adapter_epoch(),
                yaml_configuration_adapter_epoch(),
                hocon_configuration_adapter_epoch(),
            ]
        );
        // Adapters over the same document model must never share a cache
        // compatibility identity, including the two that hash a live
        // tree-sitter grammar the same way.
        for (left, first) in epochs.iter().enumerate() {
            for second in &epochs[left + 1..] {
                assert_ne!(first, second, "{epochs:#?}");
            }
        }
    }

    #[test]
    fn every_discovery_extension_reaches_its_format_adapter() {
        // The canonical registry's discovery extensions and the ingestion
        // dispatch are one contract: a path the registry discovers must reach
        // the adapter of the same format, never an unclassified rejection.
        for format in ConfigurationFormat::ALL {
            for extension in format.discovery_extensions() {
                let path = PathBuf::from("conf").join(format!("candidate.{extension}"));
                match (format, ingest_configuration_document(&path, b"")) {
                    (_, ConfigurationIngestionOutcome::Facts(facts)) => {
                        assert_eq!(facts.format(), format, "{path:?}");
                    }
                    (_, other) => panic!("{path:?} did not reach its adapter: {other:?}"),
                }
            }
        }
        // `.props` is an MSBuild XML project extension, not a Java properties
        // spelling, and no registry discovers it.
        assert_eq!(
            ingest_configuration_document(Path::new("Directory.Build.props"), b"k=v\n"),
            ConfigurationIngestionOutcome::Unsupported { format: None }
        );
    }

    /// Every referenced child exists exactly once and agrees with its parent.
    fn arena_children_are_exclusive(document: &ConfigurationDocumentFacts) {
        let mut referenced = vec![0usize; document.facts().len()];
        for (index, fact) in document.facts().iter().enumerate() {
            let children: Vec<_> = match fact.kind() {
                ConfigurationNodeKind::Document { root } => root.iter().copied().collect(),
                ConfigurationNodeKind::Object { members } => members.clone(),
                ConfigurationNodeKind::Section { header, members } => header
                    .iter()
                    .copied()
                    .chain(members.iter().copied())
                    .collect(),
                ConfigurationNodeKind::Sequence { items } => items.clone(),
                ConfigurationNodeKind::Member { value, .. } => value.iter().copied().collect(),
                ConfigurationNodeKind::Scalar { .. } => Vec::new(),
            };
            for child in children {
                referenced[child.index()] += 1;
                assert_eq!(
                    document.fact(child).and_then(ConfigurationFact::parent),
                    ConfigurationFactId::new(index),
                    "{document:#?}"
                );
            }
        }
        for (index, count) in referenced.iter().enumerate().skip(1) {
            assert_eq!(*count, 1, "fact {index} in {document:#?}");
        }
    }

    fn recovery_reasons(document: &ConfigurationDocumentFacts) -> Vec<ConfigurationRecoveryReason> {
        crate::test_support::configuration_recovery_ranges(document)
            .into_iter()
            .map(|(reason, _)| reason)
            .collect()
    }

    fn member_keys(document: &ConfigurationDocumentFacts) -> Vec<&str> {
        document
            .facts()
            .iter()
            .filter_map(|fact| match fact.kind() {
                ConfigurationNodeKind::Member { key, .. } => Some(key.text()),
                _ => None,
            })
            .collect()
    }

    fn scalar_kinds(document: &ConfigurationDocumentFacts) -> Vec<ConfigurationScalarKind> {
        crate::test_support::configuration_scalar_ranges(document)
            .into_iter()
            .map(|(scalar_kind, _)| scalar_kind)
            .collect()
    }

    #[test]
    fn recovered_json_keeps_its_surviving_facts_and_an_exclusive_arena() {
        // A leading `+` is invalid JSON that the grammar recovers from inside
        // the member. Before the parent link moved behind fact creation, the
        // recovered value left a dangling child id and the whole document
        // returned no facts at all.
        let document = facts(r#"{"kept": "value", "budget": +1}"#);
        arena_children_are_exclusive(&document);
        assert!(member_keys(&document).contains(&"kept"), "{document:#?}");
        assert!(
            recovery_reasons(&document)
                .iter()
                .all(|reason| *reason == ConfigurationRecoveryReason::MalformedSyntax),
            "{document:#?}"
        );

        // A grammar extra in an element position must not alias the next real
        // element's arena entry.
        let commented = facts("[1, /* note */ 2]");
        arena_children_are_exclusive(&commented);
        assert_eq!(
            scalar_kinds(&commented),
            vec![
                ConfigurationScalarKind::Integer,
                ConfigurationScalarKind::Integer
            ],
            "{commented:#?}"
        );
        let indexes: Vec<_> = commented
            .facts()
            .iter()
            .filter_map(
                |fact| match fact.route().segments().last().map(|s| s.selector()) {
                    Some(ConfigurationRouteSelector::Index(index)) => Some(*index),
                    _ => None,
                },
            )
            .collect();
        assert_eq!(indexes, vec![0, 1], "{commented:#?}");
    }

    #[test]
    fn an_empty_authored_key_is_a_member_rather_than_a_lost_document() {
        // `{"": ...}` occurs in released JSON configuration (for example
        // SchemaStore's cloudify.json and bun.lock.json); the model must hold
        // it instead of discarding every fact in the file.
        let document = facts(r#"{"": 0, "a": 1}"#);
        assert!(document.completeness().is_complete(), "{document:#?}");
        arena_children_are_exclusive(&document);
        assert_eq!(member_keys(&document), vec!["", "a"], "{document:#?}");
        let ids: Vec<_> = document
            .facts()
            .iter()
            .filter(|fact| matches!(fact.kind(), ConfigurationNodeKind::Member { .. }))
            .map(|fact| fact.stable_id(ConfigurationFormat::Json))
            .collect();
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn json_scalar_kinds_and_exact_ranges_follow_the_authored_document() {
        let source = r#"{"s":"t","b":true,"i":-7,"d":1.5e2,"n":null,"nested":{"list":[0,"x"]}}"#;
        let document = facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(
            scalar_kinds(&document),
            vec![
                ConfigurationScalarKind::String,
                ConfigurationScalarKind::Boolean,
                ConfigurationScalarKind::Integer,
                ConfigurationScalarKind::Decimal,
                ConfigurationScalarKind::Null,
                ConfigurationScalarKind::Integer,
                ConfigurationScalarKind::String,
            ],
            "{document:#?}"
        );
        for fact in document.facts() {
            assert!(source.is_char_boundary(fact.evidence().start_byte()));
            assert!(source.is_char_boundary(fact.evidence().end_byte()));
            if let ConfigurationNodeKind::Member { key, .. } = fact.kind() {
                // The authored key evidence is the quoted token, and decoding
                // it reproduces the member's key text exactly.
                let token = &source[key.evidence().start_byte()..key.evidence().end_byte()];
                assert_eq!(
                    serde_json::from_str::<String>(token).expect("authored key token"),
                    key.text()
                );
            }
        }
    }

    #[test]
    fn grammar_tolerated_scalars_are_typed_rather_than_clean() {
        // The grammar accepts a missing fraction, a truncated escape, and a
        // raw control character; JSON does not. Each keeps its authored fact
        // and adds exact recovery evidence.
        for source in [r#"{"a":1.}"#, r#"{"a":"\u"}"#, "{\"a\":\"x\ty\"}"] {
            let document = facts(source);
            assert_eq!(
                recovery_reasons(&document),
                vec![ConfigurationRecoveryReason::UnsupportedScalar],
                "{source}: {document:#?}"
            );
            assert_eq!(
                scalar_kinds(&document),
                vec![ConfigurationScalarKind::Opaque],
                "{source}: {document:#?}"
            );
            arena_children_are_exclusive(&document);
        }
        // A number outside f64 range is still authored JSON syntax.
        assert!(facts(r#"{"a":1e400}"#).completeness().is_complete());
    }

    #[test]
    fn json_document_root_cardinality_is_typed() {
        for source in ["", "   \n", "{}{}", "[] []"] {
            let document = facts(source);
            assert_eq!(
                recovery_reasons(&document),
                vec![ConfigurationRecoveryReason::MalformedSyntax],
                "{source:?}: {document:#?}"
            );
        }
        // A comment is malformed JSON, but never a second top-level value.
        let document = facts("{\"a\":1} // trailing");
        assert!(!document.completeness().is_complete());
        assert_eq!(member_keys(&document), vec!["a"]);
    }

    #[test]
    fn xml_ingestion_preserves_roles_scalars_occurrences_and_ranges() {
        let source = r#"<server mode="prod"><host>one</host><host>two</host></server>"#;
        let document = xml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(document.format(), ConfigurationFormat::Xml);
        arena_children_are_exclusive(&document);
        let members: Vec<_> = document
            .facts()
            .iter()
            .filter(|fact| matches!(fact.kind(), ConfigurationNodeKind::Member { .. }))
            .collect();
        assert_eq!(members.len(), 4, "{:#?}", document.facts());
        for member in &members {
            let ConfigurationNodeKind::Member { key, .. } = member.kind() else {
                unreachable!();
            };
            assert_eq!(
                &source[key.evidence().start_byte()..key.evidence().end_byte()],
                key.text()
            );
            assert_eq!(member.evidence(), key.evidence());
        }
        assert!(members.iter().any(|fact| matches!(
            fact.kind(),
            ConfigurationNodeKind::Member {
                role: ConfigurationMemberRole::XmlAttribute,
                key,
                ..
            } if key.text() == "mode"
        )));
        let hosts: Vec<_> = members
            .iter()
            .filter(|fact| {
                matches!(
                    fact.kind(),
                    ConfigurationNodeKind::Member {
                        role: ConfigurationMemberRole::XmlElement,
                        key,
                        ..
                    } if key.text() == "host"
                )
            })
            .collect();
        assert_eq!(hosts.len(), 2);
        assert_ne!(
            hosts[0].stable_id(ConfigurationFormat::Xml),
            hosts[1].stable_id(ConfigurationFormat::Xml)
        );
        let mode = members
            .iter()
            .find(|fact| {
                matches!(
                    fact.kind(),
                    ConfigurationNodeKind::Member { key, .. } if key.text() == "mode"
                )
            })
            .unwrap();
        let ConfigurationNodeKind::Member {
            value: Some(value), ..
        } = mode.kind()
        else {
            panic!("XML attribute must have a scalar value");
        };
        let scalar = document.fact(*value).unwrap();
        assert_eq!(
            &source[scalar.evidence().start_byte()..scalar.evidence().end_byte()],
            "prod"
        );
        assert!(
            document
                .facts()
                .iter()
                .all(|fact| fact.evidence().end_byte() <= source.len())
        );
    }

    #[test]
    fn xml_malformed_and_entity_documents_are_typed_incomplete() {
        assert!(
            !xml_facts("<server><host>x</server>")
                .completeness()
                .is_complete()
        );
        let entity =
            xml_facts("<!DOCTYPE server [<!ENTITY x SYSTEM 'file:///tmp/x'>]><server>&x;</server>");
        assert!(!entity.completeness().is_complete());
        assert!(matches!(
            entity.features().aliases(),
            ConfigurationFeatureState::NotApplicable
        ));
        assert!(matches!(
            entity.features().includes(),
            ConfigurationFeatureState::Unresolved { .. }
        ));
        for source in ["", "<one/><two/>", "outside<server/>", "<server/>outside"] {
            assert!(!xml_facts(source).completeness().is_complete(), "{source}");
        }
        assert!(
            !xml_facts("<server key=\"one\" key=\"two\"/>")
                .completeness()
                .is_complete()
        );
    }

    #[test]
    fn xml_cdata_is_preserved_as_structured_text() {
        let source = "<server><![CDATA[<literal>]]></server>";
        let document = xml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        let (index, scalar) = document
            .facts()
            .iter()
            .enumerate()
            .find(|(_, fact)| {
                matches!(
                    fact.kind(),
                    ConfigurationNodeKind::Scalar {
                        scalar_kind: ConfigurationScalarKind::String
                    }
                )
            })
            .unwrap();
        // The span keeps the section markers so that it reads as a content
        // fragment on its own.
        assert_eq!(slice(source, scalar.evidence()), "<![CDATA[<literal>]]>");
        assert_eq!(
            decoded_xml_scalar_value(&document, source, ConfigurationFactId::new(index).unwrap())
                .as_deref(),
            Some("<literal>")
        );
    }

    #[test]
    #[hardwon("#4381: XML scalar rows exposed authored spellings instead of decoded values")]
    fn xml_scalar_values_decode_attributes_and_trim_element_text() {
        let source = r#"<server mode="prod&amp;test"><host> primary.example </host></server>"#;
        let document = xml_facts(source);
        let values = document
            .facts()
            .iter()
            .filter_map(|fact| {
                let ConfigurationNodeKind::Member {
                    key,
                    value: Some(value),
                    ..
                } = fact.kind()
                else {
                    return None;
                };
                let scalar = match document.fact(*value)?.kind() {
                    ConfigurationNodeKind::Scalar { .. } => *value,
                    ConfigurationNodeKind::Section {
                        header: Some(header),
                        ..
                    } => *header,
                    _ => return None,
                };
                Some((key.text(), scalar))
            })
            .collect::<Vec<_>>();
        assert_eq!(
            values
                .iter()
                .map(|(key, value)| (*key, decoded_xml_scalar_value(&document, source, *value)))
                .collect::<Vec<_>>(),
            vec![
                ("mode", Some("prod&test".to_string())),
                ("host", Some("primary.example".to_string()))
            ]
        );
    }

    /// The scalar fact holding the text of the first element named `name`.
    fn xml_element_text_scalar(
        document: &ConfigurationDocumentFacts,
        name: &str,
    ) -> ConfigurationFactId {
        document
            .facts()
            .iter()
            .find_map(|fact| {
                let ConfigurationNodeKind::Member {
                    key,
                    value: Some(value),
                    ..
                } = fact.kind()
                else {
                    return None;
                };
                let ConfigurationNodeKind::Section {
                    header: Some(header),
                    ..
                } = document.fact(*value)?.kind()
                else {
                    return None;
                };
                (key.text() == name).then_some(*header)
            })
            .unwrap()
    }

    #[test]
    #[hardwon(
        "16cb55304e1c: XML references inside element text were dropped from the decoded scalar"
    )]
    fn xml_element_text_expands_predefined_and_character_references() {
        for (authored, expected, complete) in [
            ("a&amp;b", Some("a&b"), true),
            ("&amp;b", Some("&b"), true),
            ("a&amp;", Some("a&"), true),
            ("&#65;", Some("A"), true),
            ("&#x41;&lt;&gt;&quot;&apos;", Some("A<>\"'"), true),
            ("a<![CDATA[&amp;]]>&amp;", Some("a&amp;&"), true),
            ("a&ent;b", None, false),
            ("&#0;", None, false),
            ("&#1;", None, false),
            ("&#xD800;", None, false),
            ("&#x110000;", None, false),
        ] {
            let source = format!("<x>{authored}</x>");
            let document = xml_facts(&source);
            let scalar = xml_element_text_scalar(&document, "x");
            assert_eq!(
                decoded_xml_scalar_value(&document, &source, scalar).as_deref(),
                expected,
                "{authored}"
            );
            assert_eq!(
                document.completeness().is_complete(),
                complete,
                "{authored}"
            );
            let range = document.fact(scalar).unwrap().evidence();
            assert_eq!(slice(&source, range), authored);
        }
    }

    #[test]
    #[hardwon("16cb55304e1c: XML scalar lookup re-read the whole document for every value")]
    fn xml_element_text_lookup_reads_only_the_scalar_span() {
        let items = (0..500)
            .map(|index| format!("<item n=\"{index}\">value-{index}</item>"))
            .collect::<String>();
        let source = format!("<root>{items}<target> a<![CDATA[&b]]>c </target></root>");
        let document = xml_facts(&source);
        let header = xml_element_text_scalar(&document, "target");
        let range = document.fact(header).unwrap().evidence();
        let fragment = &source[range.start_byte()..range.end_byte()];
        assert!(source.len() > 50 * fragment.len());
        let (text, consumed) = decode_xml_element_text(fragment).unwrap();
        assert_eq!(text, "a&bc");
        assert_eq!(consumed, fragment.len());
        assert_eq!(
            decoded_xml_scalar_value(&document, &source, header),
            Some("a&bc".to_owned())
        );
    }

    #[test]
    fn xml_stable_identity_ignores_unrelated_sibling_edits() {
        let before = xml_facts("<server><target enabled=\"true\"/><other/></server>");
        let after = xml_facts(
            "<server><target enabled=\"true\"/><unrelated><child/></unrelated><other/></server>",
        );
        let enabled = |facts: &ConfigurationDocumentFacts| {
            facts
                .facts()
                .iter()
                .find(|fact| {
                    matches!(
                        fact.kind(),
                        ConfigurationNodeKind::Member {
                            role: ConfigurationMemberRole::XmlAttribute,
                            key,
                            ..
                        } if key.text() == "enabled"
                    )
                })
                .unwrap()
                .stable_id(ConfigurationFormat::Xml)
        };
        assert_same_configuration_stable_id(enabled(&before), enabled(&after));
    }

    fn yaml_facts(source: &str) -> ConfigurationDocumentFacts {
        crate::test_support::configuration_facts(Path::new("config.YAML"), source)
    }

    /// The route as key texts and indexes, for readable assertions.
    fn route_labels(fact: &ConfigurationFact) -> Vec<String> {
        fact.route()
            .segments()
            .iter()
            .map(|segment| match segment.selector() {
                ConfigurationRouteSelector::Key { name, occurrence } if *occurrence > 1 => {
                    format!("{name}#{occurrence}")
                }
                ConfigurationRouteSelector::Key { name, .. } => name.clone(),
                ConfigurationRouteSelector::Index(index) => index.to_string(),
            })
            .collect()
    }

    fn fact_at<'doc>(
        document: &'doc ConfigurationDocumentFacts,
        route: &[&str],
    ) -> &'doc ConfigurationFact {
        document
            .facts()
            .iter()
            .find(|fact| {
                route_labels(fact) == route
                    && !matches!(
                        fact.kind(),
                        ConfigurationNodeKind::Member { .. }
                            | ConfigurationNodeKind::Document { .. }
                    )
            })
            .unwrap_or_else(|| panic!("no value fact at {route:?} in {document:#?}"))
    }

    fn member_at<'doc>(
        document: &'doc ConfigurationDocumentFacts,
        route: &[&str],
    ) -> &'doc ConfigurationFact {
        document
            .facts()
            .iter()
            .find(|fact| {
                route_labels(fact) == route
                    && matches!(fact.kind(), ConfigurationNodeKind::Member { .. })
            })
            .unwrap_or_else(|| panic!("no member fact at {route:?} in {document:#?}"))
    }

    /// A production-shaped service manifest: nested block mappings, a block
    /// sequence of mappings, flow collections, block scalars, comments, an
    /// empty value, and every core-schema scalar kind.
    const YAML_WITNESS: &str = r#"# Deployment settings for the example service.
version: "3.9"
services:
  web:
    image: example/web:1.4.2
    host: primary.example
    hostname: near-miss.example
    replicas: 3
    weight: 0.75
    healthy: true
    deprecated: ~
    fallback: null
    limits:
    ports:
      - "8080:80"
      - 8443:443   # a sexagesimal-looking plain scalar is a string in YAML 1.2
    env: {DEBUG: false, LEVEL: 0x1F}
    command: |
      run --serve
      --verbose
    motd: >-
      folded
      text
  db:
    image: example/db
    host: replica.example
tags: [primary, 2, 3.5, yes]
"#;

    #[test]
    fn yaml_ingestion_preserves_nested_keys_sequences_scalar_kinds_and_ranges() {
        let source = YAML_WITNESS;
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(document.format(), ConfigurationFormat::Yaml);
        arena_children_are_exclusive(&document);

        // Every scalar kind the core schema resolves, plus the tag override
        // free document's quoted and block strings.
        let kinds = |route: &[&str]| configuration_scalar_kind(fact_at(&document, route));
        assert_eq!(kinds(&["version"]), ConfigurationScalarKind::String);
        assert_eq!(
            kinds(&["services", "web", "image"]),
            ConfigurationScalarKind::String
        );
        assert_eq!(
            kinds(&["services", "web", "replicas"]),
            ConfigurationScalarKind::Integer
        );
        assert_eq!(
            kinds(&["services", "web", "weight"]),
            ConfigurationScalarKind::Decimal
        );
        assert_eq!(
            kinds(&["services", "web", "healthy"]),
            ConfigurationScalarKind::Boolean
        );
        assert_eq!(
            kinds(&["services", "web", "deprecated"]),
            ConfigurationScalarKind::Null
        );
        assert_eq!(
            kinds(&["services", "web", "fallback"]),
            ConfigurationScalarKind::Null
        );
        assert_eq!(
            kinds(&["services", "web", "ports", "0"]),
            ConfigurationScalarKind::String
        );
        assert_eq!(
            kinds(&["services", "web", "ports", "1"]),
            ConfigurationScalarKind::String
        );
        assert_eq!(
            kinds(&["services", "web", "env", "DEBUG"]),
            ConfigurationScalarKind::Boolean
        );
        assert_eq!(
            kinds(&["services", "web", "env", "LEVEL"]),
            ConfigurationScalarKind::Integer
        );
        assert_eq!(
            kinds(&["services", "web", "command"]),
            ConfigurationScalarKind::String
        );
        assert_eq!(
            kinds(&["services", "web", "motd"]),
            ConfigurationScalarKind::String
        );
        assert_eq!(kinds(&["tags", "1"]), ConfigurationScalarKind::Integer);
        assert_eq!(kinds(&["tags", "2"]), ConfigurationScalarKind::Decimal);
        // YAML 1.2 dropped the 1.1 `yes`/`no` booleans.
        assert_eq!(kinds(&["tags", "3"]), ConfigurationScalarKind::String);

        // Containers keep their shape.
        assert!(matches!(
            fact_at(&document, &["services"]).kind(),
            ConfigurationNodeKind::Object { members } if members.len() == 2
        ));
        assert!(matches!(
            fact_at(&document, &["services", "web", "ports"]).kind(),
            ConfigurationNodeKind::Sequence { items } if items.len() == 2
        ));
        assert!(matches!(
            fact_at(&document, &["services", "web", "env"]).kind(),
            ConfigurationNodeKind::Object { members } if members.len() == 2
        ));

        // An empty value is YAML's null, anchored where the value would be.
        let limits = fact_at(&document, &["services", "web", "limits"]);
        assert_eq!(
            configuration_scalar_kind(limits),
            ConfigurationScalarKind::Null
        );
        assert_eq!(limits.evidence().start_byte(), limits.evidence().end_byte());
        assert_eq!(
            slice(
                source,
                member_at(&document, &["services", "web", "limits"]).evidence()
            ),
            "limits:"
        );
        assert_eq!(
            limits.evidence().start_byte(),
            member_at(&document, &["services", "web", "limits"])
                .evidence()
                .end_byte()
        );

        // Exact provenance: members span key through value, keys slice to
        // their own text, scalars slice to their authored token.
        assert_eq!(
            slice(
                source,
                member_at(&document, &["services", "web", "host"]).evidence()
            ),
            "host: primary.example"
        );
        assert_eq!(
            slice(
                source,
                fact_at(&document, &["services", "web", "ports", "0"]).evidence()
            ),
            "\"8080:80\""
        );
        assert_eq!(
            slice(
                source,
                fact_at(&document, &["services", "web", "ports", "1"]).evidence()
            ),
            "8443:443"
        );
        assert_eq!(
            slice(
                source,
                fact_at(&document, &["services", "web", "command"]).evidence()
            ),
            "|\n      run --serve\n      --verbose"
        );
        for fact in document.facts() {
            assert!(source.is_char_boundary(fact.evidence().start_byte()));
            assert!(source.is_char_boundary(fact.evidence().end_byte()));
            assert_eq!(
                fact.provenance(),
                brokk_bifrost_core::analyzer::configuration::ConfigurationValueProvenance::Authored
            );
            if let ConfigurationNodeKind::Member { role, key, .. } = fact.kind() {
                assert_eq!(*role, ConfigurationMemberRole::ObjectMember);
                assert_eq!(slice(source, key.evidence()), key.text());
            }
        }

        // The two `host` entries live under different parents and keep
        // distinct identities; `hostname` is never one of them.
        let hosts: Vec<_> = document
            .facts()
            .iter()
            .filter(|fact| {
                matches!(fact.kind(), ConfigurationNodeKind::Member { key, .. } if key.text() == "host")
            })
            .collect();
        assert_eq!(hosts.len(), 2);
        assert_ne!(hosts[0].parent(), hosts[1].parent());
        assert_ne!(
            hosts[0].stable_id(ConfigurationFormat::Yaml),
            hosts[1].stable_id(ConfigurationFormat::Yaml)
        );
        let mut ids: Vec<_> = document
            .facts()
            .iter()
            .map(|fact| fact.stable_id(ConfigurationFormat::Yaml))
            .collect();
        let distinct = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), distinct, "{document:#?}");
    }

    #[test]
    fn yaml_duplicate_keys_have_distinct_occurrences_and_identities() {
        let source = "host: one\nhost: two\nother: 3\n";
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        let first = member_at(&document, &["host"]);
        let second = member_at(&document, &["host#2"]);
        assert_eq!(first.parent(), second.parent());
        assert_ne!(
            first.stable_id(ConfigurationFormat::Yaml),
            second.stable_id(ConfigurationFormat::Yaml)
        );
        assert_eq!(slice(source, second.evidence()), "host: two");
        assert_eq!(member_keys(&document), vec!["host", "host", "other"]);
    }

    #[test]
    fn yaml_anchors_aliases_merge_keys_and_tags_are_explicit_capability_state() {
        let source = r#"defaults: &defaults
  retries: 3
  port: !!str 8080
  bucket: !Ref MyBucket
  digits: !!int "42"
prod:
  <<: *defaults
  db: *defaults
  hosts: !!seq [a, b]
  extra: !custom {x: 1}
"#;
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        arena_children_are_exclusive(&document);
        let features = document.features();

        let ConfigurationFeatureState::Authored { evidence } = features.anchors() else {
            panic!("anchors are authored: {features:#?}");
        };
        assert_eq!(
            evidence
                .iter()
                .map(|range| slice(source, *range))
                .collect::<Vec<_>>(),
            vec!["&defaults"]
        );

        let ConfigurationFeatureState::Unresolved { evidence } = features.aliases() else {
            panic!("aliases are unresolved: {features:#?}");
        };
        assert_eq!(
            evidence
                .iter()
                .map(|range| slice(source, *range))
                .collect::<Vec<_>>(),
            vec!["*defaults", "*defaults"]
        );
        // The alias occupies its node position as an authored, unexpanded
        // reference rather than the anchored mapping's facts.
        let db = fact_at(&document, &["prod", "db"]);
        assert_eq!(
            configuration_scalar_kind(db),
            ConfigurationScalarKind::Opaque
        );
        assert_eq!(slice(source, db.evidence()), "*defaults");

        let ConfigurationFeatureState::Unresolved { evidence } = features.format_merge() else {
            panic!("merge keys are unresolved: {features:#?}");
        };
        assert_eq!(
            evidence
                .iter()
                .map(|range| slice(source, *range))
                .collect::<Vec<_>>(),
            vec!["<<"]
        );
        // The merge entry itself is an authored member with its authored key.
        assert_eq!(
            slice(source, member_at(&document, &["prod", "<<"]).evidence()),
            "<<: *defaults"
        );

        // A core-schema tag wins over the grammar's plain-scalar resolution;
        // a collection tag that agrees with the shape is resolved; a local
        // tag is the application's to interpret.
        assert_eq!(
            configuration_scalar_kind(fact_at(&document, &["defaults", "port"])),
            ConfigurationScalarKind::String
        );
        assert_eq!(
            slice(source, fact_at(&document, &["defaults", "port"]).evidence()),
            "!!str 8080"
        );
        assert_eq!(
            configuration_scalar_kind(fact_at(&document, &["defaults", "digits"])),
            ConfigurationScalarKind::Integer
        );
        assert_eq!(
            configuration_scalar_kind(fact_at(&document, &["defaults", "bucket"])),
            ConfigurationScalarKind::Opaque
        );
        assert!(matches!(
            fact_at(&document, &["prod", "hosts"]).kind(),
            ConfigurationNodeKind::Sequence { items } if items.len() == 2
        ));
        assert!(matches!(
            fact_at(&document, &["prod", "extra"]).kind(),
            ConfigurationNodeKind::Object { members } if members.len() == 1
        ));
        let ConfigurationFeatureState::Unresolved { evidence } = features.tags() else {
            panic!("a local tag leaves tags unresolved: {features:#?}");
        };
        assert_eq!(
            evidence
                .iter()
                .map(|range| slice(source, *range))
                .collect::<Vec<_>>(),
            vec!["!Ref", "!custom"]
        );

        // YAML defines neither includes nor interpolation.
        assert!(matches!(
            features.includes(),
            ConfigurationFeatureState::NotApplicable
        ));
        assert!(matches!(
            features.interpolation(),
            ConfigurationFeatureState::NotApplicable
        ));

        // With only core-schema tags, the axis is authored and resolved.
        let resolved = yaml_facts("a: !!str 1\nb: !!map {x: 1}\nc: !!null\n");
        assert!(resolved.completeness().is_complete(), "{resolved:#?}");
        assert!(
            matches!(
                resolved.features().tags(),
                ConfigurationFeatureState::Authored { evidence } if evidence.len() == 3
            ),
            "{resolved:#?}"
        );
        assert_eq!(
            configuration_scalar_kind(fact_at(&resolved, &["c"])),
            ConfigurationScalarKind::Null
        );
        assert!(resolved.features().anchors().is_resolved());
        assert!(resolved.features().aliases().is_resolved());
        assert!(resolved.features().format_merge().is_resolved());

        // A plain document authors none of it.
        let plain = yaml_facts("a: 1\n");
        for state in [
            plain.features().anchors(),
            plain.features().aliases(),
            plain.features().format_merge(),
            plain.features().tags(),
        ] {
            assert!(
                matches!(state, ConfigurationFeatureState::NotApplicable),
                "{plain:#?}"
            );
        }
    }

    #[test]
    fn yaml_quoted_keys_decode_through_the_maintained_parser() {
        let source = "\"h\\u00f6st\": one\n'it''s': two\nkey\u{e9}: caf\u{e9}\n\"\": empty\n? |\n  block key\n: three\n";
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(
            member_keys(&document),
            vec!["h\u{f6}st", "it's", "key\u{e9}", "", "block key\n"]
        );
        // The key's evidence stays the authored token even when its decoded
        // text differs from it.
        let host = member_at(&document, &["h\u{f6}st"]);
        let ConfigurationNodeKind::Member { key, .. } = host.kind() else {
            unreachable!()
        };
        assert_eq!(slice(source, key.evidence()), "\"h\\u00f6st\"");
        assert_eq!(slice(source, host.evidence()), "\"h\\u00f6st\": one");
        assert_eq!(
            slice(source, fact_at(&document, &["key\u{e9}"]).evidence()),
            "caf\u{e9}"
        );
        let empty = member_at(&document, &[""]);
        assert_ne!(
            empty.stable_id(ConfigurationFormat::Yaml),
            host.stable_id(ConfigurationFormat::Yaml)
        );
    }

    #[test]
    fn yaml_flow_collections_bare_keys_and_single_pair_items_nest_by_position() {
        let source = "flow: {a: 1, b: [x, y], c, d: }\nmulti: [k: v, plain]\n";
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        arena_children_are_exclusive(&document);
        // `c` and `d:` are keys whose values the author left empty.
        for key in ["c", "d"] {
            let value = fact_at(&document, &["flow", key]);
            assert_eq!(
                configuration_scalar_kind(value),
                ConfigurationScalarKind::Null,
                "{key}"
            );
            assert_eq!(
                value.evidence().start_byte(),
                value.evidence().end_byte(),
                "{key}"
            );
        }
        assert_eq!(
            slice(source, fact_at(&document, &["flow", "b", "1"]).evidence()),
            "y"
        );
        // `[k: v, plain]` is a sequence whose first element is a one-entry
        // mapping, so the entry is reachable only through the index.
        let pair_mapping = fact_at(&document, &["multi", "0"]);
        assert!(matches!(
            pair_mapping.kind(),
            ConfigurationNodeKind::Object { members } if members.len() == 1
        ));
        assert_eq!(slice(source, pair_mapping.evidence()), "k: v");
        assert_eq!(
            configuration_scalar_kind(fact_at(&document, &["multi", "0", "k"])),
            ConfigurationScalarKind::String
        );
        assert_eq!(
            slice(source, fact_at(&document, &["multi", "1"]).evidence()),
            "plain"
        );
    }

    #[test]
    fn yaml_empty_streams_documents_and_items_are_typed_where_the_model_allows() {
        // A stream with no document at all has nothing to root: typed, not a
        // clean empty answer.
        for source in ["", "   \n", "# only a comment\n"] {
            let document = yaml_facts(source);
            assert_eq!(
                recovery_reasons(&document),
                vec![ConfigurationRecoveryReason::UnsupportedConstruct],
                "{source:?}: {document:#?}"
            );
            assert!(matches!(
                document.fact(document.document()).unwrap().kind(),
                ConfigurationNodeKind::Document { root: None }
            ));
        }
        // An explicit document marker opens an authored empty document,
        // which YAML resolves to null.
        let explicit = yaml_facts("---\n");
        assert!(explicit.completeness().is_complete(), "{explicit:#?}");
        let root = fact_at(&explicit, &[]);
        assert_eq!(
            configuration_scalar_kind(root),
            ConfigurationScalarKind::Null
        );
        assert_eq!(root.evidence().start_byte(), root.evidence().end_byte());

        // A top-level scalar and a top-level sequence are documents too.
        let scalar = yaml_facts("just text\n");
        assert_eq!(
            configuration_scalar_kind(fact_at(&scalar, &[])),
            ConfigurationScalarKind::String
        );
        let source = "-\n- second\n";
        let sequence = yaml_facts(source);
        assert!(sequence.completeness().is_complete(), "{sequence:#?}");
        let first = fact_at(&sequence, &["0"]);
        assert_eq!(
            configuration_scalar_kind(first),
            ConfigurationScalarKind::Null
        );
        assert_eq!(first.evidence(), empty_range_at(1));
        assert_eq!(
            slice(source, fact_at(&sequence, &["1"]).evidence()),
            "second"
        );
    }

    #[test]
    fn yaml_multi_document_streams_keep_the_first_document_and_type_the_rest() {
        let source =
            "apiVersion: v1\nkind: Service\n---\napiVersion: apps/v1\nkind: Deployment\n...\n";
        let document = yaml_facts(source);
        assert_eq!(member_keys(&document), vec!["apiVersion", "kind"]);
        assert_eq!(
            slice(source, fact_at(&document, &["kind"]).evidence()),
            "Service"
        );
        let ConfigurationCompleteness::Incomplete { recoveries } = document.completeness() else {
            panic!("a second document is a typed gap: {document:#?}");
        };
        assert_eq!(recoveries.len(), 1, "{recoveries:#?}");
        assert_eq!(
            recoveries[0].reason(),
            ConfigurationRecoveryReason::UnsupportedConstruct
        );
        assert_eq!(
            slice(source, recoveries[0].evidence()),
            "---\napiVersion: apps/v1\nkind: Deployment\n..."
        );
    }

    #[test]
    fn yaml_collection_keys_keep_their_authored_text_as_an_unsupported_construct() {
        let source = "? [a, b]\n: seqkey\nplain: 1\n";
        let document = yaml_facts(source);
        assert_eq!(member_keys(&document), vec!["[a, b]", "plain"]);
        assert_eq!(
            recovery_reasons(&document),
            vec![ConfigurationRecoveryReason::UnsupportedConstruct]
        );
        let ConfigurationCompleteness::Incomplete { recoveries } = document.completeness() else {
            unreachable!()
        };
        assert_eq!(slice(source, recoveries[0].evidence()), "[a, b]");
        assert_eq!(
            slice(source, fact_at(&document, &["[a, b]"]).evidence()),
            "seqkey"
        );
    }

    #[test]
    fn yaml_malformed_documents_are_typed_incomplete() {
        // A tab indent, a mixed mapping/sequence, and an unclosed quote each
        // make the grammar give up on the whole document: no root survives,
        // and the evidence is inside the file.
        for source in [
            "a: 1\n\tb: 2\nc: 3\n",
            "a: 1\n- item\nc: 3\n",
            "a: \"bad \\q escape\"\n",
            "e: \"unclosed\n",
        ] {
            let document = yaml_facts(source);
            let ConfigurationCompleteness::Incomplete { recoveries } = document.completeness()
            else {
                panic!("{source:?} must be incomplete: {document:#?}");
            };
            assert!(
                recoveries.iter().all(|recovery| recovery.reason()
                    == ConfigurationRecoveryReason::MalformedSyntax
                    && recovery.evidence().end_byte() <= source.len()),
                "{source:?}: {recoveries:#?}"
            );
            assert!(
                matches!(
                    document.fact(document.document()).unwrap().kind(),
                    ConfigurationNodeKind::Document { root: None }
                ),
                "{source:?}: {document:#?}"
            );
            // Input the grammar never consumed is malformed evidence too.
            let last = recoveries.last().unwrap();
            assert!(
                source[last.evidence().end_byte()..].trim().is_empty(),
                "{source:?}: {recoveries:#?}"
            );
        }

        // An unclosed flow collection or an unclosed quote followed by more
        // entries recovers around the broken value and keeps the entries
        // before and after it, typed incomplete with the broken token's
        // exact range.
        for (source, broken) in [
            ("a: 1\nb: {x: 1\nc: 3\n", "{x: 1"),
            ("a: 1\nb: \"unclosed\nc: 3\n", "\"unclosed"),
        ] {
            let document = yaml_facts(source);
            arena_children_are_exclusive(&document);
            assert_eq!(member_keys(&document), vec!["a", "b", "c"], "{document:#?}");
            let ConfigurationCompleteness::Incomplete { recoveries } = document.completeness()
            else {
                panic!("{source:?} must be incomplete: {document:#?}");
            };
            assert_eq!(
                recoveries
                    .iter()
                    .map(|recovery| (recovery.reason(), slice(source, recovery.evidence())))
                    .collect::<Vec<_>>(),
                vec![(ConfigurationRecoveryReason::MalformedSyntax, broken)],
                "{document:#?}"
            );
            assert_eq!(
                configuration_scalar_kind(fact_at(&document, &["c"])),
                ConfigurationScalarKind::Integer
            );
        }
    }

    #[test]
    fn yaml_stable_identity_ignores_unrelated_sibling_edits() {
        let before = yaml_facts("target:\n  enabled: true\nother: 1\n");
        let after = yaml_facts(
            "target:\n  enabled: true\nunrelated:\n  - 1\n  - 2\n  - {deep: [x]}\nother: 1\n",
        );
        let enabled = |document: &ConfigurationDocumentFacts| {
            member_at(document, &["target", "enabled"]).stable_id(ConfigurationFormat::Yaml)
        };
        assert_same_configuration_stable_id(enabled(&before), enabled(&after));
        // An edit that changes the value's kind changes the value's identity
        // without moving the member's.
        let retyped = yaml_facts("target:\n  enabled: \"true\"\nother: 1\n");
        assert_eq!(enabled(&before), enabled(&retyped));
        assert_ne!(
            fact_at(&before, &["target", "enabled"]).stable_id(ConfigurationFormat::Yaml),
            fact_at(&retyped, &["target", "enabled"]).stable_id(ConfigurationFormat::Yaml)
        );
    }

    #[test]
    fn yaml_deep_nesting_and_crlf_do_not_crash_or_recurse() {
        let depth = 4_000;
        let mut source = String::new();
        for _ in 0..depth {
            source.push('[');
        }
        source.push('1');
        for _ in 0..depth {
            source.push(']');
        }
        let document = yaml_facts(&source);
        // Whether the grammar admits the depth or recovers, the answer is a
        // valid arena rather than a stack overflow.
        arena_children_are_exclusive(&document);
        if document.completeness().is_complete() {
            assert_eq!(
                document.facts().len(),
                depth + 2,
                "{}",
                document.facts().len()
            );
        }

        let source = "a: 1\r\nb:\r\n  - x\r\n";
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(
            slice(source, member_at(&document, &["a"]).evidence()),
            "a: 1"
        );
        assert_eq!(
            slice(source, fact_at(&document, &["b", "0"]).evidence()),
            "x"
        );
    }

    #[test]
    fn yaml_multi_line_explicit_keys_and_null_spellings_take_their_specified_text() {
        // Found by the yaml-test-suite `in.json` oracle (cases 8KB6, CT4Q,
        // JTV5, NJ66): an explicit key may span lines, and YAML folds the
        // break into one space, so the key is `multi line`, not the authored
        // line structure. A null spelling has no string value and keeps its
        // spelling as its textual identity.
        // Cases 8CWC and UKK6/01 add plain keys that end in a colon, which
        // would read as a mapping if re-parsed outside their context.
        let source =
            "? multi\n  line\n: v\n~: tilde\nnull: word\n\"null\": quoted\ntwo colons::: v\n::\n";
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(
            member_keys(&document),
            vec!["multi line", "~", "null", "null", "two colons::", ":"]
        );
        let ConfigurationNodeKind::Member { key, .. } =
            member_at(&document, &["multi line"]).kind()
        else {
            unreachable!()
        };
        assert_eq!(slice(source, key.evidence()), "multi\n  line");
        // The quoted `"null"` and the plain `null` are the same textual key,
        // so they are distinct occurrences rather than distinct names.
        assert_eq!(
            slice(source, member_at(&document, &["null#2"]).evidence()),
            "\"null\": quoted"
        );
    }

    #[test]
    fn yaml_tag_directive_rebinding_the_secondary_handle_unresolves_shorthand_tags() {
        // Found by the yaml-test-suite `in.json` oracle (case P76L, spec
        // example 6.19): after `%TAG !! tag:example.com,2000:app/`, `!!int`
        // names an application type, not the core integer.
        let source = "%TAG !! tag:example.com,2000:app/\n---\n!!int 1 - 3\n";
        let document = yaml_facts(source);
        assert!(document.completeness().is_complete(), "{document:#?}");
        assert_eq!(
            configuration_scalar_kind(fact_at(&document, &[])),
            ConfigurationScalarKind::Opaque
        );
        assert!(
            matches!(
                document.features().tags(),
                ConfigurationFeatureState::Unresolved { evidence } if evidence.len() == 1
            ),
            "{document:#?}"
        );

        // Rebinding `!!` to the YAML namespace itself, or binding some other
        // handle, leaves the core shorthand intact; the verbatim spelling is
        // always the core type.
        for source in [
            "%TAG !! tag:yaml.org,2002:\n---\n!!int 3\n",
            "%TAG !e! tag:example.com,2000:app/\n---\n!!int 3\n",
            "%TAG !! tag:example.com,2000:app/\n---\n!<tag:yaml.org,2002:int> 3\n",
        ] {
            let document = yaml_facts(source);
            assert_eq!(
                configuration_scalar_kind(fact_at(&document, &[])),
                ConfigurationScalarKind::Integer,
                "{source:?}: {document:#?}"
            );
            assert!(document.features().tags().is_resolved(), "{source:?}");
        }
    }

    /// The route selectors, node kind, and scalar kind of every value fact,
    /// sorted so two adapters over equivalent documents can be compared.
    fn value_shape(document: &ConfigurationDocumentFacts) -> Vec<String> {
        let mut shape: Vec<String> = document
            .facts()
            .iter()
            .filter_map(|fact| {
                match fact.kind() {
                    ConfigurationNodeKind::Object { .. } => Some(("object", None)),
                    ConfigurationNodeKind::Sequence { .. } => Some(("sequence", None)),
                    ConfigurationNodeKind::Scalar { scalar_kind } => {
                        Some(("scalar", Some(*scalar_kind)))
                    }
                    _ => None,
                }
                .map(|(kind, scalar_kind)| {
                    format!("{:?} {kind} {scalar_kind:?}", route_labels(fact))
                })
            })
            .collect();
        shape.sort();
        shape
    }

    /// Operator census over an external corpus.
    ///
    /// `BIFROST_YAML_CENSUS_FILES` names a file listing one YAML path per
    /// line; every file is ingested and tallied by completeness and recovery
    /// reason. `BIFROST_YAML_TEST_SUITE` names a checkout of the `data`
    /// branch of `yaml/yaml-test-suite`; every `in.yaml` beside an `error`
    /// marker must be typed incomplete, every other `in.yaml` must be
    /// complete, and where the suite supplies an `in.json` twin for a
    /// single-document, alias-free, resolved-tag document, the YAML and JSON
    /// adapters must produce the same value shape.
    #[test]
    #[ignore = "operator census over external corpora named by environment variables"]
    fn yaml_census_over_external_corpora() {
        if let Ok(list) = std::env::var("BIFROST_YAML_CENSUS_FILES") {
            let list = std::fs::read_to_string(&list).expect("census file list");
            let mut complete = 0usize;
            let mut incomplete = Vec::new();
            let mut failed = Vec::new();
            let mut facts = 0usize;
            for path in list.lines().filter(|line| !line.is_empty()) {
                let bytes = std::fs::read(path).expect(path);
                match ingest_configuration_document(Path::new(path), &bytes) {
                    ConfigurationIngestionOutcome::Facts(document) => {
                        arena_children_are_exclusive(&document);
                        facts += document.facts().len();
                        if document.completeness().is_complete() {
                            complete += 1;
                        } else {
                            incomplete.push(format!("{path}: {:?}", recovery_reasons(&document)));
                        }
                    }
                    other => failed.push(format!("{path}: {other:?}")),
                }
            }
            println!(
                "census: complete={complete} incomplete={} failed={} facts={facts}",
                incomplete.len(),
                failed.len()
            );
            for line in incomplete.iter().chain(failed.iter()) {
                println!("  {line}");
            }
        }
        if let Ok(suite) = std::env::var("BIFROST_YAML_TEST_SUITE") {
            let mut inputs = Vec::new();
            let mut stack = vec![std::path::PathBuf::from(&suite)];
            while let Some(directory) = stack.pop() {
                for entry in std::fs::read_dir(&directory).expect("suite directory") {
                    let entry = entry.expect("suite entry");
                    // `name/` and `tags/` hold symlinks back into the cases.
                    if entry.file_type().expect("suite entry type").is_symlink() {
                        continue;
                    }
                    let entry = entry.path();
                    if entry.is_dir() {
                        stack.push(entry);
                    } else if entry.file_name().is_some_and(|name| name == "in.yaml") {
                        inputs.push(entry);
                    }
                }
            }
            inputs.sort();
            let mut valid_complete = 0usize;
            let mut valid_incomplete = Vec::new();
            let mut invalid_rejected = 0usize;
            let mut invalid_accepted = Vec::new();
            let mut compared = 0usize;
            let mut skipped = 0usize;
            let mut mismatched = Vec::new();
            for input in inputs {
                let case = input.parent().unwrap();
                let bytes = std::fs::read(&input).expect("in.yaml");
                let document = match ingest_configuration_document(&input, &bytes) {
                    ConfigurationIngestionOutcome::Facts(document) => *document,
                    other => panic!("{}: {other:?}", input.display()),
                };
                arena_children_are_exclusive(&document);
                let label = case.strip_prefix(&suite).unwrap().display().to_string();
                if case.join("error").exists() {
                    if document.completeness().is_complete() {
                        invalid_accepted.push(label);
                    } else {
                        invalid_rejected += 1;
                    }
                    continue;
                }
                if !document.completeness().is_complete() {
                    valid_incomplete.push(format!("{label}: {:?}", recovery_reasons(&document)));
                    continue;
                }
                valid_complete += 1;
                let twin = case.join("in.json");
                let features = document.features();
                let comparable = twin.exists()
                    && matches!(features.aliases(), ConfigurationFeatureState::NotApplicable)
                    && features.tags().is_resolved();
                if !comparable {
                    skipped += 1;
                    continue;
                }
                let json = std::fs::read(&twin).expect("in.json");
                let ConfigurationIngestionOutcome::Facts(json) =
                    ingest_configuration_document(&twin, &json)
                else {
                    skipped += 1;
                    continue;
                };
                if !json.completeness().is_complete() {
                    skipped += 1;
                    continue;
                }
                compared += 1;
                let (yaml_shape, json_shape) = (value_shape(&document), value_shape(&json));
                if yaml_shape != json_shape {
                    mismatched.push(format!(
                        "{label}:\n    yaml {yaml_shape:?}\n    json {json_shape:?}"
                    ));
                }
            }
            println!(
                "suite: valid_complete={valid_complete} valid_incomplete={} invalid_rejected={invalid_rejected} invalid_accepted={} compared={compared} skipped={skipped} mismatched={}",
                valid_incomplete.len(),
                invalid_accepted.len(),
                mismatched.len()
            );
            for line in valid_incomplete
                .iter()
                .chain(invalid_accepted.iter())
                .chain(mismatched.iter())
            {
                println!("  {line}");
            }
        }
    }

    #[test]
    fn toml_table_member_has_authored_key_and_scalar_evidence() {
        let source = "[server]\nhost = \"example\"\n";
        let ConfigurationIngestionOutcome::Facts(document) =
            ingest_configuration_document(Path::new("config.toml"), source.as_bytes())
        else {
            panic!("TOML adapter must return facts")
        };
        assert!(document.completeness().is_complete());
        let member = document
            .facts()
            .iter()
            .find(|fact| {
                matches!(
                    fact.kind(), ConfigurationNodeKind::Member { key, .. } if key.text() == "host"
                )
            })
            .expect("host member");
        let ConfigurationNodeKind::Member {
            key,
            value: Some(value),
            ..
        } = member.kind()
        else {
            unreachable!()
        };
        assert_eq!(
            &source[key.evidence().start_byte()..key.evidence().end_byte()],
            "host"
        );
        let value = document.fact(*value).unwrap();
        assert!(matches!(
            value.kind(),
            ConfigurationNodeKind::Scalar {
                scalar_kind: ConfigurationScalarKind::String
            }
        ));
        assert_eq!(
            &source[value.evidence().start_byte()..value.evidence().end_byte()],
            "\"example\""
        );
    }
}
