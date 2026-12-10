//! Canonical, key-sorted JSON text for diagnostics and reason evidence.
//!
//! `serde_json` keeps object keys in insertion order only under its
//! `preserve_order` feature, and Cargo unifies that feature into every crate of
//! a build that selects any crate enabling it (the policy crate's tests do).
//! JSON built with `json!` or a `Map` would otherwise render differently in a
//! workspace build and a single-crate build (#6112). Render through these
//! functions whenever the bytes are compared, persisted or digested.

use serde_json::Value;

/// Renders `value` as compact JSON with the keys of every nested object sorted.
pub fn key_sorted_json(mut value: Value) -> String {
    value.sort_all_objects();
    value.to_string()
}

/// Renders `text` through [`key_sorted_json`] when it parses as JSON and
/// returns it unchanged otherwise, for evidence that may be plain text.
///
/// JSON nested inside a string value is not parsed, so sort such evidence
/// before embedding it.
pub fn key_sorted_json_or_text(text: String) -> String {
    match serde_json::from_str(&text) {
        Ok(value) => key_sorted_json(value),
        Err(_) => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_every_nested_object_and_keeps_array_order() {
        let mut inner = serde_json::Map::new();
        inner.insert("z".into(), Value::Null);
        inner.insert("a".into(), Value::Bool(true));
        let mut outer = serde_json::Map::new();
        outer.insert(
            "list".into(),
            serde_json::json!([2, Value::Object(inner), "x"]),
        );
        outer.insert("count".into(), serde_json::json!(1.5));
        let rendered = r#"{"count":1.5,"list":[2,{"a":true,"z":null},"x"]}"#;
        assert_eq!(key_sorted_json(Value::Object(outer)), rendered);
        assert_eq!(
            key_sorted_json_or_text(
                r#"{ "list": [2, {"z": null, "a": true}, "x"], "count": 1.5 }"#.to_owned()
            ),
            rendered
        );
    }

    #[test]
    fn keeps_plain_text_and_does_not_parse_json_nested_in_strings() {
        assert_eq!(
            key_sorted_json_or_text("missing {b, a}".to_owned()),
            "missing {b, a}"
        );
        assert_eq!(
            key_sorted_json_or_text(r#"{"s":"{\"b\":1,\"a\":2}"}"#.to_owned()),
            r#"{"s":"{\"b\":1,\"a\":2}"}"#
        );
    }
}
