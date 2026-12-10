//! Exact retained-storage accounting for bounded policy report values.

#[cfg(test)]
use std::mem::size_of;

pub(crate) use brokk_bifrost_policy_api::{
    RetainedSize, retained_extra, retained_size_with_extras, retained_vec_size_from_parts,
};

#[cfg(test)]
#[path = "retained/accounting_tests.rs"]
mod accounting_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_accounting_includes_spare_capacity_and_nested_owned_bytes() {
        let mut values = Vec::with_capacity(4);
        values.push(String::from("abc"));
        let expected = size_of::<Vec<String>>()
            + 3 * size_of::<String>()
            + size_of::<String>()
            + values[0].capacity();
        assert_eq!(values.retained_size(), expected);
    }

    #[test]
    fn json_accounting_includes_nested_strings_and_spare_array_capacity() {
        let mut scalar = String::with_capacity(64);
        scalar.push_str("true");
        let string_bytes = scalar.capacity();
        let mut values = Vec::with_capacity(8);
        values.push(serde_json::Value::String(scalar));
        let array_bytes = values.capacity() * size_of::<serde_json::Value>();
        let key = String::from("contributors");
        let key_bytes = key.capacity();
        let mut object = serde_json::Map::new();
        object.insert(key, serde_json::Value::Array(values));
        let value = serde_json::Value::Object(object);
        let expected = size_of::<serde_json::Value>()
            + size_of::<String>()
            + size_of::<serde_json::Value>()
            + key_bytes
            + array_bytes
            + string_bytes;
        assert_eq!(value.retained_size(), expected);
        assert!(value.retained_size() > value.to_string().len());
    }
}
