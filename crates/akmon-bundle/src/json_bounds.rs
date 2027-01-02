//! Bounded, escaped copies of attacker-controlled JSON for reports.

use std::fmt;

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

use crate::sanitize::{sanitize_bounded, sanitize_display};

/// Most metadata keys kept for one record.
pub const MAX_METADATA_KEYS: usize = 64;

/// Largest single value copied, in bytes of JSON.
const MAX_VALUE_BYTES: usize = 4 << 10;

/// Most JSON bytes copied from one config object.
const MAX_TOTAL_BYTES: usize = 1 << 20;

/// Longest object key kept, in characters.
const MAX_KEY_CHARS: usize = 200;

/// The object key that `serde_json` reserves for [`RawValue`].
const RESERVED_KEY: &str = "$serde_json::private::RawValue";

/// Checks untrusted JSON before it is parsed into a [`Value`].
///
/// With the `raw_value` feature, `serde_json` before 1.0.157 parses the string under
/// [`RESERVED_KEY`] as JSON again, with a fresh depth limit, so nesting that key overflows the stack
/// (RUSTSEC-2026-0650). This walk never does that and stays within the normal limit.
///
/// # Errors
///
/// Fails when the input is not JSON, is nested too deeply, or has an object with the reserved key.
pub(crate) fn refuse_reserved_key(json: &[u8]) -> Result<(), serde_json::Error> {
    serde_json::from_slice::<NoReservedKey>(json).map(|_| ())
}

/// Any JSON value without [`RESERVED_KEY`]; keeps nothing.
struct NoReservedKey;

/// Most commas, colons and opening brackets outside the strings of a manifest, which is at least its
/// number of JSON values. A parsed value needs up to a few hundred bytes of memory, so a few
/// megabytes of tiny ones would need gigabytes. A real manifest has some dozens.
const MAX_MANIFEST_SEPARATORS: usize = 50_000;

/// Refuses a manifest that could not be parsed safely: one with a reserved key at any depth, or
/// with more than [`MAX_MANIFEST_SEPARATORS`]. Needs no memory for the values itself.
pub(crate) fn check_manifest(json: &[u8]) -> Result<(), serde_json::Error> {
    if count_separators(json) > MAX_MANIFEST_SEPARATORS {
        return Err(serde_json::Error::custom(format!(
            "too many JSON values (more than {MAX_MANIFEST_SEPARATORS})"
        )));
    }
    refuse_reserved_key(json)
}

/// Every JSON value but the first follows one of the bytes counted here.
fn count_separators(json: &[u8]) -> usize {
    let (mut count, mut in_string, mut escaped) = (0, false, false);
    for &byte in json {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b',' | b':' | b'[' if !in_string => count += 1,
            _ => {}
        }
    }
    count
}

impl<'de> Deserialize<'de> for NoReservedKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Self)
    }
}

impl<'de> Visitor<'de> for NoReservedKey {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == RESERVED_KEY {
                return Err(A::Error::custom("reserved JSON key"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }
}

/// How much free-form JSON may still be copied from one config object into the report.
pub(crate) struct JsonBudget {
    remaining: usize,
}

impl Default for JsonBudget {
    fn default() -> Self {
        Self {
            remaining: MAX_TOTAL_BYTES,
        }
    }
}

impl JsonBudget {
    /// Returns the value with every string escaped for display, or the marker the importer itself
    /// uses, `{"akmon_omitted_bytes": n}`, when the value or the running total is too large.
    pub(crate) fn admit(&mut self, raw: &RawValue) -> Value {
        let size = raw.get().len();
        if size <= MAX_VALUE_BYTES
            && size <= self.remaining
            && refuse_reserved_key(raw.get().as_bytes()).is_ok()
            && let Ok(value) = serde_json::from_str(raw.get())
        {
            self.remaining -= size;
            return escape(value);
        }
        Value::Object(Map::from_iter([(
            "akmon_omitted_bytes".to_owned(),
            Value::from(size),
        )]))
    }
}

/// Escapes every string and object key. The input is at most [`MAX_VALUE_BYTES`] long, and the JSON
/// parser limits its nesting depth.
fn escape(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(sanitize_display(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(escape).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| (sanitize_bounded(&key, MAX_KEY_CHARS), escape(value)))
                .collect(),
        ),
        scalar => scalar,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_with_too_many_values_is_refused_before_it_is_parsed() {
        let list = |n: usize, item: &str| format!("{{\"x\":[{}]}}", vec![item; n].join(","));
        // Separators inside strings are no values, also after an escaped quote.
        assert!(
            check_manifest(list(1, &format!("\"\\\"{}\"", "[,:".repeat(90_000))).as_bytes())
                .is_ok()
        );
        assert!(check_manifest(list(9_000, "{\"a\":1}").as_bytes()).is_ok());
        for item in ["0", "[]", "{}", "\"\"", "{\"\":0}"] {
            let err = check_manifest(list(60_000, item).as_bytes()).expect_err(item);
            assert!(err.to_string().contains("too many JSON values"), "{err}");
        }
    }

    #[test]
    fn t_reserved_key_is_refused_at_any_position() {
        let ok = r#"{"a":[null,true,-1,2,1.5,"$serde_json::private::RawValue"],"b":{}}"#;
        assert!(refuse_reserved_key(ok.as_bytes()).is_ok());
        for bad in [
            r#"{"$serde_json::private::RawValue":"1"}"#,
            r#"[{"a":1,"b":{"\u0024serde_json::private::RawValue":"1"}}]"#,
        ] {
            assert!(refuse_reserved_key(bad.as_bytes()).is_err(), "{bad}");
            // From 1.0.157 `serde_json` refuses the key itself; before that, `admit` must.
            if let Ok(raw) = RawValue::from_string(bad.to_owned()) {
                let admitted = JsonBudget::default().admit(&raw);
                assert_eq!(admitted["akmon_omitted_bytes"], bad.len());
            }
        }
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(refuse_reserved_key(deep.as_bytes()).is_err());
    }
}
