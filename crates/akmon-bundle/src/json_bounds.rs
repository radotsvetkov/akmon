//! Bounded, escaped copies of attacker-controlled JSON for reports.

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
