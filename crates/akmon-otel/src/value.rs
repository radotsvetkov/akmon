//! Typed OTLP/JSON scalar and `AnyValue` deserialization (OTEL-4).
//!
//! See [`crate::otlp`] for the leniency rules these types implement.

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Map, Value, json};
use std::fmt;

/// A single attribute key/value pair.
#[derive(Debug, Deserialize)]
pub(crate) struct KeyValue {
    #[serde(default)]
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) value: AnyValue,
}

/// OTLP `ArrayValue` wrapper.
#[derive(Debug, Default, Deserialize)]
struct ArrayValue {
    #[serde(default)]
    values: Vec<AnyValue>,
}

/// OTLP `KvlistValue` wrapper.
#[derive(Debug, Default, Deserialize)]
struct KvList {
    #[serde(default)]
    values: Vec<KeyValue>,
}

/// A 64-bit OTLP integer transported as a JSON string or number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum IntLike {
    /// Absent or `null`.
    #[default]
    Missing,
    /// A well-formed integer.
    Valid(i128),
    /// Present but not an integer (non-numeric string, fractional number, ...).
    Invalid,
}

impl<'de> Deserialize<'de> for IntLike {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = IntLike;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an int64 as a JSON number or decimal string")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<IntLike, E> {
                Ok(IntLike::Valid(i128::from(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<IntLike, E> {
                Ok(IntLike::Valid(i128::from(v)))
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<IntLike, E> {
                Ok(IntLike::Invalid)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<IntLike, E> {
                Ok(v.trim()
                    .parse::<i128>()
                    .map_or(IntLike::Invalid, IntLike::Valid))
            }
            fn visit_bool<E: de::Error>(self, _v: bool) -> Result<IntLike, E> {
                Ok(IntLike::Invalid)
            }
            fn visit_unit<E: de::Error>(self) -> Result<IntLike, E> {
                Ok(IntLike::Missing)
            }
            fn visit_none<E: de::Error>(self) -> Result<IntLike, E> {
                Ok(IntLike::Missing)
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// A `doubleValue` payload: number, numeric string, or NaN/Infinity spelling.
struct DoubleLike(Option<f64>);

impl<'de> Deserialize<'de> for DoubleLike {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = DoubleLike;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a double as a JSON number or proto-JSON string")
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<DoubleLike, E> {
                Ok(DoubleLike(Some(v)))
            }
            #[allow(clippy::cast_precision_loss)]
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<DoubleLike, E> {
                Ok(DoubleLike(Some(v as f64)))
            }
            #[allow(clippy::cast_precision_loss)]
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<DoubleLike, E> {
                Ok(DoubleLike(Some(v as f64)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<DoubleLike, E> {
                Ok(DoubleLike(match v {
                    "NaN" => Some(f64::NAN),
                    "Infinity" => Some(f64::INFINITY),
                    "-Infinity" => Some(f64::NEG_INFINITY),
                    other => other.trim().parse::<f64>().ok(),
                }))
            }
            fn visit_unit<E: de::Error>(self) -> Result<DoubleLike, E> {
                Ok(DoubleLike(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// OTLP `AnyValue`, normalized.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) enum AnyValue {
    /// UTF-8 string value.
    String(String),
    /// Boolean value.
    Bool(bool),
    /// 64-bit integer value.
    Int(i64),
    /// Double value (may be non-finite).
    Double(f64),
    /// Base64-encoded bytes value, kept verbatim.
    Bytes(String),
    /// Array of values.
    Array(Vec<AnyValue>),
    /// Nested key/value list, in source order.
    Kvlist(Vec<(String, AnyValue)>),
    /// No value set (`{}` or `null`).
    #[default]
    Empty,
    /// A value that is there but cannot be read: a malformed scalar, several values
    /// at once, or a kind of value this importer does not know.
    Invalid,
}

impl<'de> Deserialize<'de> for AnyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AnyValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an OTLP AnyValue object")
            }
            fn visit_unit<E: de::Error>(self) -> Result<AnyValue, E> {
                Ok(AnyValue::Empty)
            }
            fn visit_none<E: de::Error>(self) -> Result<AnyValue, E> {
                Ok(AnyValue::Empty)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<AnyValue, A::Error> {
                let mut out = AnyValue::Empty;
                let mut unknown = false;
                while let Some(key) = map.next_key::<String>()? {
                    let value = match key.as_str() {
                        "stringValue" => map
                            .next_value::<Option<String>>()?
                            .map_or(AnyValue::Empty, AnyValue::String),
                        "boolValue" => map
                            .next_value::<Option<bool>>()?
                            .map_or(AnyValue::Empty, AnyValue::Bool),
                        "intValue" => match map.next_value::<IntLike>()? {
                            IntLike::Missing => AnyValue::Empty,
                            IntLike::Invalid => AnyValue::Invalid,
                            IntLike::Valid(v) => {
                                i64::try_from(v).map_or(AnyValue::Invalid, AnyValue::Int)
                            }
                        },
                        "doubleValue" => match map.next_value::<DoubleLike>()? {
                            DoubleLike(Some(d)) => AnyValue::Double(d),
                            DoubleLike(None) => AnyValue::Invalid,
                        },
                        "bytesValue" => map
                            .next_value::<Option<String>>()?
                            .map_or(AnyValue::Empty, AnyValue::Bytes),
                        "arrayValue" => {
                            let arr = map.next_value::<Option<ArrayValue>>()?.unwrap_or_default();
                            AnyValue::Array(arr.values)
                        }
                        "kvlistValue" => {
                            let kv = map.next_value::<Option<KvList>>()?.unwrap_or_default();
                            AnyValue::Kvlist(
                                kv.values.into_iter().map(|e| (e.key, e.value)).collect(),
                            )
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            unknown = true;
                            continue;
                        }
                    };
                    if !matches!(value, AnyValue::Empty) {
                        // At most one kind of value may be set.
                        let first = matches!(out, AnyValue::Empty);
                        out = if first { value } else { AnyValue::Invalid };
                    }
                }
                let unreadable = unknown && matches!(out, AnyValue::Empty);
                Ok(if unreadable { AnyValue::Invalid } else { out })
            }
        }
        deserializer.deserialize_any(V)
    }
}

impl AnyValue {
    /// Returns the string payload when this value is a `stringValue`.
    #[must_use]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the integer payload.
    #[must_use]
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns a floating-point payload from a `doubleValue` or `intValue`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Double(d) => Some(*d),
            Self::Int(v) => Some(*v as f64),
            _ => None,
        }
    }

    /// Returns the array elements when this value is an `arrayValue`.
    #[must_use]
    pub(crate) fn as_array(&self) -> Option<&[AnyValue]> {
        match self {
            Self::Array(values) => Some(values.as_slice()),
            _ => None,
        }
    }

    /// Converts this value into plain JSON (structured OTLP attributes such as an
    /// `arrayValue` of `kvlistValue` messages become JSON arrays of objects).
    ///
    /// Non-finite doubles use the proto-JSON spellings as strings, bytes become
    /// `{"bytes_base64": "..."}`, and empty/invalid values become `null`. A kvlist
    /// that gives one key two different values cannot be an object; it stays a list of
    /// `{"key": .., "value": ..}` entries, as in OTLP.
    #[must_use]
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::String(s) => Value::String(s.clone()),
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(v) => Value::from(*v),
            Self::Double(d) => json_double(*d),
            Self::Bytes(b) => {
                let mut obj = Map::new();
                obj.insert("bytes_base64".to_owned(), Value::String(b.clone()));
                Value::Object(obj)
            }
            Self::Array(values) => Value::Array(values.iter().map(Self::to_json).collect()),
            Self::Kvlist(entries) => {
                let mut obj = Map::new();
                for (k, v) in entries {
                    let value = v.to_json();
                    if obj.get(k).is_some_and(|first| *first != value) {
                        return entries
                            .iter()
                            .map(|(k, v)| json!({"key": k, "value": v.to_json()}))
                            .collect();
                    }
                    obj.insert(k.clone(), value);
                }
                Value::Object(obj)
            }
            Self::Empty | Self::Invalid => Value::Null,
        }
    }

    /// True when this value, or a value nested in it, could not be read.
    #[must_use]
    pub(crate) fn has_invalid(&self) -> bool {
        match self {
            Self::Invalid => true,
            Self::Array(values) => values.iter().any(Self::has_invalid),
            Self::Kvlist(entries) => entries.iter().any(|(_, v)| v.has_invalid()),
            _ => false,
        }
    }

    /// Converts a JSON value into an `AnyValue`.
    ///
    /// Scalars map to their OTLP counterparts. Nested objects and arrays, and
    /// numbers that are not 64-bit integers, are kept as their JSON text, which
    /// every content reader parses again.
    #[must_use]
    pub(crate) fn from_json(value: Value) -> Self {
        match value {
            Value::Null => Self::Empty,
            Value::Bool(b) => Self::Bool(b),
            Value::String(s) => Self::String(s),
            Value::Number(n) => n
                .as_i64()
                .map_or_else(|| Self::String(n.to_string()), Self::Int),
            nested => Self::String(nested.to_string()),
        }
    }

    /// True when the attribute carries no usable value.
    #[must_use]
    pub(crate) fn is_missing(&self) -> bool {
        matches!(self, Self::Empty | Self::Invalid)
    }
}

/// Encodes a double as JSON, using proto-JSON strings for non-finite values.
pub(crate) fn json_double(d: f64) -> Value {
    if d.is_nan() {
        Value::String("NaN".to_owned())
    } else if d.is_infinite() {
        Value::String(if d > 0.0 { "Infinity" } else { "-Infinity" }.to_owned())
    } else {
        serde_json::Number::from_f64(d).map_or(Value::Null, Value::Number)
    }
}
