//! Parsing of JSON carried inside string attributes without altering it.
//!
//! `serde_json` reads numbers through `i64`/`u64`/`f64`, so a 30-digit account
//! number silently loses digits, and a repeated object key silently loses its
//! first value. Evidence must not change that way, so both cases are detected
//! here on the original text.

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Parses a JSON object or array exactly.
///
/// Returns `None`, so that the caller keeps the original string, for scalars, for
/// invalid JSON, and for documents holding a number that does not survive parsing
/// or a repeated object key.
pub(crate) fn parse_exact(raw: &str) -> Option<Value> {
    if !is_container(raw) {
        return None;
    }
    let value = serde_json::from_str::<UniqueKeys>(raw).ok()?.0;
    quote_inexact_numbers(raw).is_none().then_some(value)
}

/// Parses any JSON document, keeping a number that would lose precision as a
/// string with its original digits. Returns `None` for invalid JSON and for a document
/// with a repeated object key, which cannot be read without losing a value.
pub(crate) fn parse_lenient(raw: &str) -> Option<Value> {
    serde_json::from_str::<IgnoredAny>(raw).ok()?;
    let quoted = quote_inexact_numbers(raw);
    let parsed = serde_json::from_str::<UniqueKeys>(quoted.as_deref().unwrap_or(raw));
    parsed.ok().map(|json| json.0)
}

/// Endings that loggers and SDKs put where they cut a text.
const CUT_MARKERS: [&str; 4] = ["...", "\u{2026}", "[truncated]", "<truncated>"];

/// True when the text is a cut-off JSON object or array: it opens one and ends before
/// it is closed, possibly with a truncation marker. Other text that is not JSON, such
/// as `[INST] be terse`, and several JSON documents in a row are not cut off.
pub(crate) fn looks_cut_off(raw: &str) -> bool {
    if !is_container(raw) {
        return false;
    }
    let mut documents = serde_json::Deserializer::from_str(raw).into_iter::<IgnoredAny>();
    let Some(Err(err)) = documents.find(Result::is_err) else {
        return false;
    };
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).take(2).collect();
    err.is_eof()
        || ((compact == "[{" || compact == "{\"") && without_cut_marker(raw).len() < raw.len())
}

/// True when `cut` is the beginning of `whole`, cut off.
pub(crate) fn is_fragment_of(cut: &str, whole: &str) -> bool {
    cut.len() < whole.len() && whole.starts_with(without_cut_marker(cut)) && looks_cut_off(cut)
}

/// Most texts that begin like a cut-off one which are looked at.
const MAX_CANDIDATES: usize = 1_000;

/// Recorded texts, sorted so that those with a common beginning are next to each other.
pub(crate) struct Texts<'a>(Vec<&'a str>);

impl<'a> Texts<'a> {
    pub(crate) fn new(texts: impl Iterator<Item = &'a str>) -> Self {
        let mut texts: Vec<&str> = texts.collect();
        texts.sort_unstable();
        texts.dedup();
        Self(texts)
    }

    /// True when `cut` is the beginning of one of the texts, cut off.
    pub(crate) fn hold_more_than(&self, cut: &str) -> bool {
        if !looks_cut_off(cut) {
            return false;
        }
        let beginning = without_cut_marker(cut);
        let first = self.0.partition_point(|text| *text < beginning);
        self.0
            .iter()
            .skip(first)
            .take(MAX_CANDIDATES)
            .take_while(|text| text.starts_with(beginning))
            .any(|text| text.len() > cut.len())
    }
}

/// The text without trailing whitespace and truncation marker.
fn without_cut_marker(raw: &str) -> &str {
    let raw = raw.trim_end();
    CUT_MARKERS
        .iter()
        .find_map(|marker| raw.strip_suffix(marker))
        .unwrap_or(raw)
}

fn is_container(raw: &str) -> bool {
    raw.trim_start().starts_with(['{', '['])
}

/// Quotes every number of a valid JSON text that parsing would alter; `None` when
/// all numbers are exact.
fn quote_inexact_numbers(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    let mut i = 0;
    let mut in_string = false;
    while let Some(&b) = bytes.get(i) {
        if in_string {
            match b {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
            i += 1;
        } else if b == b'-' || b.is_ascii_digit() {
            let len = bytes
                .iter()
                .skip(i)
                .take_while(|c| c.is_ascii_digit() || b"+-.eE".contains(c))
                .count();
            let end = i + len;
            let token = raw.get(i..end).unwrap_or_default();
            if !is_exact(token) {
                out.push_str(raw.get(copied..i).unwrap_or_default());
                out.push('"');
                out.push_str(token);
                out.push('"');
                copied = end;
            }
            i = end;
        } else {
            in_string = b == b'"';
            i += 1;
        }
    }
    if copied == 0 {
        return None;
    }
    out.push_str(raw.get(copied..).unwrap_or_default());
    Some(out)
}

/// True when the number keeps its decimal value through `serde_json`.
fn is_exact(token: &str) -> bool {
    let Ok(Value::Number(parsed)) = serde_json::from_str::<Value>(token) else {
        return false;
    };
    let original = decimal(token);
    original.is_some() && original == decimal(&parsed.to_string())
}

/// A decimal number as (negative, significant digits, power of ten).
fn decimal(text: &str) -> Option<(bool, String, i64)> {
    let (negative, text) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i64>().ok()?),
        None => (text, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let digits = digits.trim_start_matches('0');
    let significant = digits.trim_end_matches('0');
    if significant.is_empty() {
        return Some((false, String::new(), 0));
    }
    let shift = i64::try_from(digits.len() - significant.len()).ok()?;
    let exponent = exponent
        .checked_sub(i64::try_from(fraction.len()).ok()?)?
        .checked_add(shift)?;
    Some((negative, significant.to_owned(), exponent))
}

/// A JSON value whose objects have no repeated keys.
struct UniqueKeys(Value);

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_unit<E: de::Error>(self) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(Value::from(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(Value::from(v)))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(Value::from(v)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(Value::String(v.to_owned())))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<UniqueKeys, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueKeys(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(UniqueKeys(Value::Array(items)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
                let mut object = Map::new();
                while let Some((key, UniqueKeys(value))) = map.next_entry::<String, UniqueKeys>()? {
                    if object.insert(key, value).is_some() {
                        return Err(de::Error::custom("repeated object key"));
                    }
                }
                Ok(UniqueKeys(Value::Object(object)))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_parsing_refuses_anything_it_would_alter() {
        assert_eq!(
            parse_exact(r#"{"a":1,"b":[1.5,-2e3,0.10]}"#),
            Some(json!({"a":1,"b":[1.5,-2000.0,0.1]}))
        );
        for raw in [
            "1.10",
            "57",
            "true",
            "rainy",
            r#"{"account":123456789012345678901234567890}"#,
            r#"[0.12345678901234567890123]"#,
            r#"{"a":1e999}"#,
            r#"{"a":1,"a":2}"#,
            r#"{"cut":"#,
        ] {
            assert_eq!(parse_exact(raw), None, "{raw}");
        }
    }

    #[test]
    fn lenient_parsing_keeps_the_digits_of_inexact_numbers() {
        assert_eq!(
            parse_lenient(r#"[{"n":123456789012345678901234567890,"s":"1e999 \" 12","k":2}]"#),
            Some(json!([{"n":"123456789012345678901234567890","s":"1e999 \" 12","k":2}]))
        );
        assert_eq!(parse_lenient(r#"[{"role": "us"#), None);
        assert_eq!(parse_lenient(r#"[{"content":"a","content":"b"}]"#), None);
    }

    #[test]
    fn cut_off_json_is_recognised() {
        assert!(looks_cut_off(r#" [ {"type":"te"#));
        assert!(!looks_cut_off("[INST] be terse"));
        assert!(!looks_cut_off(r#"[{"type":"text"}]"#));
        for cut in [
            "[",
            "[\"a\",\"b",
            "[[1,",
            "{\"a\":1}\n{\"b\":",
            "[{\"a\":1...",
        ] {
            assert!(looks_cut_off(cut), "{cut}");
        }
        for text in [
            "{\"a\":1}\n{\"b\":2}\n",
            "[1] a footnote",
            "{'a': 1}",
            "{\"a\": x}",
        ] {
            assert!(!looks_cut_off(text), "{text}");
        }
        assert!(is_fragment_of(
            "{\"a\":\"/etc/pas...",
            "{\"a\":\"/etc/passwd\"}"
        ));
        assert!(!is_fragment_of("{\"a\":\"/etc/pas", "{\"a\":\"/usr\"}"));
    }
}
