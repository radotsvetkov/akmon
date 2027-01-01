//! Parsing of the JSON text in which providers send tool arguments.

use serde_json::{Map, Value};

/// Key of the object that stands in for arguments that are not valid JSON.
const INVALID_ARGUMENTS_KEY: &str = "akmon_invalid_json_arguments";

/// Parses the argument text of one tool call; no text means no arguments.
///
/// Text that is not valid JSON, for example because the reply was cut off, is kept as it came in
/// an object that [`invalid_tool_arguments`] recognises. The journal then shows what the model
/// sent, and the call is refused instead of running with other arguments. An object is used
/// because some providers accept nothing else when the call is sent back to them.
pub(crate) fn parse_tool_arguments(raw: &str) -> Value {
    if raw.trim().is_empty() {
        return Value::Object(Map::new());
    }
    serde_json::from_str(raw).unwrap_or_else(|_| {
        let mut marked = Map::new();
        marked.insert(INVALID_ARGUMENTS_KEY.to_owned(), Value::from(raw));
        Value::Object(marked)
    })
}

/// The original text of tool arguments that were not valid JSON, or `None` for usable arguments.
#[must_use]
pub fn invalid_tool_arguments(arguments: &Value) -> Option<&str> {
    let object = arguments.as_object().filter(|o| o.len() == 1)?;
    object.get(INVALID_ARGUMENTS_KEY)?.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn invalid_json_is_kept_and_recognised() {
        for raw in [
            "{bad json",
            r#"{"path":"src/z.txt","content":"trunc"#,
            "{} {}",
        ] {
            assert_eq!(
                invalid_tool_arguments(&parse_tool_arguments(raw)),
                Some(raw)
            );
        }
    }

    #[test]
    fn valid_and_missing_arguments_are_not_marked() {
        assert_eq!(parse_tool_arguments(" "), json!({}));
        assert_eq!(parse_tool_arguments(r#"{"a":1}"#), json!({"a": 1}));
        assert_eq!(invalid_tool_arguments(&json!({})), None);
        assert_eq!(invalid_tool_arguments(&json!("{bad")), None);
    }
}
