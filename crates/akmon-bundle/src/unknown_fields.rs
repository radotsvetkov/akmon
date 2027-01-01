//! Finding manifest fields that this version does not know.
//!
//! Such fields are accepted, so that later AGEF versions can add some, but no signature covers them
//! and nothing checks them. [`unknown_manifest_fields`] lists them so that the report can say so.

use std::fmt;

use serde::Deserializer;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::error::BundleError;
use crate::timestamp::TIMESTAMPS_FIELD;

/// Most field names kept.
const MAX_NAMES: usize = 20;

/// Longest field name kept, in characters.
const MAX_NAME_CHARS: usize = 200;

const MANIFEST_FIELDS: &[&str] = &[
    "agef_version",
    "producer",
    "session",
    "hash_algorithm",
    "object_count",
    "event_count",
    "signatures",
    "operator_attestations",
    TIMESTAMPS_FIELD,
];
const PRODUCER_FIELDS: &[&str] = &["name", "version"];
const SESSION_FIELDS: &[&str] = &["id", "head", "created_at", "ended_at"];
const SIGNATURE_FIELDS: &[&str] = &[
    "scheme",
    "key_id",
    "statement_version",
    "signature",
    "created_at",
];
const ATTESTATION_FIELDS: &[&str] = &[
    "scheme",
    "key_id",
    "statement_version",
    "operator_id",
    "display_name",
    "role",
    "org",
    "signature",
    "created_at",
];
const TIMESTAMP_FIELDS: &[&str] = &["scheme", "target", "key_id", "token"];

/// Manifest fields that this version does not know, including fields of nested objects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnknownManifestFields {
    /// The first names, as paths such as `signatures[0].signed_by`. They come from the bundle and
    /// are neither escaped nor quoted.
    pub names: Vec<String>,
    /// How many there are, listed or not.
    pub total: u64,
}

impl UnknownManifestFields {
    fn add(&mut self, prefix: &str, name: &str) {
        self.total = self.total.saturating_add(1);
        if self.names.len() < MAX_NAMES {
            let name: String = name.chars().take(MAX_NAME_CHARS).collect();
            self.names.push(format!("{prefix}{name}"));
        }
    }

    /// Lists the unknown fields of the object `raw` and hands the known ones to `known_field`.
    /// Anything but an object is left to the manifest parser.
    fn object(
        &mut self,
        raw: &str,
        prefix: &str,
        known: &[&str],
        mut known_field: impl FnMut(&mut Self, &str, &str),
    ) {
        let visitor = Entries(|name: String, value: &RawValue| {
            if known.contains(&name.as_str()) {
                known_field(self, &name, value.get());
            } else {
                self.add(prefix, &name);
            }
        });
        // The caller has parsed this JSON before; the only failure left is a value of another type.
        let _ = serde_json::Deserializer::from_str(raw).deserialize_map(visitor);
    }

    /// The same for every object in the array `raw`.
    fn objects(&mut self, raw: &str, field: &str, known: &[&str]) {
        let visitor = Items(|index: usize, value: &RawValue| {
            self.object(
                value.get(),
                &format!("{field}[{index}]."),
                known,
                |_, _, _| {},
            );
        });
        let _ = serde_json::Deserializer::from_str(raw).deserialize_seq(visitor);
    }
}

/// Lists the unknown fields of a manifest that has already been parsed successfully.
///
/// # Errors
///
/// Fails when `manifest` is not UTF-8.
pub(crate) fn unknown_manifest_fields(
    manifest: &[u8],
) -> Result<UnknownManifestFields, BundleError> {
    let text = std::str::from_utf8(manifest)
        .map_err(|_| BundleError::InvalidManifest("manifest.json is not UTF-8".to_owned()))?;
    let mut found = UnknownManifestFields::default();
    let mut timestamps_seen = false;
    found.object(text, "", MANIFEST_FIELDS, |found, name, value| match name {
        "producer" => found.object(value, "producer.", PRODUCER_FIELDS, |_, _, _| {}),
        "session" => found.object(value, "session.", SESSION_FIELDS, |_, _, _| {}),
        "signatures" => found.objects(value, name, SIGNATURE_FIELDS),
        "operator_attestations" => found.objects(value, name, ATTESTATION_FIELDS),
        TIMESTAMPS_FIELD => {
            // The manifest parser refuses every other repeated field; of this one, it uses the last.
            if std::mem::replace(&mut timestamps_seen, true) {
                found.add("", "timestamps (repeated; only the last one was read)");
            }
            found.objects(value, name, TIMESTAMP_FIELDS);
        }
        _ => {}
    });
    Ok(found)
}

/// Calls the function for every entry of a JSON object, keeping nothing.
struct Entries<F>(F);

impl<'de, F: FnMut(String, &'de RawValue)> Visitor<'de> for Entries<F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        while let Some((name, value)) = map.next_entry()? {
            (self.0)(name, value);
        }
        Ok(())
    }
}

/// Calls the function for every item of a JSON array, keeping nothing.
struct Items<F>(F);

impl<'de, F: FnMut(usize, &'de RawValue)> Visitor<'de> for Items<F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        let mut index = 0;
        while let Some(value) = seq.next_element()? {
            (self.0)(index, value);
            index += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(manifest: &str) -> Vec<String> {
        unknown_manifest_fields(manifest.as_bytes())
            .expect("UTF-8")
            .names
    }

    #[test]
    fn t_unknown_fields_are_found_at_every_level() {
        assert!(
            names(r#"{"agef_version":"0.1.3","session":{"id":"x"},"signatures":null}"#).is_empty()
        );
        assert_eq!(
            names(
                r#"{"approved_by":{"name":"CISO"},"producer":{"name":"a","cert":1},
                    "session":{"title":1},"signatures":[{"scheme":"x"},{"signed_by":"CISO"}],
                    "operator_attestations":[{"ok":true}],"timestamps":[{"time":1}],"timestamps":[]}"#
            ),
            [
                "approved_by",
                "producer.cert",
                "session.title",
                "signatures[1].signed_by",
                "operator_attestations[0].ok",
                "timestamps[0].time",
                "timestamps (repeated; only the last one was read)",
            ]
        );
    }

    #[test]
    fn t_the_list_is_bounded_but_the_count_is_not() {
        let fields: Vec<String> = (0..1000).map(|n| format!("\"x{n}\":0")).collect();
        let found =
            unknown_manifest_fields(format!("{{{}}}", fields.join(",")).as_bytes()).expect("UTF-8");
        assert_eq!((found.names.len(), found.total), (MAX_NAMES, 1000));
    }
}
