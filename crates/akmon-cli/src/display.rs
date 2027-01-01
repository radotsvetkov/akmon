//! Display forms of hashes and timestamps shared by the evidence commands.

use chrono::{DateTime, Utc};

pub(crate) fn truncate_hash(hash: &akmon_journal::Hash) -> String {
    let hex = hash.to_hex();
    if hex.len() <= 8 {
        format!("{hex}...")
    } else {
        format!("{}...", &hex[..8])
    }
}

pub(crate) fn format_hash_full(hash: &akmon_journal::Hash) -> String {
    hash.to_hex()
}

pub(crate) fn format_optional_hash_full(hash: Option<&akmon_journal::Hash>) -> String {
    hash.map_or_else(|| "none".to_owned(), format_hash_full)
}

pub(crate) fn format_iso_utc(epoch_seconds: i64, nanos: u32) -> String {
    DateTime::<Utc>::from_timestamp(epoch_seconds, nanos)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_else(|| "invalid-timestamp".to_owned())
}

pub(crate) fn format_time_utc(epoch_seconds: i64, nanos: u32) -> String {
    DateTime::<Utc>::from_timestamp(epoch_seconds, nanos)
        .map(|dt| dt.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "invalid-time".to_owned())
}

pub(crate) fn format_parents_verbose(parents: &[akmon_journal::Hash]) -> Vec<String> {
    if parents.is_empty() {
        return vec!["  parent: none".to_owned()];
    }
    if parents.len() == 1 {
        return vec![format!("  parent: {}", format_hash_full(&parents[0]))];
    }
    let mut lines = vec!["  parents:".to_owned()];
    for parent in parents {
        lines.push(format!("    - {}", format_hash_full(parent)));
    }
    lines
}
