//! Display forms of hashes and timestamps shared by the evidence commands.

use time::OffsetDateTime;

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

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`, with further digits cut off.
pub(crate) fn format_iso_utc(epoch_seconds: i64, nanos: u32) -> String {
    let Some(t) = utc_time(epoch_seconds, nanos) else {
        return "invalid-timestamp".to_owned();
    };
    // ISO 8601 wants a sign on years outside 0000 to 9999.
    let year = if (0..=9999).contains(&t.year()) {
        format!("{:04}", t.year())
    } else {
        format!("{:+05}", t.year())
    };
    format!(
        "{year}-{:02}-{:02}T{}Z",
        u8::from(t.month()),
        t.day(),
        clock_millis(t)
    )
}

/// `HH:MM:SS.mmm`, with further digits cut off.
pub(crate) fn format_time_utc(epoch_seconds: i64, nanos: u32) -> String {
    utc_time(epoch_seconds, nanos).map_or_else(|| "invalid-time".to_owned(), clock_millis)
}

fn utc_time(epoch_seconds: i64, nanos: u32) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(epoch_seconds)
        .and_then(|t| t.replace_nanosecond(nanos))
        .ok()
}

fn clock_millis(t: OffsetDateTime) -> String {
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displayed_times_match_chrono() {
        // Written by chrono 0.4.44 with `%Y-%m-%dT%H:%M:%S%.3fZ` and `%H:%M:%S%.3f`.
        for (secs, nanos, iso, clock) in [
            (0, 0, "1970-01-01T00:00:00.000Z", "00:00:00.000"),
            (
                1_700_000_000,
                5_000_000,
                "2023-11-14T22:13:20.005Z",
                "22:13:20.005",
            ),
            (
                1_700_000_000,
                123_999_999,
                "2023-11-14T22:13:20.123Z",
                "22:13:20.123",
            ),
            (-1, 999_999_999, "1969-12-31T23:59:59.999Z", "23:59:59.999"),
            (
                951_782_400,
                120_000_000,
                "2000-02-29T00:00:00.120Z",
                "00:00:00.120",
            ),
            (
                253_402_300_799,
                999_999_999,
                "9999-12-31T23:59:59.999Z",
                "23:59:59.999",
            ),
            (
                -62_167_219_200,
                0,
                "0000-01-01T00:00:00.000Z",
                "00:00:00.000",
            ),
            (
                -62_167_219_201,
                1_000_000,
                "-0001-12-31T23:59:59.001Z",
                "23:59:59.001",
            ),
            (
                -377_705_116_800,
                0,
                "-9999-01-01T00:00:00.000Z",
                "00:00:00.000",
            ),
            (0, 1_000_000_000, "invalid-timestamp", "invalid-time"),
            (i64::MAX, 0, "invalid-timestamp", "invalid-time"),
        ] {
            assert_eq!(format_iso_utc(secs, nanos), iso);
            assert_eq!(format_time_utc(secs, nanos), clock);
        }
    }
}
