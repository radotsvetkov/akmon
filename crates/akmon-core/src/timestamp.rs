//! UTC timestamps with one fixed text form.
//!
//! Audit records are hashed over their JSON text, so the bytes of a timestamp are part of the
//! evidence. Releases up to v3.0.0 wrote them with the `chrono` crate, which prints 0, 3, 6 or 9
//! fractional digits. The `time` crate trims trailing zeros instead, so this module does its own
//! formatting and never uses the RFC 3339 writer of `time`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// A text that is not a timestamp this module accepts.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TimestampError {
    /// The text is not an RFC 3339 date and time with an offset.
    #[error("invalid RFC 3339 timestamp: {0}")]
    Invalid(String),
    /// Second 60 cannot be stored without changing it.
    #[error("leap seconds are not supported in timestamps")]
    LeapSecond,
    /// The UTC value lies outside the years 0000 to 9999.
    #[error("timestamp is outside the years 0000 to 9999 in UTC")]
    OutOfRange,
}

/// Parses an RFC 3339 date and time and keeps the offset it was written with.
///
/// `T`, `t` or a space may separate date and time. Fractional digits after the ninth are dropped.
/// A leap second is an error, because shifting it would change the recorded value.
pub fn parse_rfc3339(text: &str) -> Result<OffsetDateTime, TimestampError> {
    let bytes = text.as_bytes();
    // `time` takes any separator and moves second 60 to the end of second 59.
    if !matches!(bytes.get(10), Some(b'T' | b't' | b' ')) {
        return Err(TimestampError::Invalid(
            "expected a date, 'T' and a time".to_owned(),
        ));
    }
    if bytes.get(17..19) == Some(b"60".as_slice()) {
        return Err(TimestampError::LeapSecond);
    }
    OffsetDateTime::parse(text, &Rfc3339).map_err(|e| TimestampError::Invalid(e.to_string()))
}

/// A point in time in UTC, between the years 0000 and 9999, with nanosecond precision.
///
/// [`Display`](fmt::Display) and serde write `2026-03-01T08:05:09.120Z`: RFC 3339 with the
/// shortest of 0, 3, 6 or 9 fractional digits that loses nothing. Persisted hashes depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp(OffsetDateTime);

impl UtcTimestamp {
    /// Returns the current system time.
    #[must_use]
    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    /// Parses an RFC 3339 date and time (see [`parse_rfc3339`]) and converts it to UTC.
    pub fn parse(text: &str) -> Result<Self, TimestampError> {
        parse_rfc3339(text)?
            .checked_to_offset(UtcOffset::UTC)
            .filter(|utc| (0..=9999).contains(&utc.year()))
            .map(Self)
            .ok_or(TimestampError::OutOfRange)
    }

    /// Formats like [`Display`](fmt::Display), but with `+00:00` in place of `Z`.
    ///
    /// Session snapshots and the session index store this form.
    #[must_use]
    pub fn to_rfc3339(&self) -> String {
        format!("{}+00:00", WithoutOffset(self.0))
    }

    /// Formats as `2026-03-01 08:05:09 UTC` for people; the fraction is cut off.
    #[must_use]
    pub fn to_readable_seconds(&self) -> String {
        let t = self.0;
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )
    }
}

/// Date and time without the offset suffix.
struct WithoutOffset(OffsetDateTime);

impl fmt::Display for WithoutOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.0;
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )?;
        let nanos = t.nanosecond();
        if nanos == 0 {
            Ok(())
        } else if nanos.is_multiple_of(1_000_000) {
            write!(f, ".{:03}", nanos / 1_000_000)
        } else if nanos.is_multiple_of(1_000) {
            write!(f, ".{:06}", nanos / 1_000)
        } else {
            write!(f, ".{nanos:09}")
        }
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}Z", WithoutOffset(self.0))
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = UtcTimestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 formatted date and time string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                UtcTimestamp::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values and both text forms as chrono 0.4.44 wrote them.
    const CHRONO_VECTORS: &str = include_str!("testdata/chrono_utc_vectors.tsv");

    #[test]
    fn text_forms_match_chrono() {
        let mut checked = 0;
        for line in CHRONO_VECTORS.lines().filter(|l| !l.starts_with('#')) {
            let cols: Vec<&str> = line.split('\t').collect();
            let [secs, nanos, serde_text, rfc3339] = cols[..] else {
                panic!("bad vector line: {line}");
            };
            let value = UtcTimestamp(
                OffsetDateTime::from_unix_timestamp(secs.parse().expect("seconds"))
                    .and_then(|t| t.replace_nanosecond(nanos.parse().expect("nanos")))
                    .expect("in range"),
            );
            assert_eq!(value.to_string(), serde_text);
            assert_eq!(value.to_rfc3339(), rfc3339);
            let json = format!("\"{serde_text}\"");
            assert_eq!(serde_json::to_string(&value).expect("json"), json);
            assert_eq!(
                serde_json::from_str::<UtcTimestamp>(&json).expect("read back"),
                value
            );
            assert_eq!(UtcTimestamp::parse(rfc3339), Ok(value));
            checked += 1;
        }
        assert_eq!(checked, 234);
    }

    #[test]
    fn accepted_inputs_normalize_like_chrono() {
        // Right column: what chrono 0.4.44 wrote after reading the left column.
        for (input, output) in [
            ("2024-02-29T12:00:00Z", "2024-02-29T12:00:00Z"),
            ("2024-02-29t12:00:00z", "2024-02-29T12:00:00Z"),
            ("2024-02-29 12:00:00Z", "2024-02-29T12:00:00Z"),
            ("2024-02-29T12:00:00+00:00", "2024-02-29T12:00:00Z"),
            ("2024-02-29T12:00:00-00:00", "2024-02-29T12:00:00Z"),
            ("2024-02-29T12:00:00.5Z", "2024-02-29T12:00:00.500Z"),
            ("2024-02-29T12:00:00.1200Z", "2024-02-29T12:00:00.120Z"),
            ("2024-02-29T12:00:00.000Z", "2024-02-29T12:00:00Z"),
            (
                "2024-02-29T12:00:00.1234567899999Z",
                "2024-02-29T12:00:00.123456789Z",
            ),
            ("2024-02-29T23:30:00-01:00", "2024-03-01T00:30:00Z"),
            ("2024-03-01T01:30:00.25+05:45", "2024-02-29T19:45:00.250Z"),
            (
                "2023-12-31T23:59:59.999999999-00:01",
                "2024-01-01T00:00:59.999999999Z",
            ),
            ("2024-01-01T00:00:00+14:00", "2023-12-31T10:00:00Z"),
            ("2024-01-01T00:00:00+23:59", "2023-12-31T00:01:00Z"),
        ] {
            let value = UtcTimestamp::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!(value.to_string(), output, "{input}");
        }
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        for input in [
            "",
            "2023-02-29T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00Zx",
            "2024-01-01_00:00:00Z",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01\u{20ac}00:00:00Z",
        ] {
            assert!(
                matches!(UtcTimestamp::parse(input), Err(TimestampError::Invalid(_))),
                "{input}"
            );
        }
    }

    #[test]
    fn values_without_an_exact_form_are_rejected_not_changed() {
        assert_eq!(
            UtcTimestamp::parse("2016-12-31T23:59:60Z"),
            Err(TimestampError::LeapSecond)
        );
        for input in ["0000-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"] {
            assert_eq!(
                UtcTimestamp::parse(input),
                Err(TimestampError::OutOfRange),
                "{input}"
            );
        }
    }

    #[test]
    fn readable_seconds_cut_the_fraction() {
        // What chrono wrote with `%Y-%m-%d %H:%M:%S UTC`.
        for (input, output) in [
            ("2026-03-01T08:05:09.999999999Z", "2026-03-01 08:05:09 UTC"),
            ("0000-01-01T00:00:00Z", "0000-01-01 00:00:00 UTC"),
        ] {
            let value = UtcTimestamp::parse(input).expect("parse");
            assert_eq!(value.to_readable_seconds(), output);
        }
    }

    #[test]
    fn parse_rfc3339_keeps_the_written_offset() {
        let t = parse_rfc3339("2024-03-01T01:30:00+05:45").expect("parse");
        assert_eq!((t.day(), t.hour(), t.minute()), (1, 1, 30));
    }
}
