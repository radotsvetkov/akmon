//! Strict DER reader and a small writer for RFC 3161 structures.
//!
//! A token's bytes come from an untrusted file, and a lenient parser is how two tools end up seeing
//! different content in the same signed token. So the reader accepts exactly one encoding of each
//! value: definite, minimal lengths, low tag numbers, and no trailing bytes ([`Reader::finish`]).

use super::TokenError;

pub(super) const BOOLEAN: u8 = 0x01;
pub(super) const INTEGER: u8 = 0x02;
pub(super) const BIT_STRING: u8 = 0x03;
pub(super) const OCTET_STRING: u8 = 0x04;
pub(super) const NULL: u8 = 0x05;
pub(super) const OID: u8 = 0x06;
pub(super) const UTC_TIME: u8 = 0x17;
pub(super) const GENERALIZED_TIME: u8 = 0x18;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;

/// The constructed context-specific tag `[n]`.
pub(super) const fn context(n: u8) -> u8 {
    0xa0 | n
}

/// The primitive context-specific tag `[n]`.
pub(super) const fn context_primitive(n: u8) -> u8 {
    0x80 | n
}

/// One encoded value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tlv<'a> {
    pub(super) tag: u8,
    /// The content octets.
    pub(super) value: &'a [u8],
    /// Tag, length, and content.
    pub(super) full: &'a [u8],
}

/// Reads consecutive values from a byte slice.
#[derive(Debug, Clone, Copy)]
pub(super) struct Reader<'a>(&'a [u8]);

fn malformed<T>(what: &str) -> Result<T, TokenError> {
    Err(TokenError::Malformed(what.to_owned()))
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// Reads the next value, whatever its tag.
    pub(super) fn any(&mut self) -> Result<Tlv<'a>, TokenError> {
        let bytes = self.0;
        let [tag, first, ..] = *bytes else {
            return malformed("truncated DER value");
        };
        if tag & 0x1f == 0x1f {
            return malformed("unexpected DER tag");
        }
        let (length, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 {
                return malformed("indefinite length (BER, not DER)");
            }
            if count > 3 {
                return malformed("DER length out of range");
            }
            let Some(octets) = bytes.get(2..2 + count) else {
                return malformed("truncated DER value");
            };
            let length = octets.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
            if octets[0] == 0 || length < 0x80 {
                return malformed("non-minimal DER length");
            }
            (length, 2 + count)
        };
        let Some(value) = bytes.get(header..header + length) else {
            return malformed("truncated DER value");
        };
        let (full, rest) = bytes.split_at(header + length);
        self.0 = rest;
        Ok(Tlv { tag, value, full })
    }

    /// Reads the next value, which must have `tag`.
    pub(super) fn expect(&mut self, tag: u8, what: &str) -> Result<Tlv<'a>, TokenError> {
        if self.peek_tag() != Some(tag) {
            return malformed(&format!("expected {what}"));
        }
        self.any()
    }

    /// Reads the next value if it has `tag`.
    pub(super) fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, TokenError> {
        if self.peek_tag() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reads a constructed value and returns a reader over its content.
    pub(super) fn enter(&mut self, tag: u8, what: &str) -> Result<Reader<'a>, TokenError> {
        self.expect(tag, what).map(|tlv| Reader(tlv.value))
    }

    /// Reads a minimally encoded INTEGER and returns its content octets.
    pub(super) fn integer(&mut self, what: &str) -> Result<&'a [u8], TokenError> {
        let value = self.expect(INTEGER, what)?.value;
        check_integer(value)?;
        Ok(value)
    }

    /// Requires that nothing follows.
    pub(super) fn finish(&self, what: &str) -> Result<(), TokenError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            malformed(&format!("trailing bytes after {what}"))
        }
    }
}

/// Requires minimal INTEGER content octets.
pub(super) fn check_integer(value: &[u8]) -> Result<(), TokenError> {
    match value {
        [] => malformed("empty INTEGER"),
        [0x00, next, ..] if *next < 0x80 => malformed("non-minimal INTEGER"),
        [0xff, next, ..] if *next >= 0x80 => malformed("non-minimal INTEGER"),
        _ => Ok(()),
    }
}

/// Reads the single value `bytes` must consist of.
pub(super) fn single<'a>(bytes: &'a [u8], tag: u8, what: &str) -> Result<Tlv<'a>, TokenError> {
    let mut reader = Reader(bytes);
    let tlv = reader.expect(tag, what)?;
    reader.finish(what)?;
    Ok(tlv)
}

/// Encodes one value from the concatenation of `parts`.
pub(super) fn encode(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let octets = length.to_be_bytes();
        let skip = octets.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (octets.len() - skip) as u8);
        out.extend_from_slice(&octets[skip..]);
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejects(bytes: &[u8], needle: &str) {
        match Reader::new(bytes).any() {
            Err(TokenError::Malformed(msg)) => assert!(msg.contains(needle), "{msg}"),
            other => panic!("{bytes:02x?}: {other:?}"),
        }
    }

    #[test]
    fn t_only_one_encoding_of_a_length_is_accepted() {
        rejects(&[0x30, 0x80, 0x00, 0x00], "indefinite");
        rejects(&[0x04, 0x81, 0x01, 0xaa], "non-minimal");
        rejects(&[0x04, 0x82, 0x00, 0x80], "non-minimal");
        rejects(&[0x04, 0x84, 0, 0, 0, 1, 0xaa], "out of range");
        rejects(&[0x1f, 0x01, 0x00], "tag");
        for short in [&[][..], &[0x04], &[0x04, 0x02, 0xaa], &[0x04, 0x82, 0x01]] {
            rejects(short, "truncated");
        }
    }

    #[test]
    fn t_writer_and_reader_agree_at_length_boundaries() {
        for length in [0, 1, 127, 128, 255, 256, 65_535, 65_536] {
            let payload = vec![7; length];
            let encoded = encode(OCTET_STRING, &[&payload]);
            let tlv = single(&encoded, OCTET_STRING, "value").expect("round trip");
            assert_eq!(tlv.value, payload);
        }
    }

    #[test]
    fn t_integers_must_be_minimal_and_trailing_bytes_are_refused() {
        for bad in [&[][..], &[0x00, 0x7f], &[0xff, 0x80]] {
            assert!(check_integer(bad).is_err(), "{bad:?}");
        }
        for good in [&[0x00][..], &[0x00, 0x80], &[0xff, 0x7f], &[0x80]] {
            assert!(check_integer(good).is_ok(), "{good:?}");
        }
        assert!(single(&[0x05, 0x00, 0x00], NULL, "value").is_err());
    }
}
