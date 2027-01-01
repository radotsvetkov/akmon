//! Building an RFC 3161 `TimeStampReq` and checking the `TimeStampResp` that answers it. No I/O: the
//! caller decides whether and how to reach a TSA.

use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};

use super::der::{self, Reader};
use super::token::{self, OID_SHA256};
use super::{MAX_TOKEN_BYTES, TokenError, TsaTrust, check};
use crate::sanitize::{MAX_SHOWN_CHARS, quote_untrusted};

/// A `TimeStampReq` for some data. It carries the SHA-256 of the data, a random nonce, and
/// `certReq`; nothing else leaves the machine.
#[derive(Debug, Clone)]
pub struct TimestampRequest {
    der: Vec<u8>,
    nonce: Vec<u8>,
}

impl TimestampRequest {
    /// Builds a request for `data`.
    ///
    /// # Errors
    ///
    /// Fails when the system has no randomness to offer.
    pub fn new(data: &[u8]) -> Result<Self, String> {
        let mut nonce = [0_u8; 8];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| "no system randomness for the nonce".to_owned())?;
        // A leading byte in 0x40..=0x7f keeps the INTEGER positive and minimal.
        nonce[0] = (nonce[0] & 0x3f) | 0x40;
        let imprint = digest::digest(&digest::SHA256, data);
        let algorithm = der::encode(
            der::SEQUENCE,
            &[
                &der::encode(der::OID, &[OID_SHA256]),
                &der::encode(der::NULL, &[]),
            ],
        );
        let der = der::encode(
            der::SEQUENCE,
            &[
                &der::encode(der::INTEGER, &[&[1]]),
                &der::encode(
                    der::SEQUENCE,
                    &[
                        &algorithm,
                        &der::encode(der::OCTET_STRING, &[imprint.as_ref()]),
                    ],
                ),
                &der::encode(der::INTEGER, &[&nonce]),
                &der::encode(der::BOOLEAN, &[&[0xff]]),
            ],
        );
        Ok(Self {
            der,
            nonce: nonce.to_vec(),
        })
    }

    /// The DER request, as sent with `Content-Type: application/timestamp-query`.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Requires that `token` answers this request.
    ///
    /// # Errors
    ///
    /// Fails when the token is unreadable or does not repeat this request's nonce.
    pub fn check_nonce(&self, token: &[u8]) -> Result<(), TokenError> {
        if token::parse(token)?.info.nonce == Some(self.nonce.as_slice()) {
            Ok(())
        } else {
            Err(TokenError::Invalid(
                "the token does not repeat the nonce of this request".to_owned(),
            ))
        }
    }
}

/// Extracts the DER `TimeStampToken` from a `TimeStampResp`, or returns `bytes` when it already is a
/// bare token.
///
/// # Errors
///
/// Fails when the bytes are neither, or when the response says that no token was granted.
pub fn token_from_response(bytes: &[u8]) -> Result<&[u8], TokenError> {
    let what = "a TimeStampResp or TimeStampToken";
    let mut outer = Reader::new(der::single(bytes, der::SEQUENCE, what)?.value);
    if outer.peek_tag() == Some(der::OID) {
        return Ok(bytes);
    }
    let mut status = outer.enter(der::SEQUENCE, "a status")?;
    let code = status.integer("a status code")?;
    if !matches!(code, [0] | [1]) {
        let mut text = Vec::new();
        if let Some(lines) = status.optional(der::SEQUENCE)? {
            let mut lines = Reader::new(lines.value);
            while !lines.is_empty() {
                text.extend_from_slice(lines.any()?.value);
                text.push(b' ');
            }
        }
        return Err(TokenError::Invalid(format!(
            "the TSA refused the request (status {}): {}",
            hex::encode(code),
            quote_untrusted(String::from_utf8_lossy(&text).trim(), MAX_SHOWN_CHARS)
        )));
    }
    let token = outer.expect(der::SEQUENCE, "a token in the response")?.full;
    outer.finish("the token")?;
    Ok(token)
}

/// Checks that a token is worth storing: it is readable, within the size limit, covers exactly
/// `data`, and its signature holds as far as this build can tell. This does NOT establish that the
/// TSA is trustworthy.
///
/// # Errors
///
/// Says what is wrong with the token.
pub fn check_new_token(token: &[u8], data: &[u8], trust: &TsaTrust) -> Result<(), TokenError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::Malformed(format!(
            "the token is {} bytes; at most {MAX_TOKEN_BYTES} are accepted",
            token.len()
        )));
    }
    check::check_untrusted(&token::parse(token)?, data, trust)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: &[u8], rest: &[u8]) -> Vec<u8> {
        der::encode(
            der::SEQUENCE,
            &[&der::encode(der::SEQUENCE, &[status]), rest],
        )
    }

    #[test]
    fn t_request_has_hash_nonce_and_cert_req_only() {
        let request = TimestampRequest::new(b"data").expect("request");
        let mut body = Reader::new(
            der::single(request.der(), der::SEQUENCE, "request")
                .expect("sequence")
                .value,
        );
        assert_eq!(body.integer("version").expect("version"), [1]);
        let imprint = body
            .expect(der::SEQUENCE, "imprint")
            .expect("imprint")
            .value;
        assert!(imprint.ends_with(digest::digest(&digest::SHA256, b"data").as_ref()));
        assert_eq!(body.integer("nonce").expect("nonce"), request.nonce);
        assert_eq!(body.any().expect("certReq").full, [1, 1, 0xff]);
        assert!(body.is_empty());
        let other = TimestampRequest::new(b"data").expect("request");
        assert_ne!(other.nonce, request.nonce);
    }

    #[test]
    fn t_refused_and_incomplete_responses_are_errors() {
        let text = der::encode(
            der::SEQUENCE,
            &[&der::encode(0x0c, &[b"bad\x1b[2J request"])],
        );
        let refused = response(&[&[2, 1, 2][..], &text].concat(), &[]);
        let err = token_from_response(&refused)
            .expect_err("refused")
            .to_string();
        assert!(err.contains("status 02"), "{err}");
        assert!(err.contains("request"), "{err}");
        assert!(!err.contains('\x1b'), "{err}");
        assert!(token_from_response(&response(&[2, 1, 0], &[])).is_err());
        let extra = response(&[2, 1, 0], &[0x30, 0, 5, 0]);
        assert!(token_from_response(&extra).is_err());
        assert!(token_from_response(b"<html>").is_err());
    }
}
