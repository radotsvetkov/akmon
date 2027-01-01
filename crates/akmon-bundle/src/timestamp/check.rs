//! Decides what a parsed timestamp token proves.
//!
//! One certificate is selected as the signer, by the signed token's own references to it, and that
//! same certificate is used for every later check: key usage, chain, and signature. Verifiers that
//! picked a certificate per check accepted forged tokens (CVE-2025-52556, CVE-2026-39984).

use pki_types::CertificateDer;
use ring::digest;
use webpki::EndEntityCert;
use webpki::ring as algorithms;

use super::certificate::{CertificateFields, certificate_fields};
use super::chain::{Algorithm, ChainError, TsaTrust, check_chain};
use super::token::{SignerId, Token};
use super::{TimestampOutcome, TokenError};

/// What to do about a token that this build cannot check.
pub(super) const OPENSSL_HINT: &str = "check it with `openssl ts -verify` (`akmon bundle prove-openssl` writes the files and the command)";

/// `rsaEncryption`, which many TSAs name as the signature algorithm, with NULL and with absent
/// parameters. The digest then comes from the signer's digest algorithm.
const RSA_ENCRYPTION_NULL: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];
const RSA_ENCRYPTION_ABSENT: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];

/// RSA key sizes ring verifies.
const RSA_BITS: std::ops::RangeInclusive<usize> = 2048..=8192;

/// The algorithms to try for a token whose signer uses `digest`; the first of each list is the one
/// `rsaEncryption` stands for.
fn algorithms_for(digest: &'static digest::Algorithm) -> &'static [Algorithm] {
    static SHA256: &[Algorithm] = &[
        algorithms::RSA_PKCS1_2048_8192_SHA256,
        algorithms::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        algorithms::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        algorithms::ECDSA_P256_SHA256,
        algorithms::ECDSA_P384_SHA256,
    ];
    static SHA384: &[Algorithm] = &[
        algorithms::RSA_PKCS1_2048_8192_SHA384,
        algorithms::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        algorithms::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        algorithms::ECDSA_P256_SHA384,
        algorithms::ECDSA_P384_SHA384,
    ];
    // ring has no ECDSA with SHA-512. Ed25519 goes with SHA-512 in CMS (RFC 8419).
    static SHA512: &[Algorithm] = &[
        algorithms::RSA_PKCS1_2048_8192_SHA512,
        algorithms::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        algorithms::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        algorithms::ED25519,
    ];
    if *digest == digest::SHA256 {
        SHA256
    } else if *digest == digest::SHA384 {
        SHA384
    } else {
        SHA512
    }
}

/// The result of checking one token.
#[derive(Debug)]
pub(super) struct Checked {
    pub(super) outcome: TimestampOutcome,
    /// Why, unless the token verified.
    pub(super) detail: Option<String>,
    /// SHA-256 of the signer certificate, when it was found.
    pub(super) signer_sha256: Option<String>,
}

/// The certificate the token names as its signer.
struct Signer<'a> {
    der: &'a [u8],
    fields: CertificateFields<'a>,
    /// Whether every signed certificate hash in the token matches it.
    bound: bool,
}

/// Checks `token` over `stamped`, the exact bytes it should cover (`None` when the bundle does not
/// contain them).
pub(super) fn check(token: &Token<'_>, stamped: Option<&[u8]>, trust: &TsaTrust) -> Checked {
    let signer = find_signer(token, trust);
    let signer_sha256 = signer
        .as_ref()
        .map(|s| hex::encode(digest::digest(&digest::SHA256, s.der)));
    let done = |outcome, detail| Checked {
        outcome,
        detail,
        signer_sha256: signer_sha256.clone(),
    };
    let Some(signer) = signer else {
        return done(
            TimestampOutcome::UntrustedNoAnchor,
            Some(
                "the token does not carry the certificate that signed it; supply it with --tsa-cert"
                    .to_owned(),
            ),
        );
    };
    let content = check_content(token, &signer, stamped);
    // For a signer that is not known to be trusted, a defect is only mentioned.
    let with_defect = |mut detail: String| {
        if let Err(TokenError::Invalid(why)) = &content {
            detail.push_str(&format!("; in addition, {why}"));
        }
        Some(detail)
    };
    if !trust.has_anchor() {
        let detail = "no trusted TSA certificate was supplied (--tsa-ca)".to_owned();
        return done(TimestampOutcome::UntrustedNoAnchor, with_defect(detail));
    }
    if let Err(err) = check_chain(token, signer.der, &signer.fields, trust) {
        return match err {
            ChainError::Rejected(why) => done(TimestampOutcome::Invalid, Some(why)),
            ChainError::Unsupported(why) => done(TimestampOutcome::Unsupported, with_defect(why)),
            ChainError::NotAnchored(why) => {
                done(TimestampOutcome::UntrustedNoAnchor, with_defect(why))
            }
        };
    }
    match content {
        Ok(()) => done(TimestampOutcome::Verified, None),
        Err(TokenError::Invalid(why)) => done(TimestampOutcome::Invalid, Some(why)),
        Err(TokenError::Unsupported(why)) => done(TimestampOutcome::Unsupported, Some(why)),
        Err(TokenError::Malformed(why)) => done(TimestampOutcome::Malformed, Some(why)),
    }
}

/// Checks a token fresh from a TSA without deciding whether that TSA is trusted: it must cover
/// `stamped` and be signed by the certificate it names, if that certificate is at hand and its
/// algorithm is supported.
pub(super) fn check_untrusted(
    token: &Token<'_>,
    stamped: &[u8],
    trust: &TsaTrust,
) -> Result<(), TokenError> {
    match find_signer(token, trust) {
        Some(signer) => match check_content(token, &signer, Some(stamped)) {
            Err(TokenError::Unsupported(_)) => Ok(()),
            other => other,
        },
        None => check_imprint(token, Some(stamped)),
    }
}

/// Whether the token carries the certificate that its signed references name.
pub(super) fn carries_signer(token: &Token<'_>) -> bool {
    find_signer(token, &TsaTrust::default()).is_some_and(|signer| signer.bound)
}

/// Selects the signer certificate: it must match the signer identifier, and among several that do
/// (anyone can add certificates to a token) the one the signed certificate hashes name wins.
fn find_signer<'a>(token: &Token<'a>, trust: &'a TsaTrust) -> Option<Signer<'a>> {
    let extra = trust.certificates.iter().map(Vec::as_slice);
    let mut candidates = token
        .certificates
        .iter()
        .copied()
        .chain(extra)
        .filter_map(|der| {
            let fields = certificate_fields(der).ok()?;
            let named = match token.signer_id {
                SignerId::IssuerAndSerial { issuer, serial } => {
                    fields.issuer == issuer && fields.serial == serial
                }
                SignerId::SubjectKeyId(id) => fields.subject_key_id == Some(id),
            };
            named.then(|| Signer {
                der,
                fields,
                bound: token
                    .signer_hashes
                    .iter()
                    .all(|h| digest::digest(h.algorithm, der).as_ref() == h.value),
            })
        });
    let first = candidates.next()?;
    if first.bound {
        return Some(first);
    }
    Some(candidates.find(|c| c.bound).unwrap_or(first))
}

/// Everything about the token except whether its signer is trusted.
fn check_content(
    token: &Token<'_>,
    signer: &Signer<'_>,
    stamped: Option<&[u8]>,
) -> Result<(), TokenError> {
    let invalid = |why: &str| Err(TokenError::Invalid(why.to_owned()));
    if !signer.bound {
        return invalid("the token's signed certificate hash names a different signer certificate");
    }
    let stated = token.signer_hashes.iter().filter_map(|h| h.issuer_serial);
    for (issuer, serial) in stated {
        if !signer.fields.is_issued_as(issuer, serial) {
            return invalid(
                "the token states another issuer or serial number than its signer certificate has",
            );
        }
    }
    if let Err(why) = signer.fields.check_time_stamp_signer() {
        return invalid(why);
    }
    if token
        .info
        .tsa
        .is_some_and(|tsa| !signer.fields.is_named(tsa))
    {
        return invalid("the token names another TSA than its signer certificate does");
    }
    if digest::digest(token.digest, token.content).as_ref() != token.message_digest {
        return invalid("the signed digest does not match the token's content");
    }
    check_imprint(token, stamped)?;
    check_signature(token, signer)
}

fn check_imprint(token: &Token<'_>, stamped: Option<&[u8]>) -> Result<(), TokenError> {
    let Some(stamped) = stamped else {
        return Err(TokenError::Invalid(
            "it names a signature that this bundle does not contain exactly once".to_owned(),
        ));
    };
    if digest::digest(token.info.imprint_algorithm, stamped).as_ref() == token.info.imprint {
        Ok(())
    } else {
        Err(TokenError::Invalid(
            "the token covers other data than this bundle's".to_owned(),
        ))
    }
}

fn check_signature(token: &Token<'_>, signer: &Signer<'_>) -> Result<(), TokenError> {
    let unsupported = || {
        Err(TokenError::Unsupported(format!(
            "the token's signature algorithm is not supported here; {OPENSSL_HINT}"
        )))
    };
    if signer
        .fields
        .rsa_bits
        .is_some_and(|bits| !RSA_BITS.contains(&bits))
    {
        return unsupported();
    }
    let for_digest = algorithms_for(token.digest);
    let named = token.signature_algorithm;
    let candidates: Vec<Algorithm> =
        if [RSA_ENCRYPTION_NULL, RSA_ENCRYPTION_ABSENT].contains(&named) {
            for_digest[..1].to_vec()
        } else {
            for_digest
                .iter()
                .copied()
                .filter(|a| a.signature_alg_id().as_ref() == named)
                .collect()
        };
    let der = CertificateDer::from(signer.der);
    let certificate = EndEntityCert::try_from(&der).map_err(|err| {
        TokenError::Unsupported(format!(
            "the signer certificate has a feature that is not supported here ({err}); {OPENSSL_HINT}"
        ))
    })?;
    for algorithm in candidates {
        match certificate.verify_signature(algorithm, &token.signed_attributes, token.signature) {
            Ok(()) => return Ok(()),
            // The key is of another type or curve than this algorithm's.
            Err(webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)) => {}
            Err(_) => {
                return Err(TokenError::Invalid(
                    "the token's signature does not verify".to_owned(),
                ));
            }
        }
    }
    unsupported()
}
