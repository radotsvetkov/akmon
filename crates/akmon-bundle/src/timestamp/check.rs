//! Decides what a parsed timestamp token proves.
//!
//! One certificate is selected as the signer, by the signed token's own references to it, and that
//! same certificate is used for every later check: key usage, chain, and signature. Verifiers that
//! picked a certificate per check accepted forged tokens (CVE-2025-52556, CVE-2026-39984).

use std::time::Duration;

use pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use ring::digest;
use webpki::ring as algorithms;
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage};

use super::token::{CertificateFields, SignerId, Token, certificate_fields};
use super::{TimestampOutcome, TokenError};

/// `id-kp-timeStamping`.
const EKU_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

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

type Algorithm = &'static dyn SignatureVerificationAlgorithm;

/// Every signature algorithm this build can check.
static ALL_ALGORITHMS: &[Algorithm] = &[
    algorithms::ECDSA_P256_SHA256,
    algorithms::ECDSA_P256_SHA384,
    algorithms::ECDSA_P384_SHA256,
    algorithms::ECDSA_P384_SHA384,
    algorithms::ED25519,
    algorithms::RSA_PKCS1_2048_8192_SHA256,
    algorithms::RSA_PKCS1_2048_8192_SHA384,
    algorithms::RSA_PKCS1_2048_8192_SHA512,
    algorithms::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    algorithms::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    algorithms::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    algorithms::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    algorithms::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    algorithms::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];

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

/// The CA certificates a verifier chose to trust for timestamps, and extra TSA certificates for
/// tokens that do not carry their own. There are no built-in roots.
#[derive(Debug, Clone, Default)]
pub struct TsaTrust {
    anchors: Vec<Vec<u8>>,
    certificates: Vec<Vec<u8>>,
}

impl TsaTrust {
    /// Trusts every certificate in `bytes` (PEM, or one DER certificate) as a CA.
    ///
    /// # Errors
    ///
    /// Says why `bytes` holds no usable certificate.
    pub fn add_anchors(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.anchors.extend(read_certificates(bytes)?);
        Ok(())
    }

    /// Makes the certificates in `bytes` available for building a chain, without trusting them.
    ///
    /// # Errors
    ///
    /// Says why `bytes` holds no usable certificate.
    pub fn add_certificates(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.certificates.extend(read_certificates(bytes)?);
        Ok(())
    }

    /// Whether any CA is trusted.
    #[must_use]
    pub fn has_anchor(&self) -> bool {
        !self.anchors.is_empty()
    }
}

/// Reads certificates from PEM text (other PEM blocks and text around them are ignored) or from one
/// DER certificate.
fn read_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut found = Vec::new();
    if bytes.first() == Some(&super::der::SEQUENCE) {
        found.push(bytes.to_vec());
    } else {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "neither PEM text nor a DER certificate".to_owned())?;
        for block in text.split(BEGIN).skip(1) {
            let (body, _) = block
                .split_once(END)
                .ok_or("a certificate block has no END line")?;
            let body: String = body.split_ascii_whitespace().collect();
            found.push(
                crate::base64::decode(&body).ok_or("a certificate block is not valid base64")?,
            );
        }
    }
    if found.is_empty() {
        return Err("no certificate found".to_owned());
    }
    for certificate in &found {
        webpki::anchor_from_trusted_cert(&CertificateDer::from(certificate.as_slice()))
            .map_err(|err| format!("not a usable X.509 certificate: {err}"))?;
    }
    Ok(found)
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
    if !trust.has_anchor() {
        let mut detail = "no trusted TSA certificate was supplied (--tsa-ca)".to_owned();
        if let Err(TokenError::Invalid(why)) = content {
            detail.push_str(&format!("; in addition, {why}"));
        }
        return done(TimestampOutcome::UntrustedNoAnchor, Some(detail));
    }
    if let Err(err) = chain(token, &signer, trust) {
        return match err {
            ChainError::Rejected(why) => done(TimestampOutcome::Invalid, Some(why)),
            ChainError::Unsupported(why) => done(TimestampOutcome::Unsupported, Some(why)),
            ChainError::NotAnchored(why) => done(TimestampOutcome::UntrustedNoAnchor, Some(why)),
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
    let (critical, purposes) = signer.fields.extended_key_usage.clone().unwrap_or_default();
    if !critical || purposes != [EKU_TIME_STAMPING] {
        return invalid(
            "the signer certificate is not reserved for timestamping (its extended key usage must be critical and only timeStamping)",
        );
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
        Err(TokenError::Unsupported(
            "the token's signature algorithm is not supported here; check it with `openssl ts -verify` (`akmon bundle prove-openssl` writes the files and the command)"
                .to_owned(),
        ))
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
    let certificate = EndEntityCert::try_from(&der)
        .map_err(|err| TokenError::Invalid(format!("the signer certificate is unusable: {err}")))?;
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

enum ChainError {
    /// The signer chains to a trusted CA but was not allowed to sign this token.
    Rejected(String),
    Unsupported(String),
    NotAnchored(String),
}

/// Checks that the signer certificate chains to a trusted CA at the token's own time.
fn chain(token: &Token<'_>, signer: &Signer<'_>, trust: &TsaTrust) -> Result<(), ChainError> {
    let not_anchored =
        |why: &str| ChainError::NotAnchored(format!("no supplied --tsa-ca vouches for it ({why})"));
    let Ok(seconds) = u64::try_from(token.info.gen_time.unix_timestamp()) else {
        return Err(not_anchored("its time is before 1970"));
    };
    let pool: Vec<CertificateDer<'_>> = token
        .certificates
        .iter()
        .copied()
        .chain(trust.certificates.iter().map(Vec::as_slice))
        .map(CertificateDer::from)
        .collect();
    let roots: Vec<CertificateDer<'_>> = trust
        .anchors
        .iter()
        .map(|a| CertificateDer::from(a.as_slice()))
        .collect();
    let anchors: Vec<_> = roots
        .iter()
        .filter_map(|root| webpki::anchor_from_trusted_cert(root).ok())
        .collect();
    let der = CertificateDer::from(signer.der);
    let certificate =
        EndEntityCert::try_from(&der).map_err(|err| not_anchored(&err.to_string()))?;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(seconds));

    // `check_content` requires the key usage of the signer itself; CAs above it may omit it.
    let usage = KeyUsage::required_if_present(EKU_TIME_STAMPING);
    let Err(err) =
        certificate.verify_for_usage(ALL_ALGORITHMS, &anchors, &pool, at, usage, None, None)
    else {
        return Ok(());
    };

    // Distinguish "another TSA" from "the trusted TSA, but not valid for this": ignore key usage,
    // and move the clock to each bound that webpki reports as violated.
    let mut time = at;
    let mut latest = err.clone();
    for _ in 0..4 {
        time = match latest {
            webpki::Error::CertExpired { not_after, .. } => not_after,
            webpki::Error::CertNotValidYet { not_before, .. } => not_before,
            _ => time,
        };
        match certificate.verify_for_usage(
            ALL_ALGORITHMS,
            &anchors,
            &pool,
            time,
            AnyUsage,
            None,
            None,
        ) {
            Ok(_) => {
                return Err(ChainError::Rejected(format!(
                    "the signer certificate was not acceptable at the token's time: {err}"
                )));
            }
            Err(next) if next == latest => break,
            Err(next) => latest = next,
        }
    }
    Err(match latest {
        webpki::Error::UnsupportedSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            ChainError::Unsupported(
                "its certificate chain uses a signature algorithm that is not supported here; check it with `openssl ts -verify`"
                    .to_owned(),
            )
        }
        _ => not_anchored(&err.to_string()),
    })
}

/// Accepts any extended key usage; only used to classify a failure.
struct AnyUsage;

impl ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, _purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}
