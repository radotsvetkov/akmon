//! Certificate chains: which CAs a verifier trusts for timestamps, and whether the certificate that
//! signed a token chains to one of them.
//!
//! webpki builds the path and checks signatures, validity, and constraints of the certificates in
//! it. It ignores key usage, and of a trust anchor it keeps only the name, the key, and the name
//! constraints, so [`path_problem`] checks the rest. Something that webpki cannot check, and that
//! another tool may accept, is "unsupported", never "invalid".

use std::cell::RefCell;
use std::time::Duration;

use pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::ring as algorithms;
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, VerifiedPath};

use super::certificate::{CertificateFields, certificate_fields};
use super::check::OPENSSL_HINT;
use super::token::Token;

pub(super) type Algorithm = &'static dyn SignatureVerificationAlgorithm;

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

/// The CA certificates a verifier chose to trust for timestamps, and extra TSA certificates for
/// tokens that do not carry their own. There are no built-in roots.
#[derive(Debug, Clone, Default)]
pub struct TsaTrust {
    anchors: Vec<Vec<u8>>,
    pub(super) certificates: Vec<Vec<u8>>,
}

impl TsaTrust {
    /// Trusts every CA certificate in `bytes` (PEM, or one DER certificate).
    ///
    /// Files with a whole chain often hold the TSA's own certificate too. Certificates like that,
    /// which may not issue others, are left out: trusting them would let their keys act as CAs.
    ///
    /// # Errors
    ///
    /// Says why `bytes` holds no usable CA certificate.
    pub fn add_anchors(&mut self, bytes: &[u8]) -> Result<(), String> {
        let (mut issuers, mut reason) = (Vec::new(), "");
        for certificate in read_certificates(bytes)? {
            match certificate_fields(&certificate)
                .map_err(|err| format!("not a usable X.509 certificate: {err}"))?
                .check_issuer()
            {
                Ok(()) => issuers.push(certificate),
                Err(why) => reason = why,
            }
        }
        if issuers.is_empty() {
            return Err(format!(
                "no certificate in it can be trusted as the CA of a TSA: {reason}"
            ));
        }
        self.anchors.extend(issuers);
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

pub(super) enum ChainError {
    /// The signer chains to a trusted CA, but a certificate on the way was not valid for it.
    Rejected(String),
    /// Uses something this build cannot check.
    Unsupported(String),
    NotAnchored(String),
}

/// Checks that the signer certificate chains to a trusted CA at the token's own time.
pub(super) fn check_chain(
    token: &Token<'_>,
    signer: &[u8],
    fields: &CertificateFields<'_>,
    trust: &TsaTrust,
) -> Result<(), ChainError> {
    let not_anchored =
        |why: &str| ChainError::NotAnchored(format!("no supplied --tsa-ca vouches for it ({why})"));
    let seconds = token.info.gen_time.unix_timestamp();
    let Ok(since_epoch) = u64::try_from(seconds) else {
        return Err(not_anchored("its time is before 1970"));
    };
    let at = UnixTime::since_unix_epoch(Duration::from_secs(since_epoch));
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
    let (anchors, anchor_fields): (Vec<TrustAnchor<'_>>, Vec<CertificateFields<'_>>) = roots
        .iter()
        .filter_map(|root| {
            Some((
                webpki::anchor_from_trusted_cert(root).ok()?,
                certificate_fields(root).ok()?,
            ))
        })
        .unzip();
    let links = Links::follow(fields, &pool, &anchor_fields);
    let unsupported = |why: &str| ChainError::Unsupported(format!("{why}; {OPENSSL_HINT}"));

    let der = CertificateDer::from(signer);
    let certificate = match EndEntityCert::try_from(&der) {
        Ok(certificate) => certificate,
        Err(err) if links.reach_anchor => {
            return Err(unsupported(&format!(
                "its signer certificate has a feature that is not supported here ({err})"
            )));
        }
        Err(err) => return Err(not_anchored(&err.to_string())),
    };

    // Why paths that webpki accepted were refused. One that could not be checked outweighs one that
    // is wrong, because another tool might accept the token through it.
    let refused: RefCell<Option<ChainError>> = RefCell::new(None);
    let accept = |path: &VerifiedPath<'_>| -> Result<(), webpki::Error> {
        let anchor = anchors
            .iter()
            .position(|a| std::ptr::eq(a, path.anchor()))
            .and_then(|i| anchor_fields.get(i));
        let Some(problem) = path_problem(path, anchor, seconds) else {
            return Ok(());
        };
        let mut refused = refused.borrow_mut();
        if refused.is_none() || matches!(problem, ChainError::Unsupported(_)) {
            *refused = Some(problem);
        }
        Err(webpki::Error::UnknownIssuer)
    };
    let build = |time, accept| {
        certificate
            .verify_for_usage(
                ALL_ALGORITHMS,
                &anchors,
                &pool,
                time,
                AnyUsage,
                None,
                accept,
            )
            .map(|_| ())
    };
    let Err(err) = build(at, Some(&accept)) else {
        return Ok(());
    };
    if let Some(problem) = refused.take() {
        return Err(match problem {
            ChainError::Unsupported(why) => unsupported(&why),
            other => other,
        });
    }

    // Distinguish "another TSA" from "the trusted TSA, but expired": move the clock to each bound
    // that webpki reports as violated.
    let mut latest = err.clone();
    for _ in 0..4 {
        let time = match latest {
            webpki::Error::CertExpired { not_after, .. } => not_after,
            webpki::Error::CertNotValidYet { not_before, .. } => not_before,
            _ => break,
        };
        match build(time, None) {
            Ok(()) => {
                return Err(ChainError::Rejected(format!(
                    "the signer certificate was not acceptable at the token's time: {err}"
                )));
            }
            Err(next) if next == latest => break,
            Err(next) => latest = next,
        }
    }
    let beyond_webpki = match latest {
        webpki::Error::UnsupportedSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | webpki::Error::UnsupportedCriticalExtension
        | webpki::Error::MaximumPathDepthExceeded
        | webpki::Error::CaUsedAsEndEntity => true,
        // webpki refuses every name of a kind whose constraints it does not implement.
        webpki::Error::NameConstraintViolation => links.constrain_other_names,
        _ => false,
    };
    Err(if links.reach_anchor && beyond_webpki {
        unsupported(&format!(
            "its certificate chain has a feature that is not supported here ({latest})"
        ))
    } else {
        not_anchored(&err.to_string())
    })
}

/// Checks what webpki leaves out for a path it accepted: the trusted CA's own limits, and the key
/// usage of every CA. `anchor` is the trusted CA certificate at the end of the path.
///
/// Extended key usage of a CA certificate has no defined meaning (RFC 5280 section 4.2.1.12). OpenSSL
/// ignores it, others read it as a limit on what the CA may issue. So a CA certificate whose
/// purposes leave out timestamping is neither accepted nor held against the token.
fn path_problem(
    path: &VerifiedPath<'_>,
    anchor: Option<&CertificateFields<'_>>,
    at: i64,
) -> Option<ChainError> {
    let rejected = |why: String| Some(ChainError::Rejected(why));
    let Some(anchor) = anchor else {
        return rejected("its certificate chain ends at an unknown CA".to_owned());
    };
    let (not_before, not_after) = anchor.validity;
    if at < not_before || at > not_after {
        return rejected(
            "the --tsa-ca certificate above it was not valid at the token's time".to_owned(),
        );
    }
    // Self-issued certificates do not count (RFC 5280 section 4.2.1.9).
    let below = path
        .intermediate_certificates()
        .filter(|c| c.subject() != c.issuer())
        .count();
    if anchor.path_length.is_some_and(|most| below > most) {
        return rejected(
            "the --tsa-ca certificate above it does not allow that many intermediate CAs (path length constraint)"
                .to_owned(),
        );
    }
    if let Err(why) = anchor.check_issuer() {
        return rejected(format!(
            "the --tsa-ca certificate above it may not issue it: {why}"
        ));
    }
    let mut purposes_fit = anchor.ca_allows_time_stamping();
    for intermediate in path.intermediate_certificates() {
        let der = intermediate.der();
        let Ok(fields) = certificate_fields(&der) else {
            return Some(ChainError::Unsupported(
                "an intermediate CA certificate could not be read".to_owned(),
            ));
        };
        if let Err(why) = fields.check_issuer() {
            return rejected(format!(
                "an intermediate CA certificate in its chain may not issue others: {why}"
            ));
        }
        purposes_fit &= fields.ca_allows_time_stamping();
    }
    if !purposes_fit {
        return Some(ChainError::Unsupported(
            "a CA certificate in its chain lists extended key usages without timeStamping, which tools interpret differently"
                .to_owned(),
        ));
    }
    anchor.has_unknown_critical.then(|| {
        ChainError::Unsupported(
            "the --tsa-ca certificate above it has an unknown critical extension".to_owned(),
        )
    })
}

/// Where the issuer names lead from the signer certificate, whether or not the certificates hold up.
/// Used only to explain a failure.
struct Links {
    /// Whether they lead to a trusted CA.
    reach_anchor: bool,
    /// Whether a certificate on the way constrains names other than DNS names and IP addresses.
    constrain_other_names: bool,
}

impl Links {
    fn follow(
        signer: &CertificateFields<'_>,
        pool: &[CertificateDer<'_>],
        anchors: &[CertificateFields<'_>],
    ) -> Self {
        let pool: Vec<_> = pool
            .iter()
            .filter_map(|c| certificate_fields(c).ok())
            .collect();
        let mut names = vec![signer.issuer];
        let mut next = 0;
        while let Some(name) = names.get(next).copied() {
            next += 1;
            for certificate in pool.iter().filter(|c| c.subject == name) {
                if !names.contains(&certificate.issuer) {
                    names.push(certificate.issuer);
                }
            }
        }
        let named = |c: &&CertificateFields<'_>| names.contains(&c.subject);
        Self {
            reach_anchor: anchors.iter().any(|c| named(&c)),
            constrain_other_names: pool
                .iter()
                .chain(anchors)
                .filter(named)
                .any(|c| c.constrains_other_names),
        }
    }
}

/// Accepts any extended key usage. The signer's own is checked with the rest of its certificate, and
/// those of CAs in [`path_problem`].
struct AnyUsage;

impl ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, _purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}
