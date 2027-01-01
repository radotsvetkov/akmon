//! Strict parsing of an RFC 3161 `TimeStampToken`: a CMS `SignedData` (RFC 5652) over a `TSTInfo`.
//!
//! Parsing establishes nothing about trust. It only refuses tokens that more than one reading would
//! be possible for; [`super::check`] decides what a parsed token proves.

use ring::digest;
use time::{Date, Duration, Month, OffsetDateTime, Time};

use super::TokenError;
use super::der::{self, Reader, Tlv};

const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SIGNING_CERTIFICATE: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c,
];
const OID_SIGNING_CERTIFICATE_V2: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
];
pub(super) const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Most certificates read from one token. Real tokens carry up to four.
const MAX_CERTIFICATES: usize = 16;

/// Names the certificate that signed the token.
#[derive(Debug, Clone, Copy)]
pub(super) enum SignerId<'a> {
    IssuerAndSerial { issuer: &'a [u8], serial: &'a [u8] },
    SubjectKeyId(&'a [u8]),
}

/// A certificate hash from a signed `SigningCertificate` or `SigningCertificateV2` attribute.
#[derive(Debug, Clone, Copy)]
pub(super) struct CertificateHash<'a> {
    pub(super) algorithm: &'static digest::Algorithm,
    pub(super) value: &'a [u8],
}

/// A parsed `TimeStampToken`. Nothing in here has been authenticated.
#[derive(Debug)]
pub(super) struct Token<'a> {
    /// Certificates carried in the token, in order.
    pub(super) certificates: Vec<&'a [u8]>,
    pub(super) signer_id: SignerId<'a>,
    /// The signer's digest algorithm.
    pub(super) digest: &'static digest::Algorithm,
    /// Content of the signature `AlgorithmIdentifier`.
    pub(super) signature_algorithm: &'a [u8],
    pub(super) signature: &'a [u8],
    /// The signed attributes as the signature covers them, tagged `SET OF`.
    pub(super) signed_attributes: Vec<u8>,
    /// Value of the `messageDigest` attribute.
    pub(super) message_digest: &'a [u8],
    /// Signer certificate hashes, one per signing-certificate attribute present (at least one).
    pub(super) signer_hashes: Vec<CertificateHash<'a>>,
    /// The encoded `TSTInfo`.
    pub(super) content: &'a [u8],
    pub(super) info: TstInfo<'a>,
}

/// The fields of `TSTInfo` this verifier uses.
#[derive(Debug)]
pub(super) struct TstInfo<'a> {
    pub(super) imprint_algorithm: &'static digest::Algorithm,
    pub(super) imprint: &'a [u8],
    pub(super) serial: &'a [u8],
    pub(super) gen_time: OffsetDateTime,
    pub(super) accuracy: Option<Duration>,
    pub(super) nonce: Option<&'a [u8]>,
}

/// The certificate fields that decide whether it may sign timestamps.
#[derive(Debug, Default)]
pub(super) struct CertificateFields<'a> {
    pub(super) issuer: &'a [u8],
    pub(super) serial: &'a [u8],
    pub(super) subject_key_id: Option<&'a [u8]>,
    /// The extended key usage extension: whether it is critical, and the purposes listed.
    pub(super) extended_key_usage: Option<(bool, Vec<&'a [u8]>)>,
    /// Modulus size for RSA keys.
    pub(super) rsa_bits: Option<usize>,
}

fn malformed<T>(what: impl Into<String>) -> Result<T, TokenError> {
    Err(TokenError::Malformed(what.into()))
}

/// Reads an `AlgorithmIdentifier` whose parameters are absent or NULL, and returns its OID.
fn plain_algorithm<'a>(reader: &mut Reader<'a>, what: &str) -> Result<&'a [u8], TokenError> {
    let mut id = reader.enter(der::SEQUENCE, what)?;
    let oid = id.expect(der::OID, what)?.value;
    if id
        .optional(der::NULL)?
        .is_some_and(|null| !null.value.is_empty())
    {
        return malformed("NULL with content");
    }
    id.finish(what)?;
    Ok(oid)
}

fn digest_algorithm(oid: &[u8], what: &str) -> Result<&'static digest::Algorithm, TokenError> {
    match oid {
        OID_SHA256 => Ok(&digest::SHA256),
        OID_SHA384 => Ok(&digest::SHA384),
        OID_SHA512 => Ok(&digest::SHA512),
        _ => Err(TokenError::Unsupported(format!(
            "the {what} is none of SHA-256, SHA-384, or SHA-512"
        ))),
    }
}

/// Parses a DER `TimeStampToken`.
pub(super) fn parse(bytes: &[u8]) -> Result<Token<'_>, TokenError> {
    let mut content_info =
        Reader::new(der::single(bytes, der::SEQUENCE, "the token ContentInfo")?.value);
    if content_info.expect(der::OID, "a content type")?.value != OID_SIGNED_DATA {
        return malformed("the token is not CMS SignedData");
    }
    let wrapped = content_info.expect(der::context(0), "SignedData")?.value;
    content_info.finish("SignedData")?;

    let mut signed = Reader::new(der::single(wrapped, der::SEQUENCE, "SignedData")?.value);
    if signed.integer("the SignedData version")? != [3] {
        return malformed("SignedData version is not 3");
    }
    let mut listed = signed.enter(der::SET, "digestAlgorithms")?;
    let mut digests = Vec::new();
    while !listed.is_empty() {
        digests.push(plain_algorithm(&mut listed, "a digest algorithm")?);
    }
    let mut encapsulated = signed.enter(der::SEQUENCE, "encapContentInfo")?;
    if encapsulated.expect(der::OID, "eContentType")?.value != OID_TST_INFO {
        return malformed("the signed content is not TSTInfo");
    }
    let content = encapsulated.expect(der::context(0), "eContent")?.value;
    encapsulated.finish("eContent")?;
    let content = der::single(content, der::OCTET_STRING, "eContent")?.value;

    let mut certificates = Vec::new();
    if let Some(list) = signed.optional(der::context(0))? {
        let mut list = Reader::new(list.value);
        while !list.is_empty() {
            if certificates.len() == MAX_CERTIFICATES {
                return malformed(format!("more than {MAX_CERTIFICATES} certificates"));
            }
            certificates.push(list.expect(der::SEQUENCE, "a certificate")?.full);
        }
    }
    signed.optional(der::context(1))?; // CRLs: not used, and not covered by the signature.
    let mut signers = signed.enter(der::SET, "signerInfos")?;
    signed.finish("signerInfos")?;
    let mut signer = signers.enter(der::SEQUENCE, "a SignerInfo")?;
    signers.finish("the only permitted SignerInfo")?;

    let version = signer.integer("the SignerInfo version")?;
    let signer_id = signer.any()?;
    let signer_id = match signer_id.tag {
        der::SEQUENCE if version == [1] => {
            let mut id = Reader::new(signer_id.value);
            let issuer = id.expect(der::SEQUENCE, "an issuer name")?.full;
            let serial = id.integer("a serial number")?;
            id.finish("the signer identifier")?;
            SignerId::IssuerAndSerial { issuer, serial }
        }
        tag if tag == der::context_primitive(0) && version == [3] => {
            SignerId::SubjectKeyId(signer_id.value)
        }
        _ => return malformed("SignerInfo version and signer identifier do not match"),
    };
    let digest_oid = plain_algorithm(&mut signer, "the digest algorithm")?;
    if !digests.contains(&digest_oid) {
        return malformed("digestAlgorithms does not list the signer's digest algorithm");
    }
    let signed_attributes = signer.expect(der::context(0), "signed attributes")?;
    let signature_algorithm = signer.expect(der::SEQUENCE, "a signature algorithm")?.value;
    let signature = signer.expect(der::OCTET_STRING, "a signature")?.value;
    signer.optional(der::context(1))?; // Unsigned attributes.
    signer.finish("the SignerInfo")?;

    let digest = digest_algorithm(digest_oid, "token's digest algorithm")?;
    let (message_digest, signer_hashes) = attributes(signed_attributes.value)?;
    Ok(Token {
        certificates,
        signer_id,
        digest,
        signature_algorithm,
        signature,
        signed_attributes: der::encode(der::SET, &[signed_attributes.value]),
        message_digest,
        signer_hashes,
        content,
        info: tst_info(content)?,
    })
}

/// Reads the signed attributes: the message digest and the signer certificate hashes.
fn attributes(bytes: &[u8]) -> Result<(&[u8], Vec<CertificateHash<'_>>), TokenError> {
    let mut list = Reader::new(bytes);
    let mut seen: Vec<&[u8]> = Vec::new();
    let (mut content_type, mut message_digest, mut hashes) = (None, None, Vec::new());
    while !list.is_empty() {
        let mut attribute = list.enter(der::SEQUENCE, "a signed attribute")?;
        let oid = attribute.expect(der::OID, "an attribute type")?.value;
        let values = attribute.expect(der::SET, "attribute values")?.value;
        attribute.finish("a signed attribute")?;
        if seen.contains(&oid) {
            return malformed("duplicate signed attribute");
        }
        seen.push(oid);
        match oid {
            OID_CONTENT_TYPE => {
                content_type = Some(der::single(values, der::OID, "one contentType value")?.value);
            }
            OID_MESSAGE_DIGEST => {
                message_digest =
                    Some(der::single(values, der::OCTET_STRING, "one messageDigest value")?.value);
            }
            OID_SIGNING_CERTIFICATE => {
                hashes.push(signer_hash(values, &digest::SHA1_FOR_LEGACY_USE_ONLY)?);
            }
            OID_SIGNING_CERTIFICATE_V2 => hashes.push(signer_hash(values, &digest::SHA256)?),
            _ => {}
        }
    }
    if content_type != Some(OID_TST_INFO) {
        return malformed("the contentType attribute is missing or is not TSTInfo");
    }
    let Some(message_digest) = message_digest else {
        return malformed("the messageDigest attribute is missing");
    };
    if hashes.is_empty() {
        return malformed("the signing-certificate attribute is missing");
    }
    Ok((message_digest, hashes))
}

/// Reads the first certificate hash of a `SigningCertificate` (SHA-1) or `SigningCertificateV2`
/// (`default` SHA-256, or the algorithm it names). The first entry identifies the signer.
fn signer_hash<'a>(
    values: &'a [u8],
    default: &'static digest::Algorithm,
) -> Result<CertificateHash<'a>, TokenError> {
    let what = "one signing-certificate value";
    let mut attribute = Reader::new(der::single(values, der::SEQUENCE, what)?.value);
    let mut first = attribute
        .enter(der::SEQUENCE, "certificate identifiers")?
        .enter(der::SEQUENCE, "a certificate identifier")?;
    // ESSCertID (version 1) starts with the hash itself and has no algorithm field.
    let algorithm = if first.peek_tag() == Some(der::SEQUENCE) && *default == digest::SHA256 {
        digest_algorithm(
            plain_algorithm(&mut first, "a certificate hash algorithm")?,
            "certificate hash algorithm",
        )?
    } else {
        default
    };
    let value = first.expect(der::OCTET_STRING, "a certificate hash")?.value;
    Ok(CertificateHash { algorithm, value })
}

fn tst_info(bytes: &[u8]) -> Result<TstInfo<'_>, TokenError> {
    let mut tst = Reader::new(der::single(bytes, der::SEQUENCE, "TSTInfo")?.value);
    if tst.integer("the TSTInfo version")? != [1] {
        return malformed("TSTInfo version is not 1");
    }
    tst.expect(der::OID, "a TSA policy")?;
    let mut imprint = tst.enter(der::SEQUENCE, "a message imprint")?;
    let imprint_algorithm = digest_algorithm(
        plain_algorithm(&mut imprint, "the imprint algorithm")?,
        "message imprint algorithm",
    )?;
    let hash = imprint.expect(der::OCTET_STRING, "a hashed message")?.value;
    imprint.finish("the message imprint")?;
    let serial = tst.integer("a token serial number")?;
    let gen_time = generalized_time(tst.expect(der::GENERALIZED_TIME, "genTime")?.value)?;
    let accuracy = match tst.optional(der::SEQUENCE)? {
        Some(accuracy) => Some(parse_accuracy(accuracy)?),
        None => None,
    };
    if let Some(ordering) = tst.optional(der::BOOLEAN)?
        && ordering.value != [0xff]
    {
        return malformed("ordering is not encoded as DER TRUE");
    }
    let nonce = if tst.peek_tag() == Some(der::INTEGER) {
        Some(tst.integer("a nonce")?)
    } else {
        None
    };
    tst.optional(der::context(0))?; // The TSA's name for itself; the certificate is what counts.
    if let Some(extensions) = tst.optional(der::context(1))? {
        let mut list = Reader::new(extensions.value);
        while !list.is_empty() {
            let mut extension = list.enter(der::SEQUENCE, "a TSTInfo extension")?;
            extension.expect(der::OID, "an extension type")?;
            if extension.optional(der::BOOLEAN)?.is_some() {
                return Err(TokenError::Unsupported(
                    "the token carries a critical extension this verifier does not know".to_owned(),
                ));
            }
        }
    }
    tst.finish("TSTInfo")?;
    Ok(TstInfo {
        imprint_algorithm,
        imprint: hash,
        serial,
        gen_time,
        accuracy,
        nonce,
    })
}

/// `Accuracy ::= SEQUENCE { seconds INTEGER, millis [0] (1..999), micros [1] (1..999) }`, each
/// optional.
fn parse_accuracy(accuracy: Tlv<'_>) -> Result<Duration, TokenError> {
    let mut fields = Reader::new(accuracy.value);
    let mut number = |tag: u8, max: i64| -> Result<i64, TokenError> {
        let Some(field) = fields.optional(tag)? else {
            return Ok(0);
        };
        der::check_integer(field.value)?;
        let value = field
            .value
            .iter()
            .try_fold(0_i64, |n, b| n.checked_mul(256)?.checked_add(i64::from(*b)));
        match value {
            Some(n) if field.value[0] < 0x80 && n <= max => Ok(n),
            _ => malformed("accuracy out of range"),
        }
    };
    let total = Duration::seconds(number(der::INTEGER, i64::from(u32::MAX))?)
        + Duration::milliseconds(number(der::context_primitive(0), 999)?)
        + Duration::microseconds(number(der::context_primitive(1), 999)?);
    fields.finish("the accuracy")?;
    Ok(total)
}

/// Parses `YYYYMMDDhhmmss[.fraction]Z`, the only form RFC 3161 allows.
fn generalized_time(value: &[u8]) -> Result<OffsetDateTime, TokenError> {
    parse_generalized_time(value)
        .ok_or_else(|| TokenError::Malformed("genTime is not a valid UTC time".to_owned()))
}

fn parse_generalized_time(value: &[u8]) -> Option<OffsetDateTime> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (text, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if whole.len() != 14 || !digits(whole) {
        return None;
    }
    let nanosecond = match fraction {
        Some(f) if digits(f) && f.len() <= 9 => format!("{f:0<9}").parse().ok()?,
        Some(_) => return None,
        None => 0,
    };
    let part = |range: std::ops::Range<usize>| whole[range].parse::<u8>().ok();
    let date = Date::from_calendar_date(
        whole[..4].parse().ok()?,
        Month::try_from(part(4..6)?).ok()?,
        part(6..8)?,
    )
    .ok()?;
    let time = Time::from_hms_nano(part(8..10)?, part(10..12)?, part(12..14)?, nanosecond).ok()?;
    Some(OffsetDateTime::new_utc(date, time))
}

/// Reads the fields of an X.509 certificate that [`super::check`] compares itself. webpki validates
/// the certificate as a whole.
pub(super) fn certificate_fields(bytes: &[u8]) -> Result<CertificateFields<'_>, TokenError> {
    let mut tbs = Reader::new(der::single(bytes, der::SEQUENCE, "a certificate")?.value)
        .enter(der::SEQUENCE, "a TBSCertificate")?;
    tbs.optional(der::context(0))?;
    let serial = tbs.integer("a certificate serial number")?;
    tbs.expect(der::SEQUENCE, "a signature algorithm")?;
    let issuer = tbs.expect(der::SEQUENCE, "an issuer name")?.full;
    tbs.expect(der::SEQUENCE, "a validity period")?;
    tbs.expect(der::SEQUENCE, "a subject name")?;
    let mut key = tbs.enter(der::SEQUENCE, "a public key")?;
    let mut fields = CertificateFields {
        issuer,
        serial,
        ..CertificateFields::default()
    };
    let key_algorithm = key
        .enter(der::SEQUENCE, "a key algorithm")?
        .expect(der::OID, "a key algorithm")?
        .value;
    if key_algorithm == OID_RSA_ENCRYPTION
        && let [0, rsa @ ..] = key.expect(der::BIT_STRING, "a key")?.value
    {
        let modulus = Reader::new(der::single(rsa, der::SEQUENCE, "an RSA key")?.value)
            .integer("a modulus")?;
        let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
        let unused = modulus.first().map_or(0, |b| b.leading_zeros() as usize);
        fields.rsa_bits = Some(modulus.len() * 8 - unused);
    }
    tbs.optional(der::context(1))?;
    tbs.optional(der::context(2))?;
    let Some(extensions) = tbs.optional(der::context(3))? else {
        return Ok(fields);
    };
    let mut list = Reader::new(der::single(extensions.value, der::SEQUENCE, "extensions")?.value);
    while !list.is_empty() {
        let mut extension = list.enter(der::SEQUENCE, "an extension")?;
        let oid = extension.expect(der::OID, "an extension type")?.value;
        let critical = extension
            .optional(der::BOOLEAN)?
            .is_some_and(|b| b.value == [0xff]);
        let value = extension
            .expect(der::OCTET_STRING, "an extension value")?
            .value;
        match oid {
            OID_EXTENDED_KEY_USAGE => {
                let mut purposes =
                    Reader::new(der::single(value, der::SEQUENCE, "key purposes")?.value);
                let mut found = Vec::new();
                while !purposes.is_empty() {
                    found.push(purposes.expect(der::OID, "a key purpose")?.value);
                }
                if fields
                    .extended_key_usage
                    .replace((critical, found))
                    .is_some()
                {
                    return malformed("duplicate extended key usage extension");
                }
            }
            OID_SUBJECT_KEY_ID => {
                fields.subject_key_id =
                    Some(der::single(value, der::OCTET_STRING, "a key identifier")?.value);
            }
            _ => {}
        }
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_gen_time_accepts_only_utc_with_an_optional_fraction() {
        let parsed = parse_generalized_time(b"20270101134842.318Z").expect("valid");
        assert_eq!(parsed.unix_timestamp(), 1_798_811_322);
        assert_eq!(parsed.millisecond(), 318);
        for bad in [
            "20270101134842",
            "20270101134842+0100",
            "202701011348Z",
            "20271301134842Z",
            "20270101134842.Z",
            "20270101134842.3184567890Z",
            "+0270101134842Z",
            "2027010113484\u{e9}Z",
        ] {
            assert!(parse_generalized_time(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn t_accuracy_adds_its_parts_and_checks_ranges() {
        let parse = |fields: &[u8]| {
            parse_accuracy(Tlv {
                tag: der::SEQUENCE,
                value: fields,
                full: fields,
            })
        };
        let value = parse(&[2, 1, 1, 0x80, 2, 1, 0xf4, 0x81, 1, 5]).expect("valid");
        assert_eq!(value, Duration::microseconds(1_500_005));
        for bad in [
            &[2, 1, 0xff][..],
            &[0x80, 2, 3, 0xe8],
            &[0x81, 1, 1, 2, 1, 1],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
