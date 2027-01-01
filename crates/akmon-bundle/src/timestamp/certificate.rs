//! The X.509 certificate fields that webpki does not check or does not expose: what a certificate
//! may be used for, and the names that a token refers to it by.

use super::TokenError;
use super::der::{self, Reader};
use super::token::{malformed, parse_generalized_time};

const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// `id-kp-timeStamping`.
pub(super) const EKU_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
/// `anyExtendedKeyUsage`.
const EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

/// `keyUsage` bits, as the first two content octets of the BIT STRING.
const DIGITAL_SIGNATURE: u16 = 0x8000;
const NON_REPUDIATION: u16 = 0x4000;
const KEY_CERT_SIGN: u16 = 0x0400;

/// The certificate fields that decide what it may be used for.
#[derive(Debug, Default)]
pub(super) struct CertificateFields<'a> {
    /// The encoded issuer `Name`.
    pub(super) issuer: &'a [u8],
    /// The encoded subject `Name`.
    pub(super) subject: &'a [u8],
    pub(super) serial: &'a [u8],
    /// First and last second of validity, as Unix times.
    pub(super) validity: (i64, i64),
    /// An X.509 v1 certificate, which cannot carry extensions.
    version_1: bool,
    /// `cA` of the basic constraints extension, when present.
    is_ca: Option<bool>,
    /// Most intermediate CAs allowed below this one.
    pub(super) path_length: Option<usize>,
    key_usage: Option<u16>,
    pub(super) subject_key_id: Option<&'a [u8]>,
    /// The extended key usage extension: whether it is critical, and the purposes listed.
    extended_key_usage: Option<(bool, Vec<&'a [u8]>)>,
    /// Content of the subject alternative names extension.
    subject_alt_names: &'a [u8],
    /// Whether it constrains names other than DNS names and IP addresses.
    pub(super) constrains_other_names: bool,
    /// Whether it has a critical extension that neither this module nor webpki knows.
    pub(super) has_unknown_critical: bool,
    /// Modulus size for RSA keys.
    pub(super) rsa_bits: Option<usize>,
}

impl CertificateFields<'_> {
    /// Whether the certificate may issue others: a CA certificate (or a self-signed v1 root, which
    /// cannot say so), whose key usage, if stated, allows signing certificates.
    pub(super) fn check_issuer(&self) -> Result<(), &'static str> {
        let v1_root = self.version_1 && self.issuer == self.subject;
        if !self.is_ca.unwrap_or(v1_root) {
            return Err("it is not a CA certificate");
        }
        if self.key_usage.is_some_and(|bits| bits & KEY_CERT_SIGN == 0) {
            return Err("its key usage does not allow signing certificates");
        }
        Ok(())
    }

    /// Whether a CA certificate is open to timestamping: it has no extended key usage, or one that
    /// lists timeStamping or any purpose.
    pub(super) fn ca_allows_time_stamping(&self) -> bool {
        self.extended_key_usage
            .as_ref()
            .is_none_or(|(_, purposes)| {
                purposes
                    .iter()
                    .any(|p| [EKU_TIME_STAMPING, EKU_ANY].contains(p))
            })
    }

    /// Whether the certificate is reserved for signing timestamps (RFC 3161 section 2.3). Its key
    /// usage, if stated, must allow signatures and nothing else, as OpenSSL requires.
    pub(super) fn check_time_stamp_signer(&self) -> Result<(), &'static str> {
        if !matches!(&self.extended_key_usage, Some((true, p)) if *p == [EKU_TIME_STAMPING]) {
            return Err(
                "the signer certificate is not reserved for timestamping (its extended key usage must be critical and only timeStamping)",
            );
        }
        let signing = DIGITAL_SIGNATURE | NON_REPUDIATION;
        if self
            .key_usage
            .is_some_and(|bits| bits & signing == 0 || bits & !signing != 0)
        {
            return Err(
                "the key usage of the signer certificate must be digitalSignature or nonRepudiation and nothing else",
            );
        }
        Ok(())
    }

    /// Whether `name`, an encoded `GeneralName`, is the subject or an alternative name.
    pub(super) fn is_named(&self, name: &[u8]) -> bool {
        if is_directory_name(name, self.subject) {
            return true;
        }
        let mut names = Reader::new(self.subject_alt_names);
        while let Ok(own) = names.any() {
            if own.full == name
                || (own.tag == der::context(4) && is_directory_name(name, own.value))
            {
                return true;
            }
        }
        false
    }

    /// Whether `names` (the content of a `GeneralNames`) is exactly this issuer, and `serial` this
    /// serial number.
    pub(super) fn is_issued_as(&self, names: &[u8], serial: &[u8]) -> bool {
        serial == self.serial && is_directory_name(names, self.issuer)
    }
}

/// Whether `general_name` is one `directoryName` that holds `name`.
fn is_directory_name(general_name: &[u8], name: &[u8]) -> bool {
    der::single(general_name, der::context(4), "a directory name")
        .is_ok_and(|directory| names_match(directory.value, name))
}

/// Compares two encoded `Name`s like RFC 5280 section 7.1 asks: text may be encoded as another string
/// type and may differ in ASCII case and in spacing.
fn names_match(a: &[u8], b: &[u8]) -> bool {
    a == b || matches!((normalized(a), normalized(b)), (Ok(a), Ok(b)) if a == b)
}

/// The attributes of a `Name`: position of the RDN, type, string tag, and comparable value.
type Attributes<'a> = Vec<(usize, &'a [u8], u8, Vec<u8>)>;

fn normalized(name: &[u8]) -> Result<Attributes<'_>, TokenError> {
    const UTF8: u8 = 0x0c;
    const ASCII_TYPES: [u8; 3] = [0x13, 0x16, 0x1a]; // Printable, IA5, Visible
    let mut out = Vec::new();
    let mut rdns = Reader::new(der::single(name, der::SEQUENCE, "a name")?.value);
    let mut position = 0;
    while !rdns.is_empty() {
        let mut rdn = rdns.enter(der::SET, "a name component")?;
        while !rdn.is_empty() {
            let mut attribute = rdn.enter(der::SEQUENCE, "a name attribute")?;
            let oid = attribute.expect(der::OID, "a name attribute type")?.value;
            let value = attribute.any()?;
            attribute.finish("a name attribute")?;
            out.push(if value.tag == UTF8 || ASCII_TYPES.contains(&value.tag) {
                let words: Vec<_> = value
                    .value
                    .split(u8::is_ascii_whitespace)
                    .filter(|word| !word.is_empty())
                    .collect();
                (position, oid, UTF8, words.join(&b' ').to_ascii_lowercase())
            } else {
                (position, oid, value.tag, value.value.to_vec())
            });
        }
        position += 1;
    }
    Ok(out)
}

fn boolean(value: &[u8]) -> Result<bool, TokenError> {
    match value {
        [0xff] => Ok(true),
        [0x00] => Ok(false),
        _ => malformed("a BOOLEAN that is not DER"),
    }
}

/// Reads a `Time` (UTCTime or GeneralizedTime in the forms RFC 5280 allows) as a Unix time.
fn time(reader: &mut Reader<'_>) -> Result<i64, TokenError> {
    let time = reader.any()?;
    let text = match time.tag {
        // Two-digit years are 1950 to 2049.
        der::UTC_TIME if time.value.first().is_some_and(|b| *b >= b'5') => {
            [b"19", time.value].concat()
        }
        der::UTC_TIME => [b"20", time.value].concat(),
        der::GENERALIZED_TIME => time.value.to_vec(),
        _ => return malformed("expected a validity time"),
    };
    parse_generalized_time(&text)
        .map(time::OffsetDateTime::unix_timestamp)
        .ok_or_else(|| TokenError::Malformed("a validity time is not a UTC time".to_owned()))
}

/// Reads the fields of an X.509 certificate that this module checks. webpki validates the
/// certificate as a whole.
pub(super) fn certificate_fields(bytes: &[u8]) -> Result<CertificateFields<'_>, TokenError> {
    let mut tbs = Reader::new(der::single(bytes, der::SEQUENCE, "a certificate")?.value)
        .enter(der::SEQUENCE, "a TBSCertificate")?;
    let version_1 = tbs.optional(der::context(0))?.is_none();
    let serial = tbs.integer("a certificate serial number")?;
    tbs.expect(der::SEQUENCE, "a signature algorithm")?;
    let issuer = tbs.expect(der::SEQUENCE, "an issuer name")?.full;
    let mut period = tbs.enter(der::SEQUENCE, "a validity period")?;
    let validity = (time(&mut period)?, time(&mut period)?);
    period.finish("the validity period")?;
    let subject = tbs.expect(der::SEQUENCE, "a subject name")?.full;
    let mut key = tbs.enter(der::SEQUENCE, "a public key")?;
    let mut fields = CertificateFields {
        issuer,
        subject,
        serial,
        validity,
        version_1,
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
    tbs.optional(der::context_primitive(1))?;
    tbs.optional(der::context_primitive(2))?;
    let Some(extensions) = tbs.optional(der::context(3))? else {
        return Ok(fields);
    };
    let mut list = Reader::new(der::single(extensions.value, der::SEQUENCE, "extensions")?.value);
    let mut seen: Vec<&[u8]> = Vec::new();
    while !list.is_empty() {
        let mut extension = list.enter(der::SEQUENCE, "an extension")?;
        let oid = extension.expect(der::OID, "an extension type")?.value;
        let critical = match extension.optional(der::BOOLEAN)? {
            Some(flag) => boolean(flag.value)?,
            None => false,
        };
        let value = extension
            .expect(der::OCTET_STRING, "an extension value")?
            .value;
        if seen.contains(&oid) {
            return malformed("duplicate certificate extension");
        }
        seen.push(oid);
        fields.read_extension(oid, critical, value)?;
    }
    Ok(fields)
}

impl<'a> CertificateFields<'a> {
    fn read_extension(
        &mut self,
        oid: &[u8],
        critical: bool,
        value: &'a [u8],
    ) -> Result<(), TokenError> {
        match oid {
            OID_BASIC_CONSTRAINTS => {
                let what = "basic constraints";
                let mut list = Reader::new(der::single(value, der::SEQUENCE, what)?.value);
                self.is_ca = Some(match list.optional(der::BOOLEAN)? {
                    Some(flag) => boolean(flag.value)?,
                    None => false,
                });
                if !list.is_empty() {
                    let length = list.integer("a path length")?;
                    if length[0] >= 0x80 {
                        return malformed("negative path length");
                    }
                    self.path_length = Some(length.iter().fold(0_usize, |n, b| {
                        n.saturating_mul(256).saturating_add(usize::from(*b))
                    }));
                }
                list.finish(what)?;
            }
            OID_KEY_USAGE => {
                let bits = der::single(value, der::BIT_STRING, "a key usage")?.value;
                self.key_usage = Some(match bits {
                    [0] => 0,
                    [0..=7, first] => u16::from_be_bytes([*first, 0]),
                    [0..=7, first, second] => u16::from_be_bytes([*first, *second]),
                    _ => return malformed("a key usage that is not DER"),
                });
            }
            OID_EXTENDED_KEY_USAGE => {
                let mut purposes =
                    Reader::new(der::single(value, der::SEQUENCE, "key purposes")?.value);
                let mut found = Vec::new();
                while !purposes.is_empty() {
                    found.push(purposes.expect(der::OID, "a key purpose")?.value);
                }
                self.extended_key_usage = Some((critical, found));
            }
            OID_SUBJECT_KEY_ID => {
                self.subject_key_id =
                    Some(der::single(value, der::OCTET_STRING, "a key identifier")?.value);
            }
            OID_SUBJECT_ALT_NAME => {
                self.subject_alt_names =
                    der::single(value, der::SEQUENCE, "alternative names")?.value;
            }
            OID_NAME_CONSTRAINTS => {
                const DNS_NAME: u8 = der::context_primitive(2);
                const IP_ADDRESS: u8 = der::context_primitive(7);
                let mut lists =
                    Reader::new(der::single(value, der::SEQUENCE, "name constraints")?.value);
                while !lists.is_empty() {
                    let mut subtrees = Reader::new(lists.any()?.value);
                    while !subtrees.is_empty() {
                        let base = subtrees.enter(der::SEQUENCE, "a subtree")?.any()?.tag;
                        self.constrains_other_names |= ![DNS_NAME, IP_ADDRESS].contains(&base);
                    }
                }
            }
            _ => {
                // CRL distribution points and the policy extensions. They restrict nothing that is
                // checked here: revocation is never checked, and no policy is asked for.
                let harmless = matches!(oid, [0x55, 0x1d, 0x1f | 0x20 | 0x21 | 0x24 | 0x36]);
                self.has_unknown_critical |= critical && !harmless;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(string_type: u8, text: &str) -> Vec<u8> {
        let attribute = der::encode(
            der::SEQUENCE,
            &[
                &der::encode(der::OID, &[&[0x55, 4, 3]]),
                &der::encode(string_type, &[text.as_bytes()]),
            ],
        );
        der::encode(der::SEQUENCE, &[&der::encode(der::SET, &[&attribute])])
    }

    #[test]
    fn t_names_match_across_string_types_case_and_spacing() {
        let own = name(0x13, "Test TSA");
        assert!(names_match(&own, &name(0x0c, " test  tsa ")));
        assert!(!names_match(&own, &name(0x0c, "TestTSA")));
        assert!(!names_match(&own, &name(0x0c, "Test TSA 2")));
        // A type whose characters are not ASCII compares byte for byte.
        assert!(!names_match(&own, &name(0x1e, "Test TSA")));
        assert!(!names_match(&own, &[]));
    }

    #[test]
    fn t_validity_times_use_the_century_rule() {
        let read = |tag, text: &str| {
            let encoded = der::encode(tag, &[text.as_bytes()]);
            time(&mut Reader::new(&encoded))
        };
        assert_eq!(read(der::UTC_TIME, "700101000000Z"), Ok(0));
        assert_eq!(read(der::UTC_TIME, "491231235959Z"), Ok(2_524_607_999));
        assert_eq!(
            read(der::GENERALIZED_TIME, "20500101000000Z"),
            Ok(2_524_608_000)
        );
        for bad in ["", "7001010000Z", "700101000000+0100"] {
            assert!(read(der::UTC_TIME, bad).is_err(), "{bad}");
        }
    }
}
