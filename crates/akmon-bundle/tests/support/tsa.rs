//! A tiny time-stamping authority for tests: issues P-256 certificates and RFC 3161 tokens, and can
//! get every detail wrong on purpose. Shared (by `#[path]`) between the crates that test timestamps.
#![allow(dead_code)]

use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

pub const EKU_TIME_STAMPING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 8];
pub const EKU_CODE_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 3];
pub const EKU_EMAIL_PROTECTION: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 4];
pub const EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0];
/// `keyUsage` bits.
pub const DIGITAL_SIGNATURE: u8 = 0x80;
pub const NON_REPUDIATION: u8 = 0x40;
pub const KEY_ENCIPHERMENT: u8 = 0x20;
pub const KEY_CERT_SIGN: u8 = 0x04;
const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const ECDSA_SHA256: &[u8] = &[0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const P256_KEY: &[u8] = &[
    0x30, 19, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7,
];
const PKCS9: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9];

/// One DER value.
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n if n < 0x1_0000 => out.extend([0x82, (n >> 8) as u8, n as u8]),
        n => out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(6, &[bytes])
}

fn pkcs9(tail: &[u8]) -> Vec<u8> {
    oid(&[PKCS9, tail].concat())
}

/// A critical certificate extension `2.5.29.<id>`.
pub fn critical_extension(id: u8, value: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[&oid(&[0x55, 0x1d, id]), &[1, 1, 0xff], &tlv(4, &[value])],
    )
}

/// A `GeneralName` holding `directory`, an encoded `Name`.
pub fn directory_name(directory: &[u8]) -> Vec<u8> {
    tlv(0xa4, &[directory])
}

/// A `Name` with one common name.
pub fn name(common_name: &str) -> Vec<u8> {
    let attribute = tlv(
        0x30,
        &[&oid(&[0x55, 4, 3]), &tlv(0x0c, &[common_name.as_bytes()])],
    );
    tlv(0x30, &[&tlv(0x31, &[&attribute])])
}

/// What a certificate says; [`Identity::issue`] signs it.
#[derive(Clone)]
pub struct Profile {
    pub serial: u8,
    pub not_before: &'static str,
    pub not_after: &'static str,
    pub is_ca: bool,
    /// Path length constraint; only for a CA.
    pub path_length: Option<u8>,
    /// Bits of a critical key usage extension.
    pub key_usage: Option<u8>,
    /// Criticality and purposes of the extended key usage extension.
    pub extended_key_usage: Option<(bool, Vec<&'static [u8]>)>,
    /// Further encoded extensions.
    pub extensions: Vec<Vec<u8>>,
    /// An X.509 v1 certificate, without any extension.
    pub version_1: bool,
}

impl Profile {
    /// A certificate that may sign timestamps from 2020 to 2049.
    pub fn tsa() -> Self {
        Self {
            serial: 7,
            not_before: "200101000000Z",
            not_after: "491231235959Z",
            is_ca: false,
            path_length: None,
            key_usage: None,
            extensions: Vec::new(),
            version_1: false,
            extended_key_usage: Some((true, vec![EKU_TIME_STAMPING])),
        }
    }

    pub fn ca() -> Self {
        Self {
            serial: 1,
            is_ca: true,
            extended_key_usage: None,
            ..Self::tsa()
        }
    }
}

/// A key with its certificate.
pub struct Identity {
    key: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    /// The encoded subject and issuer names.
    pub subject: Vec<u8>,
    pub issuer: Vec<u8>,
    serial: u8,
    pub certificate: Vec<u8>,
}

fn new_key() -> Vec<u8> {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .expect("generate key")
        .as_ref()
        .to_vec()
}

fn sign(key: &EcdsaKeyPair, message: &[u8]) -> Vec<u8> {
    key.sign(&SystemRandom::new(), message)
        .expect("sign")
        .as_ref()
        .to_vec()
}

fn build(subject: &str, profile: &Profile, issuer: Option<&Identity>) -> Identity {
    certify(&new_key(), name(subject), profile, issuer)
}

fn certify(
    pkcs8: &[u8],
    subject: Vec<u8>,
    profile: &Profile,
    issuer: Option<&Identity>,
) -> Identity {
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &SystemRandom::new())
            .expect("key");
    let issuer_name = issuer.map_or_else(|| subject.clone(), |i| i.subject.clone());
    let mut extensions = Vec::new();
    if profile.is_ca {
        let length = profile.path_length.map_or_else(Vec::new, |n| vec![2, 1, n]);
        let value = tlv(0x30, &[&[1, 1, 0xff], &length]);
        extensions.extend(critical_extension(0x13, &value));
    }
    if let Some(bits) = profile.key_usage {
        let unused = bits.trailing_zeros() as u8 & 7;
        extensions.extend(critical_extension(0x0f, &[3, 2, unused, bits]));
    }
    if let Some((critical, purposes)) = &profile.extended_key_usage {
        let purposes: Vec<u8> = purposes.iter().flat_map(|p| oid(p)).collect();
        let flag: &[u8] = if *critical { &[1, 1, 0xff] } else { &[] };
        extensions.extend(tlv(
            0x30,
            &[
                &oid(&[0x55, 0x1d, 0x25]),
                flag,
                &tlv(4, &[&tlv(0x30, &[&purposes])]),
            ],
        ));
    }
    extensions.extend(profile.extensions.concat());
    let (version, extensions): (&[u8], _) = if profile.version_1 {
        (&[], Vec::new())
    } else {
        (
            &[0xa0, 3, 2, 1, 2],
            tlv(0xa3, &[&tlv(0x30, &[&extensions])]),
        )
    };
    let tbs = tlv(
        0x30,
        &[
            version,
            &[2, 1, profile.serial],
            ECDSA_SHA256,
            &issuer_name,
            &tlv(
                0x30,
                &[
                    &tlv(0x17, &[profile.not_before.as_bytes()]),
                    &tlv(0x17, &[profile.not_after.as_bytes()]),
                ],
            ),
            &subject,
            &tlv(
                0x30,
                &[P256_KEY, &tlv(3, &[&[0], key.public_key().as_ref()])],
            ),
            &extensions,
        ],
    );
    let signature = sign(issuer.map_or(&key, |i| &i.key), &tbs);
    Identity {
        certificate: tlv(0x30, &[&tbs, ECDSA_SHA256, &tlv(3, &[&[0], &signature])]),
        key,
        pkcs8: pkcs8.to_vec(),
        subject,
        issuer: issuer_name,
        serial: profile.serial,
    }
}

impl Identity {
    /// A self-signed CA.
    pub fn root(common_name: &str) -> Self {
        Self::root_with(common_name, &Profile::ca())
    }

    /// A self-signed certificate that says what `profile` does.
    pub fn root_with(common_name: &str, profile: &Profile) -> Self {
        build(common_name, profile, None)
    }

    /// A certificate signed by this identity.
    pub fn issue(&self, common_name: &str, profile: &Profile) -> Self {
        build(common_name, profile, Some(self))
    }

    /// Another certificate by this identity for the key and name of `holder`.
    pub fn reissue(&self, holder: &Identity, profile: &Profile) -> Vec<u8> {
        certify(&holder.pkcs8, holder.subject.clone(), profile, Some(self)).certificate
    }

    /// The certificate as PEM.
    pub fn pem(&self) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut body = String::new();
        for chunk in self.certificate.chunks(3) {
            let byte = |i| u32::from(chunk.get(i).copied().unwrap_or(0));
            let n = (byte(0) << 16) | (byte(1) << 8) | byte(2);
            for i in 0..4 {
                body.push(if i <= chunk.len() {
                    char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 0x3f])
                } else {
                    '='
                });
            }
        }
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    }

    /// Starts a token over `data` signed by this identity.
    pub fn token(&self, data: &[u8]) -> TokenBuilder<'_> {
        TokenBuilder {
            signer: self,
            named: self,
            hashed: &self.certificate,
            certificates: vec![self.certificate.clone()],
            data: data.to_vec(),
            gen_time: "20260601120000Z".to_owned(),
            nonce: None,
            tsa_name: None,
            issuer_serial: Vec::new(),
            extra_attributes: Vec::new(),
            content_after_signing: None,
        }
    }
}

/// A token to be built. Every field can be made inconsistent with the others.
pub struct TokenBuilder<'a> {
    /// Whose key signs.
    pub signer: &'a Identity,
    /// Whom the signer identifier names.
    pub named: &'a Identity,
    /// The certificate that the signed certificate hash covers.
    pub hashed: &'a [u8],
    /// Certificates carried in the token.
    pub certificates: Vec<Vec<u8>>,
    pub data: Vec<u8>,
    pub gen_time: String,
    pub nonce: Option<Vec<u8>>,
    /// The TSA's name for itself, an encoded `GeneralName`.
    pub tsa_name: Option<Vec<u8>>,
    /// What follows the hash in the certificate identifier: normally nothing or an `IssuerSerial`.
    pub issuer_serial: Vec<u8>,
    /// Further encoded signed attributes.
    pub extra_attributes: Vec<Vec<u8>>,
    /// Data whose imprint replaces the signed one after signing.
    pub content_after_signing: Option<Vec<u8>>,
}

/// An encoded `IssuerSerial`.
pub fn issuer_serial(issuer: &[u8], serial: u8) -> Vec<u8> {
    let names = tlv(0x30, &[&directory_name(issuer)]);
    tlv(0x30, &[&names, &[2, 1, serial]])
}

/// An encoded `messageDigest` attribute.
pub fn message_digest_attribute(content: &[u8]) -> Vec<u8> {
    let value = tlv(4, &[digest(&SHA256, content).as_ref()]);
    tlv(0x30, &[&pkcs9(&[4]), &tlv(0x31, &[&value])])
}

impl TokenBuilder<'_> {
    fn tst_info(&self, data: &[u8]) -> Vec<u8> {
        let algorithm = tlv(0x30, &[&oid(SHA256_OID), &[5, 0]]);
        let nonce = self
            .nonce
            .as_ref()
            .map_or_else(Vec::new, |n| tlv(2, &[n.as_slice()]));
        let tsa_name = self
            .tsa_name
            .as_ref()
            .map_or_else(Vec::new, |n| tlv(0xa0, &[n.as_slice()]));
        tlv(
            0x30,
            &[
                &[2, 1, 1],
                &oid(&[0x2a, 3, 4]),
                &tlv(
                    0x30,
                    &[&algorithm, &tlv(4, &[digest(&SHA256, data).as_ref()])],
                ),
                &[2, 1, 42],
                &tlv(0x18, &[self.gen_time.as_bytes()]),
                &tlv(0x30, &[&[2, 1, 1]]),
                &nonce,
                &tsa_name,
            ],
        )
    }

    /// The DER `TimeStampToken`.
    pub fn build(&self) -> Vec<u8> {
        let content = self.tst_info(&self.data);
        let tst_oid = pkcs9(&[16, 1, 4]);
        let certificate_hash = tlv(4, &[digest(&SHA256, self.hashed).as_ref()]);
        let identifier = tlv(0x30, &[&certificate_hash, &self.issuer_serial]);
        let signing_certificate = tlv(0x30, &[&tlv(0x30, &[&identifier])]);
        let mut attributes = vec![
            tlv(0x30, &[&pkcs9(&[3]), &tlv(0x31, &[&tst_oid])]),
            message_digest_attribute(&content),
            tlv(
                0x30,
                &[&pkcs9(&[16, 2, 47]), &tlv(0x31, &[&signing_certificate])],
            ),
        ];
        attributes.extend(self.extra_attributes.iter().cloned());
        let attributes = attributes.concat();
        let signature = sign(&self.signer.key, &tlv(0x31, &[&attributes]));
        let signer_info = tlv(
            0x30,
            &[
                &[2, 1, 1],
                &tlv(0x30, &[&self.named.issuer, &[2, 1, self.named.serial]]),
                &tlv(0x30, &[&oid(SHA256_OID)]),
                &tlv(0xa0, &[&attributes]),
                ECDSA_SHA256,
                &tlv(4, &[&signature]),
            ],
        );
        let content = match &self.content_after_signing {
            Some(other) => self.tst_info(other),
            None => content,
        };
        let signed_data = tlv(
            0x30,
            &[
                &[2, 1, 3],
                &tlv(0x31, &[&tlv(0x30, &[&oid(SHA256_OID)])]),
                &tlv(0x30, &[&tst_oid, &tlv(0xa0, &[&tlv(4, &[&content])])]),
                &tlv(0xa0, &[&self.certificates.concat()]),
                &tlv(0x31, &[&signer_info]),
            ],
        );
        tlv(
            0x30,
            &[
                &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]),
                &tlv(0xa0, &[&signed_data]),
            ],
        )
    }
}

/// Wraps a token in a granted `TimeStampResp`.
pub fn response(token: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&[0x30, 3, 2, 1, 0], token])
}

/// The content octets of the nonce in a request built by Akmon (the third field).
pub fn request_nonce(request: &[u8]) -> Vec<u8> {
    // SEQUENCE { version (3 bytes), imprint (2 + 49 bytes), INTEGER nonce, certReq }
    let nonce = &request[2 + 3 + 51..];
    assert_eq!(nonce[0], 2, "nonce follows the imprint");
    nonce[2..2 + usize::from(nonce[1])].to_vec()
}

/// The 32-byte SHA-256 imprint in a request built by Akmon.
pub fn request_imprint(request: &[u8]) -> Vec<u8> {
    request[2 + 3 + 51 - 32..2 + 3 + 51].to_vec()
}
