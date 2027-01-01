//! Token-level tests: real tokens from public TSAs, forged ones from a local test TSA.

use super::check::{Checked, check};
use super::check_new_token;
use super::{MAX_TOKEN_BYTES, TimestampOutcome, TokenError, TsaTrust, token, token_from_response};

mod certificates;
#[path = "../../tests/support/tsa.rs"]
mod tsa;
use tsa::{
    EKU_CODE_SIGNING, EKU_TIME_STAMPING, Identity, Profile, directory_name, issuer_serial,
    message_digest_attribute,
};

const DATA: &[u8] = b"the stamped statement";

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../tests/fixtures/timestamps/", $name)).as_slice()
    };
}

fn trust(certificates: &[&[u8]]) -> TsaTrust {
    let mut trust = TsaTrust::default();
    for bytes in certificates {
        trust.add_anchors(bytes).expect("usable anchor");
    }
    trust
}

fn run(token: &[u8], data: &[u8], trust: &TsaTrust) -> Result<Checked, TokenError> {
    Ok(check(&token::parse(token)?, Some(data), trust))
}

/// The outcome, treating an unreadable token like the manifest layer does.
fn outcome(token: &[u8], data: &[u8], trust: &TsaTrust) -> TimestampOutcome {
    match run(token, data, trust) {
        Ok(checked) => checked.outcome,
        Err(TokenError::Malformed(_)) => TimestampOutcome::Malformed,
        Err(TokenError::Unsupported(_)) => TimestampOutcome::Unsupported,
        Err(TokenError::Invalid(_)) => TimestampOutcome::Invalid,
    }
}

fn assert_invalid(token: &[u8], trust: &TsaTrust, needle: &str) {
    let checked = run(token, DATA, trust).expect("readable token");
    let detail = checked.detail.unwrap_or_default();
    assert_eq!(checked.outcome, TimestampOutcome::Invalid, "{detail}");
    assert!(detail.contains(needle), "{detail}");
}

fn local_tsa() -> (Identity, Identity) {
    let root = Identity::root("Test CA");
    let signer = root.issue("Test TSA", &Profile::tsa());
    (root, signer)
}

#[test]
fn t_real_tokens_verify_under_their_own_ca_only() {
    let data = fixture!("data.txt");
    let (digicert, sectigo) = (fixture!("digicert.tsr"), fixture!("sectigo.tsr"));
    let digicert_ca = trust(&[fixture!("digicert-ca.pem")]);
    let sectigo_ca = trust(&[fixture!("sectigo-ca.pem")]);
    for (response, own, other) in [
        (digicert, &digicert_ca, &sectigo_ca),
        (sectigo, &sectigo_ca, &digicert_ca),
    ] {
        let token = token_from_response(response).expect("token");
        assert_eq!(outcome(token, data, own), TimestampOutcome::Verified);
        assert_eq!(
            outcome(token, data, other),
            TimestampOutcome::UntrustedNoAnchor
        );
        assert_eq!(
            outcome(token, data, &TsaTrust::default()),
            TimestampOutcome::UntrustedNoAnchor
        );
        assert_eq!(outcome(token, b"other", own), TimestampOutcome::Invalid);
        let info = token::parse(token).expect("parse").info;
        assert_eq!(info.gen_time.date().to_string(), "2027-01-01");
    }
}

#[test]
fn t_identrust_token_with_sha1_certificate_hash_verifies_after_its_certificate_expired() {
    let token = token_from_response(fixture!("identrust-2025.tsr")).expect("token");
    let trust = trust(&[fixture!("identrust-2025-root.cer")]);
    assert_eq!(outcome(token, b"hello", &trust), TimestampOutcome::Verified);
}

#[test]
fn t_ecdsa_sha512_is_unsupported_never_invalid() {
    let token = token_from_response(fixture!("freetsa.tsr")).expect("token");
    let trust = trust(&[fixture!("freetsa-ca.pem")]);
    let checked = run(token, fixture!("data.txt"), &trust).expect("readable");
    assert_eq!(checked.outcome, TimestampOutcome::Unsupported);
    assert!(
        checked
            .detail
            .expect("detail")
            .contains("openssl ts -verify")
    );
    // It can still be stored and exported, so that openssl can check it.
    let none = TsaTrust::default();
    check_new_token(token, fixture!("data.txt"), &none).expect("can be stored");
    assert!(check_new_token(token, b"other", &none).is_err());
}

#[test]
fn t_sigstage_tokens_verify_and_a_changed_signature_does_not() {
    let chain = trust(&[fixture!("sigstage-chain.pem")]);
    for response in [
        fixture!("sigstage-sha256.tsr"),
        fixture!("sigstage-sha384.tsr"),
        fixture!("sigstage-sha512.tsr"),
    ] {
        let token = token_from_response(response).expect("token");
        assert_eq!(outcome(token, b"hello", &chain), TimestampOutcome::Verified);
    }
    let bad = token_from_response(fixture!("sigstage-invalid-signature.tsr")).expect("token");
    assert_eq!(outcome(bad, b"hello", &chain), TimestampOutcome::Invalid);
}

#[test]
fn t_a_token_without_certificates_needs_tsa_cert() {
    let token = token_from_response(fixture!("sigstage-no-embedded-cert.tsr")).expect("token");
    let mut chain = trust(&[fixture!("sigstage-chain.pem")]);
    let checked = run(token, b"hello", &chain).expect("readable");
    assert_eq!(checked.outcome, TimestampOutcome::UntrustedNoAnchor);
    assert!(checked.detail.expect("detail").contains("--tsa-cert"));
    chain
        .add_certificates(fixture!("sigstage-chain.pem"))
        .expect("certificates");
    assert_eq!(outcome(token, b"hello", &chain), TimestampOutcome::Verified);
}

#[test]
fn t_local_token_verifies_directly_and_through_an_intermediate() {
    let (root, signer) = local_tsa();
    let trusted = trust(&[&root.certificate]);
    let token = signer.token(DATA).build();
    assert_eq!(outcome(&token, DATA, &trusted), TimestampOutcome::Verified);

    let middle = root.issue("Middle CA", &Profile::ca());
    let deep = middle.issue("Deep TSA", &Profile::tsa());
    let mut builder = deep.token(DATA);
    let alone = builder.build();
    assert_eq!(
        outcome(&alone, DATA, &trusted),
        TimestampOutcome::UntrustedNoAnchor
    );
    builder.certificates.push(middle.certificate.clone());
    assert_eq!(
        outcome(&builder.build(), DATA, &trusted),
        TimestampOutcome::Verified
    );
}

/// CVE-2025-52556: the token names a trusted TSA certificate but another key signed it.
#[test]
fn t_token_signed_by_another_key_than_the_certificate_it_names() {
    let (root, genuine) = local_tsa();
    let attacker = Identity::root("Attacker");
    let mut builder = genuine.token(DATA);
    builder.signer = &attacker;
    assert_invalid(
        &builder.build(),
        &trust(&[&root.certificate]),
        "signature does not verify",
    );
}

/// CVE-2026-39984: one certificate satisfies the policy checks, another one signed.
#[test]
fn t_injected_certificates_do_not_lend_their_rights_to_the_signer() {
    let (root, genuine) = local_tsa();
    let trusted = trust(&[&root.certificate]);
    let profile = Profile {
        serial: 9,
        extended_key_usage: Some((true, vec![EKU_CODE_SIGNING])),
        ..Profile::tsa()
    };
    let code_signer = root.issue("Code signer", &profile);
    let mut builder = code_signer.token(DATA);
    for position in [0, 1] {
        builder.certificates = vec![code_signer.certificate.clone()];
        builder
            .certificates
            .insert(position, genuine.certificate.clone());
        assert_eq!(
            outcome(&builder.build(), DATA, &trusted),
            TimestampOutcome::Invalid
        );
    }

    // The same from a signer that no trusted CA vouches for.
    let attacker = Identity::root("Attacker CA").issue("Attacker", &Profile::tsa());
    let mut builder = attacker.token(DATA);
    builder.certificates.insert(0, genuine.certificate.clone());
    builder.certificates.push(root.certificate.clone());
    assert_eq!(
        outcome(&builder.build(), DATA, &trusted),
        TimestampOutcome::UntrustedNoAnchor
    );
    // And when the identifier names the genuine certificate, but the signed hash the attacker's.
    builder.named = &genuine;
    assert_invalid(&builder.build(), &trusted, "different signer certificate");
}

#[test]
fn t_a_decoy_with_the_same_issuer_and_serial_does_not_hide_the_signer() {
    let (root, signer) = local_tsa();
    let decoy = root.issue("Decoy", &Profile::tsa());
    let mut builder = signer.token(DATA);
    builder.certificates.insert(0, decoy.certificate.clone());
    let trusted = trust(&[&root.certificate]);
    assert_eq!(
        outcome(&builder.build(), DATA, &trusted),
        TimestampOutcome::Verified
    );
}

#[test]
fn t_same_name_ca_is_not_the_trusted_ca() {
    let (_, signer) = local_tsa();
    let impostor = Identity::root("Test CA");
    let token = signer.token(DATA).build();
    assert_eq!(
        outcome(&token, DATA, &trust(&[&impostor.certificate])),
        TimestampOutcome::UntrustedNoAnchor
    );
}

#[test]
fn t_extended_key_usage_must_be_critical_and_only_time_stamping() {
    let root = Identity::root("Test CA");
    let trusted = trust(&[&root.certificate]);
    for extended_key_usage in [
        None,
        Some((false, vec![EKU_TIME_STAMPING])),
        Some((true, vec![EKU_TIME_STAMPING, EKU_CODE_SIGNING])),
        Some((true, vec![EKU_CODE_SIGNING])),
    ] {
        let shown = format!("{extended_key_usage:?}");
        let profile = Profile {
            extended_key_usage,
            ..Profile::tsa()
        };
        let token = root.issue("TSA", &profile).token(DATA).build();
        assert_eq!(
            outcome(&token, DATA, &trusted),
            TimestampOutcome::Invalid,
            "{shown}"
        );
    }
}

#[test]
fn t_certificate_must_be_valid_at_gen_time() {
    let root = Identity::root("Test CA");
    let trusted = trust(&[&root.certificate]);
    let profile = Profile {
        not_before: "240101000000Z",
        not_after: "250101000000Z",
        ..Profile::tsa()
    };
    let signer = root.issue("TSA", &profile);
    let mut builder = signer.token(DATA);
    for (time, expected) in [
        ("20231231235959Z", TimestampOutcome::Invalid),
        ("20240601000000Z", TimestampOutcome::Verified),
        ("20250101000001Z", TimestampOutcome::Invalid),
        ("19690101000000Z", TimestampOutcome::UntrustedNoAnchor),
    ] {
        builder.gen_time = time.to_owned();
        assert_eq!(
            outcome(&builder.build(), DATA, &trusted),
            expected,
            "{time}"
        );
    }
}

#[test]
fn t_content_changed_after_signing_is_invalid() {
    let (root, signer) = local_tsa();
    let trusted = trust(&[&root.certificate]);
    let mut builder = signer.token(b"something else");
    builder.content_after_signing = Some(DATA.to_vec());
    assert_invalid(&builder.build(), &trusted, "signed digest");
}

#[test]
fn t_duplicated_attributes_are_refused() {
    let (root, signer) = local_tsa();
    let mut builder = signer.token(DATA);
    builder.extra_attributes = vec![message_digest_attribute(b"x")];
    let err = run(&builder.build(), DATA, &trust(&[&root.certificate])).expect_err("refused");
    assert!(err.to_string().contains("duplicate"), "{err}");
}

#[test]
fn t_only_strict_der_is_read() {
    let (root, signer) = local_tsa();
    let trusted = trust(&[&root.certificate]);
    let token = signer.token(DATA).build();
    assert_eq!(token[1], 0x82, "a two-byte length");
    let body = &token[4..];

    let trailing = [&token[..], &[0]].concat();
    let long_form = [&[0x30, 0x83, 0][..], &token[2..4], body].concat();
    let indefinite = [&[0x30, 0x80][..], body, &[0, 0]].concat();
    let inner_trailing = tsa::tlv(0x30, &[body, &[5, 0]]);
    for bad in [trailing, long_form, indefinite, inner_trailing] {
        let err = run(&bad, DATA, &trusted).expect_err("refused");
        assert!(matches!(err, TokenError::Malformed(_)), "{err}");
    }
}

/// Changes every byte and cuts at every length. Nothing may panic, and nothing may still verify.
#[test]
fn t_no_mutation_of_a_minimal_token_verifies() {
    let (root, signer) = local_tsa();
    let trusted = trust(&[&root.certificate]);
    let mut builder = signer.token(DATA);
    builder.tsa_name = Some(directory_name(&signer.subject));
    builder.issuer_serial = issuer_serial(&signer.issuer, 7);
    let token = builder.build();
    assert_eq!(outcome(&token, DATA, &trusted), TimestampOutcome::Verified);
    for cut in 0..token.len() {
        assert_ne!(
            outcome(&token[..cut], DATA, &trusted),
            TimestampOutcome::Verified,
            "cut at {cut}"
        );
    }
    for index in 0..token.len() {
        for mask in [0x01, 0x20, 0x80, 0xff] {
            let mut changed = token.clone();
            changed[index] ^= mask;
            assert_ne!(
                outcome(&changed, DATA, &trusted),
                TimestampOutcome::Verified,
                "byte {index} ^ {mask:#x}"
            );
        }
    }
}

/// The same for a real token, which also carries CA certificates and unsigned attributes that no
/// signature covers.
#[test]
fn t_mutations_of_a_real_token_verify_only_outside_authenticated_data() {
    let bytes = token_from_response(fixture!("digicert.tsr")).expect("token");
    let data = fixture!("data.txt");
    let trusted = trust(&[fixture!("digicert-ca.pem")]);
    let original = token::parse(bytes).expect("parse");
    let offset = |part: &[u8]| {
        bytes
            .windows(part.len())
            .position(|w| w == part)
            .expect("part of the token")
    };
    // The signer certificate comes first; the CA certificates behind it are only chain material.
    assert_eq!(original.certificates.len(), 3);
    let start = offset(original.certificates[1]);
    let end = offset(original.certificates[2]) + original.certificates[2].len();
    for cut in 0..bytes.len() {
        assert_ne!(
            outcome(&bytes[..cut], data, &trusted),
            TimestampOutcome::Verified,
            "cut at {cut}"
        );
    }
    for index in 0..bytes.len() {
        let mut changed = bytes.to_vec();
        changed[index] ^= 0x01;
        if outcome(&changed, data, &trusted) == TimestampOutcome::Verified {
            assert!((start..end).contains(&index), "byte {index}");
        }
    }
}

#[test]
fn t_unusable_trust_files_are_refused() {
    let (root, _) = local_tsa();
    let mut trust = TsaTrust::default();
    for bad in [
        &b""[..],
        b"no certificate here",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n",
        &root.certificate[..40],
        &[0xff; 20],
    ] {
        assert!(trust.add_anchors(bad).is_err());
    }
    assert!(!trust.has_anchor());
    let two = format!("# comment\n{}{}", root.pem(), root.pem());
    trust.add_anchors(two.as_bytes()).expect("PEM bundle");
    assert!(trust.has_anchor());
}

#[test]
fn t_new_tokens_are_checked_before_they_are_stored() {
    use super::TimestampRequest;
    let (_, signer) = local_tsa();
    let none = TsaTrust::default();
    let request = TimestampRequest::new(DATA).expect("request");
    let mut builder = signer.token(DATA);
    builder.nonce = Some(tsa::request_nonce(request.der()));
    let token = builder.build();
    request.check_nonce(&token).expect("nonce repeated");
    check_new_token(&token, DATA, &none).expect("internally consistent");
    assert!(check_new_token(&token, b"other", &none).is_err());
    let other = TimestampRequest::new(DATA).expect("request");
    assert!(other.check_nonce(&token).is_err());

    builder.signer = &signer;
    builder.content_after_signing = Some(DATA.to_vec());
    builder.data = b"other".to_vec();
    assert!(check_new_token(&builder.build(), DATA, &none).is_err());
    assert!(check_new_token(&vec![0x30; MAX_TOKEN_BYTES + 1], DATA, &none).is_err());
}
