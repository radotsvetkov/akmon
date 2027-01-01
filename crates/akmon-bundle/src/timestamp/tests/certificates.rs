//! What the certificates around a token must allow, and what the token may say about them.

use super::super::{TimestampOutcome, TsaTrust, check_new_token, token};
use super::tsa::{
    DIGITAL_SIGNATURE, EKU_ANY, EKU_EMAIL_PROTECTION, EKU_TIME_STAMPING, Identity, KEY_CERT_SIGN,
    KEY_ENCIPHERMENT, NON_REPUDIATION, Profile, critical_extension, directory_name, issuer_serial,
    name, tlv,
};
use super::{DATA, assert_invalid, local_tsa, outcome, run, trust};

/// A token from a TSA under `root`, through an intermediate CA.
fn token_through(root: &Identity, middle: &Profile) -> Vec<u8> {
    let middle = root.issue("Middle CA", middle);
    let signer = middle.issue("Deep TSA", &Profile::tsa());
    let mut builder = signer.token(DATA);
    builder.certificates.push(middle.certificate.clone());
    builder.build()
}

#[test]
fn t_the_trusted_ca_must_be_valid_at_gen_time() {
    let profile = Profile {
        not_before: "220101000000Z",
        not_after: "240101000000Z",
        ..Profile::ca()
    };
    let root = Identity::root_with("Short CA", &profile);
    let trusted = trust(&[&root.certificate]);
    let signer = root.issue("TSA", &Profile::tsa());
    let mut builder = signer.token(DATA);
    for time in ["20211231235959Z", "20240101000001Z", "20260601120000Z"] {
        builder.gen_time = time.to_owned();
        assert_invalid(
            &builder.build(),
            &trusted,
            "was not valid at the token's time",
        );
    }
    builder.gen_time = "20240101000000Z".to_owned();
    assert_eq!(
        outcome(&builder.build(), DATA, &trusted),
        TimestampOutcome::Verified
    );
}

#[test]
fn t_only_ca_certificates_are_trusted_as_issuers() {
    let root = Identity::root("Test CA");
    let server = root.issue("Server", &Profile::tsa());
    let forged = server.issue("Forged TSA", &Profile::tsa());
    let mut builder = forged.token(DATA);
    builder.certificates.push(server.certificate.clone());
    let token = builder.build();

    let mut alone = TsaTrust::default();
    let err = alone
        .add_anchors(&server.certificate)
        .expect_err("no CA in it");
    assert!(err.contains("not a CA certificate"), "{err}");
    assert!(!alone.has_anchor());

    // In a chain file it is left out, and the CA next to it still counts.
    let chain = format!("{}{}", server.pem(), root.pem());
    let trusted = trust(&[chain.as_bytes()]);
    assert_ne!(outcome(&token, DATA, &trusted), TimestampOutcome::Verified);
    let genuine = server.token(DATA).build();
    assert_eq!(
        outcome(&genuine, DATA, &trusted),
        TimestampOutcome::Verified
    );

    let no_cert_sign = Profile {
        key_usage: Some(DIGITAL_SIGNATURE),
        ..Profile::ca()
    };
    let unfit = Identity::root_with("Unfit CA", &no_cert_sign);
    assert!(alone.add_anchors(&unfit.certificate).is_err());
}

#[test]
fn t_a_self_signed_v1_root_is_a_ca_but_another_v1_certificate_is_not() {
    let v1 = Profile {
        version_1: true,
        ..Profile::ca()
    };
    let root = Identity::root_with("Old CA", &v1);
    let token = root.issue("TSA", &Profile::tsa()).token(DATA).build();
    assert_eq!(
        outcome(&token, DATA, &trust(&[&root.certificate])),
        TimestampOutcome::Verified
    );
    let issued = root.issue("Other", &v1);
    assert!(
        TsaTrust::default()
            .add_anchors(&issued.certificate)
            .is_err()
    );
}

#[test]
fn t_the_path_length_of_the_trusted_ca_holds() {
    for (path_length, expected) in [
        (Some(0), TimestampOutcome::Invalid),
        (Some(1), TimestampOutcome::Verified),
        (None, TimestampOutcome::Verified),
    ] {
        let profile = Profile {
            path_length,
            ..Profile::ca()
        };
        let root = Identity::root_with("Test CA", &profile);
        let trusted = trust(&[&root.certificate]);
        let token = token_through(&root, &Profile::ca());
        assert_eq!(outcome(&token, DATA, &trusted), expected, "{path_length:?}");
        let direct = root.issue("TSA", &Profile::tsa()).token(DATA).build();
        assert_eq!(outcome(&direct, DATA, &trusted), TimestampOutcome::Verified);
    }
}

#[test]
fn t_a_renewed_ca_certificate_serves_when_the_old_one_does_not() {
    // The same key and name under two certificates, as when a CA certificate is renewed.
    let root = Identity::root("Test CA");
    let middle = root.issue("TSA CA", &Profile::ca());
    let expired = Profile {
        not_after: "240101000000Z",
        ..Profile::ca()
    };
    let old = root.reissue(&middle, &expired);
    let token = middle.issue("TSA", &Profile::tsa()).token(DATA).build();
    assert_invalid(&token, &trust(&[&old]), "not valid at the token's time");
    for both in [[&old, &middle.certificate], [&middle.certificate, &old]] {
        let trusted = trust(&both.map(Vec::as_slice));
        assert_eq!(outcome(&token, DATA, &trusted), TimestampOutcome::Verified);
    }
}

#[test]
fn t_key_usage_of_the_signer_must_allow_only_signatures() {
    let root = Identity::root("Test CA");
    let trusted = trust(&[&root.certificate]);
    for (bits, valid) in [
        (DIGITAL_SIGNATURE, true),
        (NON_REPUDIATION, true),
        (DIGITAL_SIGNATURE | NON_REPUDIATION, true),
        (KEY_ENCIPHERMENT, false),
        (DIGITAL_SIGNATURE | KEY_ENCIPHERMENT, false),
        (DIGITAL_SIGNATURE | KEY_CERT_SIGN, false),
    ] {
        let profile = Profile {
            key_usage: Some(bits),
            ..Profile::tsa()
        };
        let token = root.issue("TSA", &profile).token(DATA).build();
        if valid {
            assert_eq!(
                outcome(&token, DATA, &trusted),
                TimestampOutcome::Verified,
                "{bits:#x}"
            );
        } else {
            assert_invalid(&token, &trusted, "key usage of the signer certificate");
        }
    }
}

#[test]
fn t_an_intermediate_needs_the_right_to_sign_certificates() {
    let root = Identity::root("Test CA");
    let trusted = trust(&[&root.certificate]);
    let with = |bits| Profile {
        key_usage: Some(bits),
        ..Profile::ca()
    };
    assert_invalid(
        &token_through(&root, &with(DIGITAL_SIGNATURE)),
        &trusted,
        "does not allow signing certificates",
    );
    let token = token_through(&root, &with(KEY_CERT_SIGN));
    assert_eq!(outcome(&token, DATA, &trusted), TimestampOutcome::Verified);
}

/// OpenSSL accepts all of these. What this build cannot check is never called invalid, and the token
/// can still be stored and exported.
#[test]
fn t_chains_beyond_this_verifier_are_unsupported() {
    let assert_unsupported = |token: &[u8], root: &Identity| {
        let checked = run(token, DATA, &trust(&[&root.certificate])).expect("readable");
        let detail = checked.detail.unwrap_or_default();
        assert_eq!(checked.outcome, TimestampOutcome::Unsupported, "{detail}");
        assert!(detail.contains("openssl ts -verify"), "{detail}");
        check_new_token(token, DATA, &TsaTrust::default()).expect("can be stored");
        // Under an unrelated CA it is just somebody else's token.
        let other = Identity::root("Other CA");
        assert_eq!(
            outcome(token, DATA, &trust(&[&other.certificate])),
            TimestampOutcome::UntrustedNoAnchor
        );
    };
    let root = Identity::root("Test CA");
    let trusted = trust(&[&root.certificate]);

    // Extended key usages of a CA certificate.
    let purposes = |list: &[&'static [u8]]| Profile {
        extended_key_usage: Some((false, list.to_vec())),
        ..Profile::ca()
    };
    for fitting in [&[EKU_ANY][..], &[EKU_EMAIL_PROTECTION, EKU_TIME_STAMPING]] {
        let token = token_through(&root, &purposes(fitting));
        assert_eq!(outcome(&token, DATA, &trusted), TimestampOutcome::Verified);
    }
    let email_only = purposes(&[EKU_EMAIL_PROTECTION]);
    assert_unsupported(&token_through(&root, &email_only), &root);
    let email_root = Identity::root_with("Mail CA", &email_only);
    let token = email_root.issue("TSA", &Profile::tsa()).token(DATA).build();
    assert_unsupported(&token, &email_root);

    // A name constraint that the signer's name satisfies, on an intermediate and on the root.
    let subtree = tlv(0x30, &[&directory_name(&name("Deep TSA"))]);
    let constrained = Profile {
        extensions: vec![critical_extension(
            0x1e,
            &tlv(0x30, &[&tlv(0xa0, &[&subtree])]),
        )],
        ..Profile::ca()
    };
    assert_unsupported(&token_through(&root, &constrained), &root);
    let constrained_root = Identity::root_with("Constrained CA", &constrained);
    let token = constrained_root
        .issue("Deep TSA", &Profile::tsa())
        .token(DATA)
        .build();
    assert_unsupported(&token, &constrained_root);

    // Critical certificate policies, on the signer and on an intermediate.
    let policy = tlv(0x30, &[&tlv(0x30, &[&tlv(6, &[&[0x2a, 3, 4]])])]);
    let extensions = vec![critical_extension(0x20, &policy)];
    let signer = Profile {
        extensions: extensions.clone(),
        ..Profile::tsa()
    };
    assert_unsupported(&root.issue("TSA", &signer).token(DATA).build(), &root);
    let middle = Profile {
        extensions,
        ..Profile::ca()
    };
    assert_unsupported(&token_through(&root, &middle), &root);

    // A critical extension that nobody knows, on the trusted CA itself.
    let unknown = Profile {
        extensions: vec![critical_extension(0x63, &[5, 0])],
        ..Profile::ca()
    };
    let unknown_root = Identity::root_with("Unknown CA", &unknown);
    let token = unknown_root
        .issue("TSA", &Profile::tsa())
        .token(DATA)
        .build();
    assert_unsupported(&token, &unknown_root);
}

/// Whether `openssl ts -verify` accepts `token` over [`DATA`] under `ca`, with the options that
/// `prove-openssl` prints. `None` without OpenSSL 3 or later.
fn openssl_accepts(token: &[u8], ca: &Identity) -> Option<bool> {
    let bin = std::env::var("AKMON_OPENSSL").unwrap_or_else(|_| "openssl".to_owned());
    let version = std::process::Command::new(&bin)
        .arg("version")
        .output()
        .ok()?
        .stdout;
    if !version.starts_with(b"OpenSSL 3") && !version.starts_with(b"OpenSSL 4") {
        eprintln!("SKIP: needs OpenSSL 3 or later");
        return None;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, bytes) in [
        ("data", DATA),
        ("token", token),
        ("ca.pem", ca.pem().as_bytes()),
    ] {
        std::fs::write(dir.path().join(name), bytes).expect("write");
    }
    let at = token::parse(token)
        .expect("token")
        .info
        .gen_time
        .unix_timestamp();
    let out = std::process::Command::new(bin)
        .current_dir(dir.path())
        .args([
            "ts",
            "-verify",
            "-data",
            "data",
            "-in",
            "token",
            "-token_in",
        ])
        .args(["-CAfile", "ca.pem", "-partial_chain", "-attime"])
        .arg(at.to_string())
        .output()
        .expect("run openssl");
    Some(out.status.success())
}

/// Akmon must not accept what OpenSSL refuses, nor call invalid what OpenSSL accepts.
#[test]
fn t_verdicts_agree_with_openssl() {
    let plain = Identity::root("Test CA");
    let compare = |label: &str, token: &[u8], ca: &Identity| {
        let Some(accepted) = openssl_accepts(token, ca) else {
            return;
        };
        let mut trust = TsaTrust::default();
        let ours = match trust.add_anchors(&ca.certificate) {
            Ok(()) => outcome(token, DATA, &trust),
            Err(_) => TimestampOutcome::UntrustedNoAnchor,
        };
        let agree = match ours {
            TimestampOutcome::Verified => accepted,
            TimestampOutcome::Unsupported => true,
            _ => !accepted,
        };
        assert!(
            agree,
            "{label}: Akmon {ours:?}, OpenSSL accepts: {accepted}"
        );
    };
    let signers = [
        ("plain", Profile::tsa()),
        (
            "encipherment only",
            Profile {
                key_usage: Some(KEY_ENCIPHERMENT),
                ..Profile::tsa()
            },
        ),
        (
            "signature and encipherment",
            Profile {
                key_usage: Some(DIGITAL_SIGNATURE | KEY_ENCIPHERMENT),
                ..Profile::tsa()
            },
        ),
        (
            "signature",
            Profile {
                key_usage: Some(DIGITAL_SIGNATURE),
                ..Profile::tsa()
            },
        ),
        (
            "expired signer",
            Profile {
                not_after: "240101000000Z",
                ..Profile::tsa()
            },
        ),
        (
            "CA as signer",
            Profile {
                is_ca: true,
                ..Profile::tsa()
            },
        ),
    ];
    for (label, profile) in &signers {
        let token = plain.issue("TSA", profile).token(DATA).build();
        compare(label, &token, &plain);
    }
    let cas = [
        ("plain CA", Profile::ca()),
        (
            "expired CA",
            Profile {
                not_after: "240101000000Z",
                ..Profile::ca()
            },
        ),
        (
            "not a CA",
            Profile {
                is_ca: false,
                ..Profile::ca()
            },
        ),
        (
            "path length 0",
            Profile {
                path_length: Some(0),
                ..Profile::ca()
            },
        ),
        (
            "no certificate signing",
            Profile {
                key_usage: Some(DIGITAL_SIGNATURE),
                ..Profile::ca()
            },
        ),
        (
            "any purpose",
            Profile {
                extended_key_usage: Some((true, vec![EKU_ANY])),
                ..Profile::ca()
            },
        ),
        (
            "email only",
            Profile {
                extended_key_usage: Some((true, vec![EKU_EMAIL_PROTECTION])),
                ..Profile::ca()
            },
        ),
    ];
    for (label, profile) in &cas {
        let root = Identity::root_with("CA", profile);
        let direct = root.issue("TSA", &Profile::tsa()).token(DATA).build();
        compare(&format!("{label} as root"), &direct, &root);
        let below = token_through(&root, &Profile::ca());
        compare(&format!("{label} above another CA"), &below, &root);
        let between = token_through(&plain, profile);
        compare(&format!("{label} between"), &between, &plain);
    }
    let signer = plain.issue("TSA", &Profile::tsa());
    let mut builder = signer.token(DATA);
    for (label, subject) in [
        ("own name", signer.subject.clone()),
        ("own name, other case", name(" tsa")),
        ("other name", name("Somebody Else")),
    ] {
        builder.tsa_name = Some(directory_name(&subject));
        compare(label, &builder.build(), &plain);
    }
    builder.tsa_name = None;
    for serial in [7, 8] {
        builder.issuer_serial = issuer_serial(&signer.issuer, serial);
        compare(&format!("serial {serial}"), &builder.build(), &plain);
    }
}

#[test]
fn t_a_violated_dns_constraint_is_not_called_unsupported() {
    let root = Identity::root("Test CA");
    let subtree = |name: &str| tlv(0x30, &[&tlv(0x82, &[name.as_bytes()])]);
    let constrained = Profile {
        extensions: vec![critical_extension(
            0x1e,
            &tlv(0x30, &[&tlv(0xa0, &[&subtree("good.example")])]),
        )],
        ..Profile::ca()
    };
    let middle = root.issue("Middle CA", &constrained);
    let host = tlv(0x30, &[&tlv(0x82, &[b"bad.example"])]);
    let profile = Profile {
        extensions: vec![critical_extension(0x11, &host)],
        ..Profile::tsa()
    };
    let signer = middle.issue("TSA", &profile);
    let mut builder = signer.token(DATA);
    builder.certificates.push(middle.certificate.clone());
    assert_eq!(
        outcome(&builder.build(), DATA, &trust(&[&root.certificate])),
        TimestampOutcome::UntrustedNoAnchor
    );
}

#[test]
fn t_the_tsa_name_must_be_a_name_of_the_signer_certificate() {
    let root = Identity::root("Test CA");
    let trusted = trust(&[&root.certificate]);
    let host = tlv(0x82, &[b"tsa.example"]);
    let other_names = [&host[..], &directory_name(&name("Alias"))].concat();
    let profile = Profile {
        extensions: vec![critical_extension(0x11, &tlv(0x30, &[&other_names]))],
        ..Profile::tsa()
    };
    let signer = root.issue("Test TSA", &profile);
    let mut builder = signer.token(DATA);
    for good in [
        directory_name(&signer.subject),
        directory_name(&name("TEST  tsa")),
        directory_name(&name("Alias")),
        host,
    ] {
        builder.tsa_name = Some(good);
        assert_eq!(
            outcome(&builder.build(), DATA, &trusted),
            TimestampOutcome::Verified
        );
    }
    for bad in [
        directory_name(&name("Somebody Else")),
        tlv(0x82, &[b"other.example"]),
    ] {
        builder.tsa_name = Some(bad);
        assert_invalid(&builder.build(), &trusted, "names another TSA");
    }
}

#[test]
fn t_the_stated_issuer_and_serial_must_be_those_of_the_signer_certificate() {
    let (root, signer) = local_tsa();
    let trusted = trust(&[&root.certificate]);
    let mut builder = signer.token(DATA);
    builder.issuer_serial = issuer_serial(&signer.issuer, 7);
    assert_eq!(
        outcome(&builder.build(), DATA, &trusted),
        TimestampOutcome::Verified
    );
    for wrong in [
        issuer_serial(&signer.issuer, 8),
        issuer_serial(&name("Somebody Else"), 7),
    ] {
        builder.issuer_serial = wrong;
        assert_invalid(&builder.build(), &trusted, "another issuer or serial");
    }
    // Nothing after the hash stays unread.
    for extra in [vec![5, 0], {
        let good = issuer_serial(&signer.issuer, 7);
        [&good[..], &[5, 0]].concat()
    }] {
        builder.issuer_serial = extra;
        assert_eq!(
            outcome(&builder.build(), DATA, &trusted),
            TimestampOutcome::Malformed
        );
    }
}
