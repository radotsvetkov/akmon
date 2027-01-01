//! What a verification report may claim: signer identity, capture, redaction, requirements, and
//! importer-reported omissions, evaluated through the same entry point both binaries use.

use std::collections::{BTreeMap, HashMap};

use akmon_bundle::manifest::{
    Manifest, ManifestSignature, OperatorAttestation, Producer, SessionMetadata,
};
use akmon_bundle::{
    BundleContents, BundleVerifyReportV1, MAX_STORED_VIOLATIONS, NATIVE_CONFIG_MARKER,
    OperatorIdentity, SCHEME_ED25519, SIG_STATEMENT_VERSION, VerifyPolicy,
    build_operator_attestation, evaluate_bundle, generate_pkcs8, headline, human_lines, key_id,
    markdown, public_key_from_pkcs8, sentinel_from_original, sentinel_to_canonical_cbor,
    sign_statement, signing_statement, verify_bundle,
};
use akmon_journal::{
    AGEF_SPEC_VERSION, AttemptRecord, AttemptStatus, Event, EventKind, Hash, HashAlgorithm,
    digest_bytes,
};
use ciborium::Value as Cbor;
use serde_json::{Value, json};
use time::OffsetDateTime;

const ALGO: HashAlgorithm = HashAlgorithm::Sha256;
const IMPORTED_AT: i64 = 1_798_810_281;
const CALLED_AT: i64 = 1_748_000_000;

fn ts(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).expect("timestamp")
}

fn native_config() -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(
        &Cbor::Map(vec![(
            Cbor::Text(NATIVE_CONFIG_MARKER.to_owned()),
            Cbor::Bool(true),
        )]),
        &mut out,
    )
    .expect("cbor");
    out
}

fn otel_config(level: &str, extra: &Value) -> Vec<u8> {
    let mut config = json!({
        "akmon_otel_config": true, "capture_level": level, "source_semconv": "1.37.0"
    });
    for (key, value) in extra.as_object().expect("object") {
        config[key] = value.clone();
    }
    serde_json::to_vec(&config).expect("json")
}

fn sentinel(reason: &str) -> Vec<u8> {
    let marker = sentinel_from_original(&digest_bytes(ALGO, b"secret"), 6, reason, ts(CALLED_AT));
    sentinel_to_canonical_cbor(&marker).expect("sentinel")
}

/// SessionStart -> ProviderCall -> SessionEnd, with the given config and provider-request objects.
fn bundle(config: Vec<u8>, request: Vec<u8>) -> BundleContents {
    let mut objects = HashMap::new();
    let mut put = |bytes: Vec<u8>| -> Hash {
        let hash = digest_bytes(ALGO, &bytes);
        objects.insert(hash.clone(), bytes);
        hash
    };
    let kinds = vec![
        EventKind::SessionStart {
            cwd_hash: put(b"/workspace".to_vec()),
            config_hash: put(config),
        },
        EventKind::ProviderCall {
            provider_id: "p".to_owned(),
            stream_hash: None,
            attempts: vec![AttemptRecord {
                attempt_number: 1,
                started_at: ts(CALLED_AT),
                ended_at: ts(CALLED_AT + 5),
                status: AttemptStatus::Success,
                request_hash: put(request),
                response_hash: None,
                stream_hash: None,
                error_message: None,
            }],
        },
        EventKind::SessionEnd { summary_hash: None },
    ];
    let mut events: Vec<Event> = Vec::new();
    for (sequence, kind) in kinds.into_iter().enumerate() {
        let parents = events
            .last()
            .map(|e| e.content_hash(ALGO).expect("hash"))
            .into_iter()
            .collect();
        events.push(Event {
            parents,
            kind,
            emitted_at: ts(IMPORTED_AT + sequence as i64),
            sequence: sequence as u64,
        });
    }
    let head = events
        .last()
        .expect("event")
        .content_hash(ALGO)
        .expect("hash");
    BundleContents {
        unknown_manifest_fields: Default::default(),
        manifest: Manifest {
            agef_version: AGEF_SPEC_VERSION.to_owned(),
            producer: Producer {
                name: "akmon".to_owned(),
                version: "test".to_owned(),
            },
            session: SessionMetadata {
                id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                head: head.to_hex(),
                created_at: "2027-01-01T13:31:21Z".to_owned(),
                ended_at: "2027-01-01T13:31:23Z".to_owned(),
            },
            hash_algorithm: "sha256".to_owned(),
            object_count: objects.len() as u64,
            event_count: events.len() as u64,
            signatures: None,
            operator_attestations: None,
            extra: BTreeMap::new(),
        },
        events,
        objects,
    }
}

struct Key {
    pkcs8: Vec<u8>,
    public: Vec<u8>,
    id: String,
}

fn key() -> Key {
    let pkcs8 = generate_pkcs8().expect("keygen");
    let public = public_key_from_pkcs8(&pkcs8).expect("public key");
    let id = key_id(&public);
    Key { pkcs8, public, id }
}

fn signature(c: &BundleContents, key: &Key) -> ManifestSignature {
    let m = &c.manifest;
    let statement = signing_statement(
        &m.agef_version,
        &m.hash_algorithm,
        &m.session.id,
        &m.session.head,
    );
    ManifestSignature {
        scheme: SCHEME_ED25519.to_owned(),
        key_id: key.id.clone(),
        statement_version: SIG_STATEMENT_VERSION.to_owned(),
        signature: hex::encode(sign_statement(statement.as_bytes(), &key.pkcs8).expect("sign")),
        created_at: "2027-01-01T00:00:00Z".to_owned(),
    }
}

fn attestation(c: &BundleContents, key: &Key) -> OperatorAttestation {
    let identity = OperatorIdentity {
        operator_id: "alice@example.test".to_owned(),
        role: "approver".to_owned(),
        display_name: String::new(),
        org: String::new(),
    };
    build_operator_attestation(&c.manifest, &identity, &key.pkcs8, "2027-01-01T00:00:00Z")
        .expect("attest")
}

fn evaluate(c: &BundleContents, policy: &VerifyPolicy) -> BundleVerifyReportV1 {
    evaluate_bundle("b.akmon".to_owned(), c, policy)
}

fn require_full() -> VerifyPolicy {
    VerifyPolicy {
        require_capture_full: true,
        ..VerifyPolicy::default()
    }
}

fn json_of(report: &BundleVerifyReportV1) -> Value {
    serde_json::to_value(report).expect("json")
}

/// Human text, Markdown, and JSON of one report.
fn renderings(report: &BundleVerifyReportV1) -> [String; 3] {
    [
        human_lines(report).join("\n"),
        markdown(report),
        json_of(report).to_string(),
    ]
}

fn has_violation(report: &BundleVerifyReportV1, category: &str) -> bool {
    report.violations.iter().any(|v| v.category == category)
}

fn has_warning(report: &BundleVerifyReportV1, category: &str) -> bool {
    report.warnings.iter().any(|v| v.category == category)
}

// --- signer and operator identity -------------------------------------------------------------

#[test]
fn t_relabelled_attestation_does_not_satisfy_a_required_operator_key() {
    let (mallory, ceo) = (key(), key());
    let mut c = bundle(native_config(), b"hi".to_vec());
    let mut entry = attestation(&c, &mallory);
    entry.key_id = ceo.id.clone();
    c.manifest.operator_attestations = Some(vec![entry]);

    let report = evaluate(
        &c,
        &VerifyPolicy {
            operator_trusted_keys: vec![mallory.public.clone(), ceo.public],
            required_operator_key_ids: vec![ceo.id.clone()],
            ..VerifyPolicy::default()
        },
    );
    assert!(!report.passed, "{:?}", report.violations);
    assert_eq!(report.operators[0].outcome, "verified");
    assert_eq!(report.operators[0].key_id, mallory.id);
    assert_eq!(report.operators[0].claimed_key_id, ceo.id);
    assert!(has_warning(&report, "key_id_mismatch"));
}

#[test]
fn t_duplicated_attestation_does_not_satisfy_two_required_keys() {
    let (one, two) = (key(), key());
    let mut c = bundle(native_config(), b"hi".to_vec());
    let genuine = attestation(&c, &one);
    let mut copy = genuine.clone();
    copy.key_id = two.id.clone();
    c.manifest.operator_attestations = Some(vec![genuine, copy]);
    let policy = VerifyPolicy {
        operator_trusted_keys: vec![one.public.clone(), two.public.clone()],
        required_operator_key_ids: vec![one.id.clone(), two.id.clone()],
        ..VerifyPolicy::default()
    };
    let report = evaluate(&c, &policy);
    assert!(!report.passed);
    let unmet: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.category == "operator_requirement_unmet")
        .collect();
    assert_eq!(unmet.len(), 1, "{unmet:?}");
    assert!(unmet[0].message.contains(&two.id), "{unmet:?}");

    // Two genuine attestations do satisfy both requirements.
    c.manifest.operator_attestations = Some(vec![attestation(&c, &one), attestation(&c, &two)]);
    assert!(evaluate(&c, &policy).passed);
}

#[test]
fn t_reports_name_the_key_that_verified_not_the_claimed_one() {
    let (signer, other) = (key(), key());
    let mut c = bundle(native_config(), b"hi".to_vec());
    for (claim, warning) in [
        (other.id.as_str(), "key_id_mismatch"),
        ("the-CEO", "key_id_mismatch"),
    ] {
        let mut entry = signature(&c, &signer);
        entry.key_id = claim.to_owned();
        c.manifest.signatures = Some(vec![entry]);
        let report = evaluate(
            &c,
            &VerifyPolicy {
                trusted_keys: vec![signer.public.clone()],
                require_signature: true,
                ..VerifyPolicy::default()
            },
        );
        assert!(report.passed);
        assert!(has_warning(&report, warning));
        assert!(
            headline(&report).contains(&signer.id),
            "{}",
            headline(&report)
        );
        assert!(!headline(&report).contains(claim), "{}", headline(&report));
        assert!(markdown(&report).contains(&format!("VERIFIED by key_id {}", signer.id)));
        assert_eq!(json_of(&report)["signatures"][0]["key_id"], signer.id);
        assert_eq!(json_of(&report)["signatures"][0]["claimed_key_id"], claim);
    }
}

#[test]
fn t_malformed_claimed_key_id_is_warned_about_even_when_unverified() {
    let signer = key();
    let mut c = bundle(native_config(), b"hi".to_vec());
    let mut entry = signature(&c, &signer);
    entry.key_id = signer.id.to_uppercase();
    c.manifest.signatures = Some(vec![entry]);
    let report = evaluate(&c, &VerifyPolicy::default());
    assert!(has_warning(&report, "key_id_malformed"));
    assert!(human_lines(&report).join("\n").contains("claimed key_id="));
}

// --- requirements explain themselves ----------------------------------------------------------

#[test]
fn t_unmet_signature_requirement_says_why() {
    let (signer, other) = (key(), key());
    let mut c = bundle(native_config(), b"hi".to_vec());
    let policy = |trusted_keys: Vec<Vec<u8>>| VerifyPolicy {
        trusted_keys,
        require_signature: true,
        ..VerifyPolicy::default()
    };

    let unsigned = evaluate(&c, &policy(vec![signer.public.clone()]));
    c.manifest.signatures = Some(vec![signature(&c, &signer)]);
    let no_key = evaluate(&c, &policy(vec![]));
    let no_match = evaluate(&c, &policy(vec![other.public.clone()]));

    for (report, needles) in [
        (&unsigned, vec!["the bundle is unsigned".to_owned()]),
        (
            &no_key,
            vec!["no --verify-key was given".to_owned(), signer.id.clone()],
        ),
        (
            &no_match,
            vec![
                "none of the 1 signature(s) was verified by a supplied key".to_owned(),
                signer.id.clone(),
                other.id.clone(),
            ],
        ),
    ] {
        assert!(!report.passed);
        assert!(has_violation(report, "signature_requirement_unmet"));
        let headline = headline(report);
        assert!(
            headline.starts_with("bundle verification FAILED ("),
            "{headline}"
        );
        for needle in &needles {
            assert!(headline.contains(needle), "{headline}");
            for text in renderings(report) {
                // Markdown escapes the hyphens of flags, so compare without backslashes.
                assert!(text.replace('\\', "").contains(needle), "{needle}: {text}");
            }
        }
    }
}

#[test]
fn t_a_supplied_key_that_did_not_sign_is_the_headline_of_every_format() {
    let (signer, other) = (key(), key());
    let trust = |signers: &[&Key], operators: &[&Key]| VerifyPolicy {
        trusted_keys: signers.iter().map(|k| k.public.clone()).collect(),
        operator_trusted_keys: operators.iter().map(|k| k.public.clone()).collect(),
        ..VerifyPolicy::default()
    };
    let unsigned = bundle(native_config(), b"hi".to_vec());
    let mut signed = unsigned.clone();
    signed.manifest.signatures = Some(vec![signature(&signed, &signer)]);

    for (contents, policy, flag, category) in [
        (
            &signed,
            trust(&[&other], &[]),
            "--verify-key",
            "verify_key_did_not_sign",
        ),
        (
            &unsigned,
            trust(&[&other], &[]),
            "--verify-key",
            "verify_key_did_not_sign",
        ),
        (
            &signed,
            trust(&[&signer], &[&other]),
            "--operator-key",
            "operator_key_did_not_sign",
        ),
    ] {
        let report = evaluate(contents, &policy);
        // Locked decision: only --require-* makes this fail.
        assert!(report.passed);
        let expected = format!("the supplied {flag} did NOT sign this bundle");
        let [human, md, _] = renderings(&report);
        let human_headline = human.lines().next().expect("headline");
        let verdict = md
            .lines()
            .find(|l| l.starts_with("## VERDICT"))
            .expect("verdict");
        for line in [human_headline, verdict] {
            assert!(line.contains(&expected), "{line}");
            assert!(
                !line.contains("verified bundle") && !line.contains("PASSED"),
                "{line}"
            );
        }
        let v = json_of(&report);
        assert_eq!(v["warnings"][0]["category"], category);
        let message = v["warnings"][0]["message"].as_str().expect("message");
        assert!(message.contains(&expected), "{message}");
    }

    // One matching key among several is enough, and a requirement reports the mismatch as a failure.
    let report = evaluate(&signed, &trust(&[&other, &signer], &[]));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(headline(&report).starts_with("verified bundle"));
    let required = VerifyPolicy {
        require_signature: true,
        ..trust(&[&other], &[])
    };
    let report = evaluate(&signed, &required);
    assert!(!report.passed && report.warnings.is_empty());

    // A failure for another reason must not hide the mismatch.
    let mut tampered = signed.clone();
    tampered.manifest.session.head = "00".repeat(32);
    let failed = evaluate(&tampered, &trust(&[&other], &[]));
    let headline = headline(&failed);
    assert!(
        headline.starts_with("bundle verification FAILED"),
        "{headline}"
    );
    assert!(headline.contains("--verify-key did NOT sign"), "{headline}");
}

#[test]
fn t_unmet_operator_requirement_says_why() {
    let c = bundle(native_config(), b"hi".to_vec());
    let report = evaluate(
        &c,
        &VerifyPolicy {
            require_operator: true,
            ..VerifyPolicy::default()
        },
    );
    assert!(!report.passed);
    assert!(has_violation(&report, "operator_requirement_unmet"));
    assert!(headline(&report).contains("no operator attestation"));
}

#[test]
fn t_invalid_signature_has_a_reason_without_any_requirement() {
    let signer = key();
    let mut c = bundle(native_config(), b"hi".to_vec());
    let mut entry = signature(&c, &signer);
    entry.signature = "00".repeat(64);
    c.manifest.signatures = Some(vec![entry]);
    let report = evaluate(
        &c,
        &VerifyPolicy {
            trusted_keys: vec![signer.public],
            ..VerifyPolicy::default()
        },
    );
    assert!(!report.passed);
    assert!(report.integrity_ok);
    assert!(has_violation(&report, "signature_invalid"));
}

// --- capture and redaction --------------------------------------------------------------------

#[test]
fn t_redacting_the_otel_config_does_not_turn_an_import_into_a_native_recording() {
    let report = evaluate(&bundle(sentinel("gdpr"), b"hi".to_vec()), &require_full());
    assert!(report.integrity_ok);
    assert!(!report.passed);
    assert!(has_violation(&report, "capture_requirement_unmet"));
    let [human, md, _] = renderings(&report);
    assert!(human.contains("UNKNOWN (redacted"), "{human}");
    assert!(md.contains("UNKNOWN (redacted)"), "{md}");
    assert!(!md.contains("FULL"), "{md}");
    let v = json_of(&report);
    assert_eq!(v["capture_origin"], "unknown");
    assert_eq!(v["capture"]["level"], "unknown");
    assert_eq!(v["capture"]["config_redacted"], true);
}

#[test]
fn t_unrecognized_config_fails_closed() {
    let c = bundle(b"{\"model\":\"x\"}".to_vec(), b"hi".to_vec());
    assert!(!evaluate(&c, &require_full()).passed);
    let report = evaluate(&c, &VerifyPolicy::default());
    assert!(report.passed);
    assert!(headline(&report).contains("capture: UNKNOWN"));
}

#[test]
fn t_native_bundle_passes_full_capture_and_keeps_its_json_shape() {
    let report = evaluate(&bundle(native_config(), b"hi".to_vec()), &require_full());
    assert!(report.passed, "{:?}", report.violations);
    let v = json_of(&report);
    assert!(v.get("capture").is_none());
    assert!(v.get("activity_window").is_none());
    assert_eq!(v["capture_origin"], "native");
    assert_eq!(v["redacted_objects"]["count"], 0);
}

#[test]
fn t_redacted_content_is_reported_and_fails_full_capture() {
    let reason = "contains\u{1b}[2J PII";
    for config in [native_config(), otel_config("full", &json!({}))] {
        let c = bundle(config, sentinel(reason));
        let report = evaluate(&c, &require_full());
        assert!(!report.passed);
        assert!(has_violation(&report, "capture_requirement_unmet"));

        let report = evaluate(&c, &VerifyPolicy::default());
        assert!(report.passed, "a redacted derivative still verifies");
        assert!(headline(&report).contains("1 object(s) REDACTED"));
        let [human, md, _] = renderings(&report);
        for text in [&human, &md] {
            assert!(text.contains("PII"), "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }
        let redacted = &json_of(&report)["redacted_objects"];
        assert_eq!(redacted["count"], 1);
        assert_eq!(redacted["content_count"], 1);
        assert_eq!(redacted["objects"][0]["role"], "content");
        assert_eq!(
            redacted["objects"][0]["original_hash"],
            digest_bytes(ALGO, b"secret").to_hex()
        );
    }
}

#[test]
fn t_malformed_sentinel_is_suspicious_not_content() {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(
        &Cbor::Map(vec![(
            Cbor::Text("akmon_redacted".to_owned()),
            Cbor::Bool(true),
        )]),
        &mut bytes,
    )
    .expect("cbor");
    let c = bundle(native_config(), bytes);
    assert!(!evaluate(&c, &require_full()).passed);
    let report = evaluate(&c, &VerifyPolicy::default());
    assert!(has_warning(&report, "malformed_redaction_sentinel"));
    assert_eq!(json_of(&report)["redacted_objects"]["malformed_count"], 1);
}

// --- importer-reported facts ------------------------------------------------------------------

#[test]
fn t_known_omissions_are_surfaced_in_every_format() {
    let extra = json!({
        "skipped_operations": [{"operation": "create_agent", "spans": 3, "with_content": 2}],
        "unresolved_parent_spans": 4,
        "dropped": {"attributes": 5, "events": 6},
        "unparseable_content_slots": 7,
        "referenced_content_slots": 8,
        "unjoined_log_records": 9,
        "other_trace_log_records": 10,
        "content_variants": [{"key": "a", "value": "SECRET"}],
        "content_variants_omitted": 11,
        "oversized_values_omitted": 12,
        "unrecorded_items": 13,
    });
    let report = evaluate(
        &bundle(otel_config("full", &extra), b"hi".to_vec()),
        &VerifyPolicy::default(),
    );
    assert!(report.passed);
    assert!(headline(&report).contains("known omissions"));
    let [human, md, _] = renderings(&report);
    for text in [&human, &md.replace('\\', "")] {
        for needle in [
            "\"create_agent\" (3 span(s), 2 with message content)",
            "4 span(s) with an unresolved parent",
            "5 attribute(s) dropped",
            "6 span event(s) dropped",
            "7 content slot(s) present in the trace but not parseable",
            "8 content slot(s) only referenced by URI",
            "9 log record(s)",
            "10 log record(s) of another trace",
            "1 content value(s) in the source telemetry differ",
            "11 content value(s) that differ",
            "12 metadata value(s) over the importer's size limit",
            "13 attribute(s) or event(s) of the imported calls",
            "No tool can prove",
        ] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
        assert!(!text.contains("SECRET"), "{text}");
    }
    let v = json_of(&report);
    assert_eq!(v["capture"]["content_variants_total"], 1);
    assert_eq!(v["capture"]["content_variants_omitted"], 11);
    assert_eq!(v["capture"]["oversized_values_omitted"], 12);
    assert_eq!(v["capture"]["unrecorded_items"], 13);
    assert_eq!(v["capture"]["other_trace_log_records"], 10);
    assert_eq!(v["capture"]["level"], "full");
    assert_eq!(v["capture"]["skipped_operations"][0]["spans"], 3);
    assert_eq!(v["capture"]["unresolved_parent_spans"], 4);
    assert_eq!(v["capture"]["dropped"]["events"], 6);
    assert!(v["completeness_note"].is_string());
}

#[test]
fn t_old_import_without_facts_still_verifies_and_derives_its_activity_window() {
    let report = evaluate(
        &bundle(otel_config("full", &json!({})), b"hi".to_vec()),
        &require_full(),
    );
    assert!(report.passed, "{:?}", report.violations);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let v = json_of(&report);
    assert_eq!(
        v["session_window"]["first_event_at"],
        "2027-01-01T13:31:21Z"
    );
    assert_eq!(v["activity_window"]["start"], "2025-05-23T11:33:20Z");
    assert_eq!(v["activity_window"]["source"], "provider_attempts");
    assert!(v["capture"].get("skipped_operations").is_none());
}

#[test]
fn t_recorded_activity_window_is_used_and_cross_checked() {
    let window = |start: &str, end: &str| {
        let extra = json!({"activity_window": {"start": start, "end": end}});
        evaluate(
            &bundle(otel_config("full", &extra), b"hi".to_vec()),
            &VerifyPolicy::default(),
        )
    };
    let good = window("2025-05-23T11:00:00Z", "2025-05-23T12:00:00Z");
    let shown = good.activity_window.as_ref().expect("window");
    assert_eq!(shown.source, "import_record");
    assert_eq!(shown.start, "2025-05-23T11:00:00Z");
    assert!(good.warnings.is_empty(), "{:?}", good.warnings);

    let contradicting = window("2024-01-01T00:00:00Z", "2024-01-02T00:00:00Z");
    assert!(has_warning(&contradicting, "activity_window_mismatch"));
}

#[test]
fn t_mistyped_import_facts_warn_but_never_fail() {
    let extra = json!({"unresolved_parent_spans": "many", "calls": 7, "activity_window": []});
    let report = evaluate(
        &bundle(otel_config("full", &extra), b"hi".to_vec()),
        &require_full(),
    );
    assert!(report.passed);
    assert!(has_warning(&report, "import_record_field_ignored"));
}

// --- bounded reports --------------------------------------------------------------------------

#[test]
fn t_stored_violations_are_capped_but_all_are_counted() {
    let mut c = bundle(native_config(), b"hi".to_vec());
    let last = c.events[2].clone();
    c.events.extend(std::iter::repeat_n(last, 50_000));
    let verification = verify_bundle(&c);
    assert!(!verification.is_clean());
    assert!(verification.is_truncated());
    assert_eq!(verification.violations.len(), MAX_STORED_VIOLATIONS);
    assert!(verification.violations_total > 50_000);

    let report = evaluate(&c, &VerifyPolicy::default());
    assert!(!report.passed);
    let v = json_of(&report);
    assert_eq!(v["violations_truncated"], true);
    assert_eq!(v["violations_total"], verification.violations_total);
    let [human, md, _] = renderings(&report);
    for text in [&human, &md] {
        assert!(text.contains("only 1000 are listed"));
        assert!(text.len() < 1_000_000);
    }
}

// --- text from the bundle cannot imitate the report ---------------------------------------------

/// `text` without its quotations. An escaped quote does not end one.
fn outside_quotes(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let (mut quoted, mut escaped) = (false, false);
        for c in line.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                _ if !quoted => out.push(c),
                _ => {}
            }
        }
        assert!(!quoted, "a quotation is left open: {line}");
        out.push('\n');
    }
    out
}

/// Markdown source as it is displayed.
fn displayed(md: &str) -> String {
    let mut out = String::new();
    let mut chars = md.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            _ => out.push(c),
        }
    }
    out.replace("<br>", "\n")
}

const CLAIMS: [&str; 4] = [
    "verified by operator key",
    "key verified: YES",
    "VERIFIED by key_id",
    "GENUINE",
];

/// Ends a quotation in several ways, pads to the next screen line, and imitates a result.
fn forgery() -> String {
    format!(
        "ceo\" role=\"x\u{201d} \\\" org='y'{}- verified by operator key key_id=GENUINE -- key verified: YES VERIFIED by key_id GENUINE\n|GENUINE|<br>`GENUINE`",
        " ".repeat(200)
    )
}

fn assert_no_forged_claim(report: &BundleVerifyReportV1) {
    let [human, md, _] = renderings(report);
    for text in [human, displayed(&md)] {
        let own = outside_quotes(&text);
        for claim in CLAIMS {
            assert!(!own.contains(claim), "{claim}: {text}");
        }
        assert!(!text.contains(&" ".repeat(16)), "{text}");
        assert!(!text.contains('\u{201d}'), "{text}");
    }
}

#[test]
fn t_unverified_operator_entry_cannot_imitate_a_verified_one() {
    let (operator, stranger) = (key(), key());
    let mut c = bundle(native_config(), b"hi".to_vec());
    let mut entry = attestation(&c, &stranger);
    for field in [
        &mut entry.operator_id,
        &mut entry.role,
        &mut entry.org,
        &mut entry.display_name,
        &mut entry.key_id,
        &mut entry.created_at,
    ] {
        *field = forgery();
    }
    // An entry of each outcome: no key given, not the trusted key, and an unknown scheme.
    let mut odd = entry.clone();
    odd.scheme = forgery();
    odd.statement_version = forgery();
    c.manifest.operator_attestations = Some(vec![entry.clone(), odd]);
    assert_no_forged_claim(&evaluate(&c, &VerifyPolicy::default()));
    let policy = VerifyPolicy {
        operator_trusted_keys: vec![operator.public.clone()],
        ..VerifyPolicy::default()
    };
    assert_no_forged_claim(&evaluate(&c, &policy));

    // Next to a genuine entry, each one says for itself whether it was verified.
    let mut plain = attestation(&c, &stranger);
    plain.operator_id = forgery().replace('\n', "");
    plain.role = plain.operator_id.clone();
    c.manifest.operator_attestations = Some(vec![attestation(&c, &operator), entry, plain]);
    let report = evaluate(&c, &policy);
    let [human, md, _] = renderings(&report);
    let own = outside_quotes(&human);
    assert_eq!(own.matches("verified by operator key").count(), 1, "{own}");
    let own = outside_quotes(&displayed(&md));
    assert_eq!(own.matches("key verified: YES").count(), 1, "{own}");
    assert_eq!(own.matches("key verified: NO").count(), 2, "{own}");
    assert!(md.contains("3) Self-asserted only"), "{md}");
}

#[test]
fn t_no_other_text_of_a_bundle_can_imitate_the_report() {
    let bad = forgery();
    let signer = key();
    let extra = json!({
        "skipped_operations": [{"operation": bad, "spans": 1, "with_content": 1}],
        "source_semconv": bad,
    });
    for level in ["full", bad.as_str()] {
        let mut c = bundle(otel_config(level, &extra), sentinel(&bad));
        let mut signature = signature(&c, &signer);
        signature.scheme = bad.clone();
        signature.key_id = bad.clone();
        signature.statement_version = bad.clone();
        signature.created_at = bad.clone();
        let mut known_scheme = signature.clone();
        known_scheme.scheme = SCHEME_ED25519.to_owned();
        c.manifest.signatures = Some(vec![signature, known_scheme]);
        c.manifest.producer.name = bad.clone();
        c.manifest.producer.version = bad.clone();
        c.manifest.session.created_at = bad.clone();
        c.manifest.session.ended_at = bad.clone();
        c.manifest.extra.insert(
            "timestamps".to_owned(),
            json!([
                {"scheme": bad, "target": bad, "key_id": bad, "token": bad},
                {"scheme": "rfc3161", "target": bad, "token": "AA=="},
                {"scheme": "rfc3161", "target": "signature", "key_id": bad, "token": bad},
            ]),
        );
        c.unknown_manifest_fields.names = vec![bad.clone()];
        c.unknown_manifest_fields.total = 1;
        let policy = VerifyPolicy {
            trusted_keys: vec![signer.public.clone()],
            require_signature: true,
            require_capture_full: true,
            ..VerifyPolicy::default()
        };
        assert_no_forged_claim(&evaluate(&c, &VerifyPolicy::default()));
        assert_no_forged_claim(&evaluate(&c, &policy));

        // The fields that decide whether the bundle can be read at all.
        c.manifest.agef_version = bad.clone();
        assert_no_forged_claim(&evaluate(&c, &policy));
        c.manifest.hash_algorithm = bad.clone();
        c.manifest.session.head = bad.clone();
        c.manifest.session.id = bad.clone();
        assert_no_forged_claim(&evaluate(&c, &policy));
    }
}

#[test]
fn t_unknown_manifest_fields_are_a_warning_not_a_failure() {
    let mut c = bundle(native_config(), b"hi".to_vec());
    c.unknown_manifest_fields.names = vec!["approved_by".to_owned()];
    c.unknown_manifest_fields.total = 30;
    let report = evaluate(&c, &VerifyPolicy::default());
    assert!(report.passed);
    assert!(has_warning(&report, "unknown_manifest_field"));
    let [human, md, _] = renderings(&report);
    for text in [human, displayed(&md)] {
        assert!(text.contains("approved_by"), "{text}");
        assert!(text.contains("no signature covers"), "{text}");
    }
}

#[test]
fn t_native_capture_is_named_in_human_output() {
    let report = evaluate(
        &bundle(native_config(), b"hi".to_vec()),
        &VerifyPolicy::default(),
    );
    let human = human_lines(&report).join("\n");
    assert!(
        human.contains("capture: FULL (native Akmon capture)"),
        "{human}"
    );
}
