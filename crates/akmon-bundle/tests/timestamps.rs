//! Timestamps inside bundles: what counts, what fails a run, and what the reports say.

use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;

use akmon_bundle::manifest::{Manifest, ManifestSignature, Producer, SessionMetadata};
use akmon_bundle::report::{BundleVerifyReportV1, VerifyPolicy, evaluate_bundle};
use akmon_bundle::{
    BundleContents, MAX_TIMESTAMPS, MAX_TOKEN_BYTES, ManifestTimestamp, ReadBundleOptions,
    SCHEME_ED25519, SIG_STATEMENT_VERSION, TimestampTarget, WriteBundleOptions, generate_pkcs8,
    human_lines, key_id, markdown, public_key_from_pkcs8, read_bundle, sign_statement,
    signing_statement, write_bundle,
};
use akmon_journal::{Event, EventKind, HashAlgorithm, digest_bytes};
use serde_json::{Value, json};

#[path = "support/tsa.rs"]
mod tsa;
use tsa::{Identity, Profile};

const ALGO: HashAlgorithm = HashAlgorithm::Sha256;

/// A valid bundle whose config object holds `seed`, so different seeds give different heads.
fn bundle(seed: &str) -> BundleContents {
    let (cwd, config) = (b"cwd".to_vec(), seed.as_bytes().to_vec());
    let (cwd_hash, config_hash) = (digest_bytes(ALGO, &cwd), digest_bytes(ALGO, &config));
    let at = |seconds| time::OffsetDateTime::from_unix_timestamp(seconds).expect("time");
    let start = Event {
        parents: vec![],
        kind: EventKind::SessionStart {
            cwd_hash: cwd_hash.clone(),
            config_hash: config_hash.clone(),
        },
        emitted_at: at(1_767_225_600), // 2026-01-01
        sequence: 0,
    };
    let end = Event {
        parents: vec![start.content_hash(ALGO).expect("hash")],
        kind: EventKind::SessionEnd { summary_hash: None },
        emitted_at: at(1_767_225_601),
        sequence: 1,
    };
    BundleContents {
        unknown_manifest_fields: Default::default(),
        manifest: Manifest {
            agef_version: "0.1.3".to_owned(),
            producer: Producer {
                name: "akmon".to_owned(),
                version: "test".to_owned(),
            },
            session: SessionMetadata {
                id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                head: end.content_hash(ALGO).expect("hash").to_hex(),
                created_at: "2026-01-01T00:00:00Z".to_owned(),
                ended_at: "2026-01-01T00:00:01Z".to_owned(),
            },
            hash_algorithm: "sha256".to_owned(),
            object_count: 2,
            event_count: 2,
            signatures: None,
            operator_attestations: None,
            extra: BTreeMap::new(),
        },
        events: vec![start, end],
        objects: HashMap::from([(cwd_hash, cwd), (config_hash, config)]),
    }
}

/// Signs the head with a new key; returns the public key.
fn sign(contents: &mut BundleContents) -> Vec<u8> {
    let pkcs8 = generate_pkcs8().expect("key");
    let public = public_key_from_pkcs8(&pkcs8).expect("public key");
    let m = &contents.manifest;
    let statement = signing_statement(
        &m.agef_version,
        &m.hash_algorithm,
        &m.session.id,
        &m.session.head,
    );
    let entry = ManifestSignature {
        scheme: SCHEME_ED25519.to_owned(),
        key_id: key_id(&public),
        statement_version: SIG_STATEMENT_VERSION.to_owned(),
        signature: hex::encode(sign_statement(statement.as_bytes(), &pkcs8).expect("sign")),
        created_at: "2026-01-01T00:00:02Z".to_owned(),
    };
    contents
        .manifest
        .signatures
        .get_or_insert_default()
        .push(entry);
    public
}

struct Setup {
    contents: BundleContents,
    root: Identity,
    signer: Identity,
    policy: VerifyPolicy,
    target: TimestampTarget,
}

/// A signed bundle, a TSA, and a policy that trusts both.
fn setup() -> Setup {
    let mut contents = bundle("config");
    let public = sign(&mut contents);
    let root = Identity::root("Test CA");
    let signer = root.issue("Test TSA", &Profile::tsa());
    let mut policy = VerifyPolicy {
        trusted_keys: vec![public.clone()],
        require_signature: true,
        require_timestamp: true,
        ..VerifyPolicy::default()
    };
    policy
        .tsa_trust
        .add_anchors(root.pem().as_bytes())
        .expect("anchor");
    Setup {
        contents,
        root,
        signer,
        policy,
        target: TimestampTarget::Signature {
            key_id: key_id(&public),
        },
    }
}

impl Setup {
    fn stamp(&mut self, target: &TimestampTarget, gen_time: &str) {
        let statement = self
            .contents
            .manifest
            .stamped_statement(target)
            .expect("statement");
        let mut builder = self.signer.token(statement.as_bytes());
        builder.gen_time = gen_time.to_owned();
        self.contents
            .manifest
            .push_timestamp(&ManifestTimestamp::new(target, &builder.build()))
            .expect("push");
    }

    fn stamped() -> Self {
        let mut setup = setup();
        let target = setup.target.clone();
        setup.stamp(&target, "20260102030405.25Z");
        setup
    }

    fn report(&self) -> BundleVerifyReportV1 {
        report(&self.contents, &self.policy)
    }

    fn set_entries(&mut self, entries: Value) {
        self.contents
            .manifest
            .extra
            .insert("timestamps".to_owned(), entries);
    }
}

/// Writes and re-reads the bundle, then evaluates it, as both binaries do.
fn report(contents: &BundleContents, policy: &VerifyPolicy) -> BundleVerifyReportV1 {
    let mut bytes = Cursor::new(Vec::new());
    write_bundle(
        &mut bytes,
        &contents.manifest,
        &contents.events,
        &contents.objects,
        &WriteBundleOptions::default(),
    )
    .expect("write");
    let reread = read_bundle(
        &mut Cursor::new(bytes.into_inner()),
        &ReadBundleOptions::default(),
    )
    .expect("read");
    assert_eq!(reread.manifest, contents.manifest);
    evaluate_bundle("b.akmon".to_owned(), &reread, policy)
}

fn categories(report: &BundleVerifyReportV1) -> Vec<&str> {
    report
        .violations
        .iter()
        .map(|v| v.category.as_str())
        .collect()
}

fn all_text(report: &BundleVerifyReportV1) -> String {
    format!("{}\n{}", human_lines(report).join("\n"), markdown(report))
}

#[test]
fn t_a_trusted_timestamp_is_reported_with_its_limits() {
    let report = Setup::stamped().report();
    assert!(report.passed, "{:?}", report.violations);
    assert!(report.timestamp_verified && report.signature_verified);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let json = serde_json::to_value(&report).expect("json");
    let entry = &json["timestamps"][0];
    assert_eq!(entry["outcome"], "verified");
    assert_eq!(entry["accepted"], true);
    assert_eq!(entry["gen_time"], "2026-01-02T03:04:05.25Z");
    assert_eq!(entry["revocation"], "not_checked");
    assert!(entry.get("claimed_gen_time").is_none());
    for text in [human_lines(&report).join("\n"), markdown(&report)] {
        assert!(
            text.contains("existed no later than 2026-01-02T03:04:05.25Z"),
            "{text}"
        );
        assert!(text.contains("revocation not checked"), "{text}");
        assert!(
            text.contains("according to the TSA at the supplied CA"),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("qualified"), "{text}");
    }
}

#[test]
fn t_bundles_without_timestamps_report_none_and_serialize_unchanged() {
    let contents = bundle("config");
    let json = serde_json::to_value(&contents.manifest).expect("json");
    assert!(json.get("timestamps").is_none());
    let report = report(&contents, &VerifyPolicy::default());
    assert!(report.passed && report.timestamps.is_empty() && !report.timestamp_verified);
    assert!(all_text(&report).contains("no trusted external timestamp"));
}

#[test]
fn t_without_a_trusted_ca_no_time_is_established() {
    let mut setup = Setup::stamped();
    setup.policy.tsa_trust = Default::default();
    setup.policy.require_timestamp = false;
    let report = setup.report();
    assert!(report.passed && !report.timestamp_verified);
    assert_eq!(report.timestamps[0].outcome, "untrusted_no_anchor");
    assert!(report.timestamps[0].gen_time.is_none());
    let text = all_text(&report);
    assert!(!text.contains("existed no later than"), "{text}");
    assert!(text.contains("establishes no time"), "{text}");

    setup.policy.require_timestamp = true;
    let report = setup.report();
    assert!(!report.passed && report.integrity_ok);
    assert_eq!(categories(&report), ["timestamp_requirement_unmet"]);
    assert!(report.violations[0].message.contains("--tsa-ca"));
}

#[test]
fn t_a_stripped_timestamp_fails_only_when_required() {
    let mut setup = setup();
    let report = setup.report();
    assert_eq!(categories(&report), ["timestamp_requirement_unmet"]);
    setup.policy.require_timestamp = false;
    assert!(setup.report().passed);
}

#[test]
fn t_another_tsa_is_not_a_failure_unless_a_timestamp_is_required() {
    let mut setup = Setup::stamped();
    setup.policy.tsa_trust = Default::default();
    let other = Identity::root("Other CA");
    setup
        .policy
        .tsa_trust
        .add_anchors(&other.certificate)
        .expect("anchor");
    assert_eq!(categories(&setup.report()), ["timestamp_requirement_unmet"]);
    setup.policy.require_timestamp = false;
    assert!(setup.report().passed);
}

#[test]
fn t_a_token_moved_from_another_bundle_or_signature_is_invalid() {
    let donor = Setup::stamped();
    let entry = donor.contents.manifest.extra["timestamps"][0].clone();

    // Another session, same TSA.
    let mut other = setup();
    other.signer = donor.signer;
    other.policy.tsa_trust = donor.policy.tsa_trust.clone();
    other.policy.require_timestamp = false;
    let mut moved = entry.clone();
    let TimestampTarget::Signature { key_id: own } = &other.target else {
        panic!("signature target");
    };
    moved["key_id"] = json!(own);
    other.set_entries(json!([moved]));
    let report = other.report();
    assert!(!report.passed && report.integrity_ok && !report.timestamp_verified);
    assert_eq!(categories(&report), ["timestamp_invalid"]);

    // The same session, signed again with another key.
    let mut resigned = donor.contents;
    resigned.manifest.signatures = None;
    let public = sign(&mut resigned);
    let mut policy = other.policy;
    policy.trusted_keys = vec![public.clone()];
    let mut relabelled = entry;
    relabelled["key_id"] = json!(key_id(&public));
    resigned
        .manifest
        .extra
        .insert("timestamps".to_owned(), json!([relabelled]));
    assert_eq!(
        categories(&self::report(&resigned, &policy)),
        ["timestamp_invalid"]
    );
}

#[test]
fn t_a_signature_timestamp_counts_only_with_that_signature() {
    let mut setup = Setup::stamped();
    setup.policy.trusted_keys.clear();
    setup.policy.require_signature = false;
    let report = setup.report();
    assert_eq!(report.timestamps[0].outcome, "verified");
    assert!(!report.timestamps[0].accepted && !report.timestamp_verified);
    assert_eq!(categories(&report), ["timestamp_requirement_unmet"]);
    assert!(!all_text(&report).contains("existed no later than"));

    // A second, verified signature does not lend itself to the stamped one.
    let public = sign(&mut setup.contents);
    setup.policy.trusted_keys = vec![public];
    let report = setup.report();
    assert!(report.signature_verified && !report.timestamp_verified);

    // Once the stamped signature is gone, the token covers nothing in the bundle.
    setup
        .contents
        .manifest
        .signatures
        .as_mut()
        .expect("signatures")
        .remove(0);
    assert!(categories(&setup.report()).contains(&"timestamp_invalid"));
}

#[test]
fn t_a_head_timestamp_needs_no_signature_but_needs_integrity() {
    let mut setup = setup();
    setup.contents.manifest.signatures = None;
    setup.policy.require_signature = false;
    setup.stamp(&TimestampTarget::HeadStatement, "20260102000000Z");
    let report = setup.report();
    assert!(report.passed && report.timestamp_verified);
    assert!(all_text(&report).contains("session head: existed no later than"));

    setup.contents.events.pop();
    setup.contents.manifest.event_count = 1;
    let report = setup.report();
    assert!(!report.integrity_ok && !report.timestamp_verified);
    assert!(!all_text(&report).contains("existed no later than"));
}

#[test]
fn t_implausible_times_are_warnings() {
    let mut setup = setup();
    let target = setup.target.clone();
    setup.stamp(&target, "20251231235900Z");
    setup.stamp(&target, "20480101000000Z");
    let report = setup.report();
    assert!(report.passed);
    let warnings: Vec<&str> = report
        .warnings
        .iter()
        .map(|w| w.category.as_str())
        .collect();
    assert_eq!(
        warnings,
        ["timestamp_before_last_event", "timestamp_in_future"]
    );
}

#[test]
fn t_damaged_entries_never_hide_the_bundle_or_a_good_entry() {
    let mut setup = Setup::stamped();
    let good = setup.contents.manifest.extra["timestamps"][0].clone();
    let with = |field: &str, value: Value| {
        let mut entry = good.clone();
        entry[field] = value;
        entry
    };
    let oversized = "A".repeat((MAX_TOKEN_BYTES / 3 + 2) * 4);
    setup.set_entries(json!([
        null,
        {"scheme": "rfc3161"},
        ["rfc3161", good["target"], good["key_id"], good["token"]],
        with("token", json!(7)),
        with("token", json!("not base64!")),
        with("token", json!("AAAA")),
        with("token", json!(oversized)),
        with("key_id", Value::Null),
        with("target", json!("head-statement")),
        with("target", json!("else\u{1b}[2J")),
        with("scheme", json!("roughtime")),
        good.clone(),
    ]));
    let report = setup.report();
    assert!(report.passed && report.timestamp_verified);
    let outcomes: Vec<&str> = report
        .timestamps
        .iter()
        .map(|t| t.outcome.as_str())
        .collect();
    assert_eq!(outcomes[..9], ["malformed"; 9]);
    assert_eq!(outcomes[9..], ["unsupported", "unsupported", "verified"]);
    assert!(!all_text(&report).contains('\u{1b}'));

    setup.set_entries(json!("nonsense"));
    setup.policy.require_timestamp = false;
    let report = setup.report();
    assert!(report.passed);
    assert_eq!(report.timestamps[0].outcome, "malformed");
}

#[test]
fn t_entries_beyond_the_limit_are_refused_and_not_checked() {
    let mut setup = Setup::stamped();
    let good = setup.contents.manifest.extra["timestamps"][0].clone();
    let mut entries = vec![json!(null); MAX_TIMESTAMPS];
    entries.push(good.clone());
    setup.set_entries(json!(entries));
    let report = setup.report();
    assert!(!report.timestamp_verified);
    assert_eq!(report.timestamps.len(), MAX_TIMESTAMPS + 1);
    assert!(all_text(&report).contains("were not checked"));
    let entry: ManifestTimestamp = serde_json::from_value(good).expect("entry");
    assert!(setup.contents.manifest.push_timestamp(&entry).is_err());
}

#[test]
fn t_the_stamped_statement_is_fixed_and_cannot_be_injected_into() {
    let setup = setup();
    let manifest = &setup.contents.manifest;
    let signature = &manifest.signatures.as_ref().expect("signatures")[0];
    assert_eq!(
        manifest
            .stamped_statement(&setup.target)
            .expect("statement"),
        format!(
            "AGEF-TIMESTAMP-v1\nagef_version:0.1.3\nhash_algorithm:sha256\n\
             session_id:550e8400-e29b-41d4-a716-446655440000\nhead:{}\nkey_id:{}\nsignature:{}\n",
            manifest.session.head, signature.key_id, signature.signature
        )
    );
    let mut ambiguous = manifest.clone();
    let signatures = ambiguous.signatures.as_mut().expect("signatures");
    signatures.push(signatures[0].clone());
    assert!(ambiguous.stamped_statement(&setup.target).is_some());
    ambiguous.signatures.as_mut().expect("signatures")[1].signature = "00".repeat(64);
    assert!(ambiguous.stamped_statement(&setup.target).is_none());

    let mut injected = manifest.clone();
    let bad = "ab\nsignature:cd".to_owned();
    injected.signatures.as_mut().expect("signatures")[0].key_id = bad.clone();
    let target = TimestampTarget::Signature { key_id: bad };
    assert!(injected.stamped_statement(&target).is_none());
    let _ = &setup.root;
}
