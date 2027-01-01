//! `agef-verify --tsa-ca / --tsa-cert / --require-timestamp` on a bundle with an RFC 3161 token.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Command;

use akmon_bundle::manifest::{Manifest, Producer, SessionMetadata};
use akmon_bundle::{ManifestTimestamp, TimestampTarget, WriteBundleOptions, write_bundle};
use akmon_journal::{Event, EventKind, HashAlgorithm, digest_bytes};
use serde_json::Value;
use tempfile::tempdir;

#[path = "../../akmon-bundle/tests/support/tsa.rs"]
mod tsa;
use tsa::{Identity, Profile};

/// Writes an unsigned bundle with a head-statement token that does not carry its signer's
/// certificate.
fn write_stamped_bundle(path: &Path, signer: &Identity) {
    let algorithm = HashAlgorithm::Sha256;
    let object = b"object".to_vec();
    let hash = digest_bytes(algorithm, &object);
    let at = |seconds| time::OffsetDateTime::from_unix_timestamp(seconds).expect("time");
    let start = Event {
        parents: vec![],
        kind: EventKind::SessionStart {
            cwd_hash: hash.clone(),
            config_hash: hash.clone(),
        },
        emitted_at: at(1_700_000_000),
        sequence: 0,
    };
    let end = Event {
        parents: vec![start.content_hash(algorithm).expect("hash")],
        kind: EventKind::SessionEnd { summary_hash: None },
        emitted_at: at(1_700_000_001),
        sequence: 1,
    };
    let mut manifest = Manifest {
        agef_version: "0.1.3".to_owned(),
        producer: Producer {
            name: "akmon".to_owned(),
            version: "test".to_owned(),
        },
        session: SessionMetadata {
            id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            head: end.content_hash(algorithm).expect("hash").to_hex(),
            created_at: "2023-11-14T22:13:20Z".to_owned(),
            ended_at: "2023-11-14T22:13:21Z".to_owned(),
        },
        hash_algorithm: "sha256".to_owned(),
        object_count: 1,
        event_count: 2,
        signatures: None,
        operator_attestations: None,
        extra: BTreeMap::new(),
    };
    let target = TimestampTarget::HeadStatement;
    let statement = manifest.stamped_statement(&target).expect("statement");
    let mut builder = signer.token(statement.as_bytes());
    builder.certificates.clear();
    manifest
        .push_timestamp(&ManifestTimestamp::new(&target, &builder.build()))
        .expect("push");
    write_bundle(
        &mut std::fs::File::create(path).expect("create"),
        &manifest,
        &[start, end],
        &HashMap::from([(hash, object)]),
        &WriteBundleOptions::default(),
    )
    .expect("write");
}

/// RUSTSEC-2026-0650: nested `$serde_json::private::RawValue` objects escape the JSON depth limit, so
/// one manifest field could overflow the verifier's stack.
#[test]
fn t_deeply_nested_manifest_json_is_refused_not_a_crash() {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("b.akmon");
    // The key is found however it is spelled in JSON.
    for key in [
        "$serde_json::private::RawValue",
        "\\u0024serde_json::private::RawValue",
    ] {
        let mut nested = "1".to_owned();
        for _ in 0..150 {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            nested = format!(r#"{{"{key}":"{text}"}}"#);
        }
        write_raw_manifest(&path, format!(r#"{{"timestamps":{nested}}}"#).as_bytes());
        let out = Command::new(env!("CARGO_BIN_EXE_agef-verify"))
            .arg(&path)
            .output()
            .expect("run agef-verify");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("reserved JSON key"), "{text}");
    }
}

/// Writes an archive with this `manifest.json` and an empty `events.bin`.
fn write_raw_manifest(path: &Path, manifest: &[u8]) {
    let file = std::fs::File::create(path).expect("create");
    let mut archive = tar::Builder::new(zstd::Encoder::new(file, 1).expect("zstd"));
    for (name, bytes) in [("manifest.json", manifest), ("events.bin", &[])] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, name, bytes)
            .expect("append");
    }
    let encoder = archive.into_inner().expect("finish tar");
    encoder.finish().expect("finish zstd");
}

#[test]
fn t_timestamp_flags() {
    let dir = tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(name).display().to_string();
    let root = Identity::root("Test CA");
    let signer = root.issue("Test TSA", &Profile::tsa());
    write_stamped_bundle(Path::new(&path("b.akmon")), &signer);
    std::fs::write(path("ca.pem"), root.pem()).expect("write");
    std::fs::write(path("tsa.pem"), signer.pem()).expect("write");
    std::fs::write(path("junk.pem"), "junk").expect("write");

    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_agef-verify"))
            .arg(path("b.akmon"))
            .args(["--format", "json"])
            .args(args)
            .output()
            .expect("run agef-verify");
        let json: Value = serde_json::from_slice(&out.stdout).expect("json");
        (out.status.code(), json)
    };
    let (ca, tsa, junk) = (path("ca.pem"), path("tsa.pem"), path("junk.pem"));

    let (code, report) = run(&["--tsa-ca", &ca, "--tsa-cert", &tsa, "--require-timestamp"]);
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["timestamp_verified"], true);
    assert_eq!(report["integrity_ok"], true);

    let (code, report) = run(&["--tsa-ca", &ca]);
    assert_eq!(code, Some(0));
    assert_eq!(report["timestamps"][0]["outcome"], "untrusted_no_anchor");
    assert_eq!(run(&["--tsa-ca", &ca, "--require-timestamp"]).0, Some(1));
    // --tsa-cert alone never makes a signer trusted.
    assert_eq!(run(&["--tsa-cert", &tsa, "--require-timestamp"]).0, Some(1));

    let (code, error) = run(&["--tsa-ca", &junk]);
    assert_eq!(code, Some(3));
    assert_eq!(error["category"], "tsa_certificate_error");
}
