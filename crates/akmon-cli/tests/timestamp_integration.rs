//! `akmon bundle timestamp`, `akmon seal --tsa-url`, and the timestamp half of `prove-openssl`,
//! against a local test TSA. No test contacts a public service.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use akmon_bundle::{
    ReadBundleOptions, TimestampTarget, WriteBundleOptions, generate_pkcs8, key_id,
    public_key_from_pkcs8, read_bundle, write_bundle,
};
use serde_json::Value;
use tempfile::{TempDir, tempdir};
use uuid::Uuid;

#[allow(dead_code)]
mod common;
#[path = "../../akmon-bundle/tests/support/tsa.rs"]
mod tsa;
use common::{akmon_bin_path, create_clean_session};
use tsa::{Identity, Profile};

fn s(path: &Path) -> String {
    path.display().to_string()
}

fn akmon(args: &[&str]) -> Output {
    Command::new(akmon_bin_path())
        .args(args)
        // A proxy configured on the machine must not see test traffic.
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .output()
        .expect("run akmon")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn ok(out: &Output) {
    assert_eq!(out.status.code(), Some(0), "{}", stderr(out));
}

/// A test directory with a journal session, a signer key, and a TSA whose CA is in `ca.pem`.
struct Fixture {
    dir: TempDir,
    session: String,
    root: Identity,
    signer: Identity,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempdir().expect("tempdir");
        let session = Uuid::new_v4();
        drop(create_clean_session(&dir.path().join("journal"), session));
        let root = Identity::root("Test CA");
        let signer = root.issue("Test TSA", &Profile::tsa());
        let fixture = Self {
            dir,
            session: session.to_string(),
            root,
            signer,
        };
        fixture.key("signer");
        std::fs::write(fixture.path("ca.pem"), fixture.root.pem()).expect("write CA");
        std::fs::write(
            fixture.path("other-ca.pem"),
            Identity::root("Other CA").pem(),
        )
        .expect("write CA");
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn arg(&self, name: &str) -> String {
        s(&self.path(name))
    }

    /// Creates `<name>.pk8` and `<name>.pub`; returns the key id.
    fn key(&self, name: &str) -> String {
        let pkcs8 = generate_pkcs8().expect("key");
        let public = public_key_from_pkcs8(&pkcs8).expect("public key");
        std::fs::write(self.path(&format!("{name}.pk8")), pkcs8).expect("write key");
        std::fs::write(self.path(&format!("{name}.pub")), hex::encode(&public)).expect("write");
        key_id(&public)
    }

    fn seal(&self, extra: &[&str]) -> Output {
        let (key, output, journal) = (
            self.arg("signer.pk8"),
            self.arg("b.akmon"),
            self.arg("journal"),
        );
        let mut args = vec![
            "seal",
            &self.session,
            "--key",
            &key,
            "--output",
            &output,
            "--journal",
            &journal,
        ];
        args.extend(extra);
        akmon(&args)
    }

    fn sealed() -> Self {
        let fixture = Self::new();
        ok(&fixture.seal(&[]));
        fixture
    }

    fn timestamp(&self, extra: &[&str]) -> Output {
        let bundle = self.arg("b.akmon");
        let mut args = vec!["bundle", "timestamp", &bundle];
        args.extend(extra);
        akmon(&args)
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.path("b.akmon")).expect("read bundle")
    }

    /// `bundle verify --format json` with the signer key, the given CA, and a required timestamp.
    fn verify(&self, ca: &str) -> (Option<i32>, Value) {
        let out = akmon(&[
            "bundle",
            "verify",
            &self.arg("b.akmon"),
            "--verify-key",
            &self.arg("signer.pub"),
            "--require-signature",
            "--tsa-ca",
            &self.arg(ca),
            "--require-timestamp",
            "--format",
            "json",
        ]);
        let json = serde_json::from_slice(&out.stdout).expect("json report");
        (out.status.code(), json)
    }

    /// The bytes a timestamp over `target` must cover.
    fn statement(&self, target: &TimestampTarget) -> Vec<u8> {
        let mut file = std::fs::File::open(self.path("b.akmon")).expect("open");
        let contents = read_bundle(&mut file, &ReadBundleOptions::default()).expect("read");
        contents
            .manifest
            .stamped_statement(target)
            .expect("statement")
            .into_bytes()
    }

    fn signature_statement(&self) -> Vec<u8> {
        let hex_key = std::fs::read_to_string(self.path("signer.pub")).expect("read");
        let key_id = key_id(&hex::decode(hex_key.trim()).expect("hex"));
        self.statement(&TimestampTarget::Signature { key_id })
    }
}

/// Head (request line and headers) and body of each request a [`Server`] saw.
type Requests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// An HTTP server on a free local port that answers every request with `answer(body)` and records
/// the requests. It lives until the test process ends.
struct Server {
    url: String,
    seen: Requests,
}

fn serve(answer: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/tsr", listener.local_addr().expect("address"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let (mut head, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
                head.push_str(&line);
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let reply = answer(&body);
            record.lock().expect("lock").push((head, body));
            let _ = stream.write_all(&reply);
        }
    });
    Server { url, seen }
}

fn http(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// Serves real answers: a token over the requested imprint is only possible when the statement is
/// known, so the caller passes a function that returns it.
fn honest_tsa(signer: Identity, statement: impl Fn() -> Vec<u8> + Send + 'static) -> Server {
    serve(move |query| {
        let mut builder = signer.token(&statement());
        builder.nonce = Some(tsa::request_nonce(query));
        http("200 OK", "", &tsa::response(&builder.build()))
    })
}

fn openssl() -> Option<String> {
    let bin = std::env::var("AKMON_OPENSSL").unwrap_or_else(|_| "openssl".to_owned());
    let out = Command::new(&bin).arg("version").output().ok()?;
    let version = String::from_utf8_lossy(&out.stdout).into_owned();
    let supported = ["OpenSSL 3", "OpenSSL 4"]
        .iter()
        .any(|v| version.starts_with(v));
    if !supported {
        eprintln!("SKIP: needs OpenSSL 3 or later, found {version:?}");
    }
    supported.then_some(bin)
}

#[test]
fn t_tsa_url_stores_a_verified_token_and_sends_only_the_hash() {
    let mut fixture = Fixture::sealed();
    let statement = fixture.signature_statement();
    let stamped = statement.clone();
    let signer = std::mem::replace(&mut fixture.signer, Identity::root("unused"));
    let server = honest_tsa(signer, move || stamped.clone());
    let ca = fixture.arg("ca.pem");
    let out = fixture.timestamp(&["--tsa-url", &server.url, "--tsa-ca", &ca]);
    ok(&out);
    let text = stderr(&out);
    assert!(
        text.contains("existed no later than 2026-06-01T12:00:00Z"),
        "{text}"
    );
    assert!(text.contains("revocation not checked"), "{text}");

    let (code, report) = fixture.verify("ca.pem");
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["timestamp_verified"], true);
    assert_eq!(report["signature_verified"], true);
    let (code, report) = fixture.verify("other-ca.pem");
    assert_eq!(code, Some(1));
    assert_eq!(report["timestamps"][0]["outcome"], "untrusted_no_anchor");

    let seen = server.seen.lock().expect("lock");
    let [(head, body)] = seen.as_slice() else {
        panic!("one request expected");
    };
    let digest = ring::digest::digest(&ring::digest::SHA256, &statement);
    assert_eq!(tsa::request_imprint(body), digest.as_ref());
    assert_eq!(body.len(), 2 + 3 + 51 + 10 + 3, "nothing else is sent");
    let head = head.to_ascii_lowercase();
    assert!(
        head.contains("content-type: application/timestamp-query"),
        "{head}"
    );
    assert!(!head.contains("user-agent"), "{head}");
    assert!(!head.contains(&fixture.session), "{head}");
}

#[test]
fn t_a_failing_tsa_leaves_the_bundle_unchanged() {
    let fixture = Fixture::sealed();
    let before = fixture.bytes();
    let statement = fixture.signature_statement();
    let signer = || fixture.root.issue("Test TSA", &Profile::tsa());

    let (wrong_nonce, stamped) = (signer(), statement.clone());
    let wrong_nonce = serve(move |_| {
        let mut builder = wrong_nonce.token(&stamped);
        builder.nonce = Some(vec![1, 2, 3]);
        http("200 OK", "", &tsa::response(&builder.build()))
    });
    let wrong_imprint = honest_tsa(signer(), || b"other data".to_vec());
    let bare_error = serve(|_| http("500 Internal Server Error", "", b"no"));
    let html = serve(|_| http("200 OK", "", b"<html>busy</html>"));
    let refusal = serve(|_| http("200 OK", "", &[0x30, 5, 0x30, 3, 2, 1, 2]));
    let huge = serve(|_| http("200 OK", "", &vec![0x30; 4 << 20]));
    let redirect_target = honest_tsa(signer(), move || statement.clone());
    let location = format!("Location: {}\r\n", redirect_target.url);
    let redirect = serve(move |_| http("307 Temporary Redirect", &location, b""));
    let unused = TcpListener::bind("127.0.0.1:0").expect("bind");
    let closed = format!("http://{}/", unused.local_addr().expect("address"));
    drop(unused);

    for (url, needle) in [
        (&wrong_nonce.url, "nonce"),
        (&wrong_imprint.url, "other data"),
        (&bare_error.url, "500"),
        (&html.url, "not a well-formed"),
        (&refusal.url, "refused the request"),
        (&huge.url, "larger than"),
        (&redirect.url, "redirect"),
        (&closed, "no timestamp from the TSA"),
    ] {
        let out = fixture.timestamp(&["--tsa-url", url]);
        assert_eq!(out.status.code(), Some(4), "{needle}: {}", stderr(&out));
        assert!(stderr(&out).contains(needle), "{needle}: {}", stderr(&out));
        assert_eq!(fixture.bytes(), before, "{needle}");
    }
    assert!(redirect_target.seen.lock().expect("lock").is_empty());
    let out = fixture.timestamp(&["--tsa-url", "file:///etc/hosts"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn t_token_files_are_accepted_as_response_or_bare_token() {
    for wrap in [true, false] {
        let fixture = Fixture::sealed();
        let token = fixture.signer.token(&fixture.signature_statement()).build();
        let file = if wrap { tsa::response(&token) } else { token };
        std::fs::write(fixture.path("t.tsr"), file).expect("write");
        let before = fixture.bytes();
        let token = fixture.arg("t.tsr");

        let wrong =
            fixture.timestamp(&["--token", &token, "--tsa-ca", &fixture.arg("other-ca.pem")]);
        assert_eq!(wrong.status.code(), Some(1));
        assert_eq!(fixture.bytes(), before);
        // The token covers the signature, not the head statement.
        let wrong = fixture.timestamp(&["--token", &token, "--target", "head-statement"]);
        assert_eq!(wrong.status.code(), Some(1));
        assert!(stderr(&wrong).contains("other data"), "{}", stderr(&wrong));
        assert_eq!(fixture.bytes(), before);

        let out = fixture.timestamp(&["--token", &token, "--format", "json"]);
        ok(&out);
        let json: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(json["tsa_verified"], false);
        assert_eq!(json["timestamp_count"], 1);
        assert_eq!(fixture.verify("ca.pem").0, Some(0));
    }
}

#[test]
fn t_query_out_writes_a_request_and_nothing_else() {
    let fixture = Fixture::sealed();
    let before = fixture.bytes();
    let query = fixture.arg("q.tsq");
    ok(&fixture.timestamp(&["--query-out", &query]));
    assert_eq!(fixture.bytes(), before);
    let request = std::fs::read(&query).expect("read");
    let statement = fixture.signature_statement();
    let digest = ring::digest::digest(&ring::digest::SHA256, &statement);
    assert_eq!(tsa::request_imprint(&request), digest.as_ref());
    let again = fixture.timestamp(&["--query-out", &query]);
    assert_eq!(again.status.code(), Some(2));
    assert_eq!(std::fs::read(&query).expect("read"), request);
    for bad in [&[][..], &["--query-out", "x", "--token", "y"]] {
        assert_eq!(fixture.timestamp(bad).status.code(), Some(2));
    }
}

#[test]
fn t_several_signers_need_key_id_and_unsigned_bundles_need_the_head_target() {
    let fixture = Fixture::sealed();
    let second = fixture.key("second");
    let bundle = fixture.arg("b.akmon");
    let sign = |key: &str| {
        ok(&akmon(&[
            "bundle",
            "sign",
            &bundle,
            "--key",
            &fixture.arg(key),
        ]))
    };
    sign("second.pk8");
    let query = fixture.arg("q.tsq");
    let out = fixture.timestamp(&["--query-out", &query]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains(&second), "{}", stderr(&out));
    let out = fixture.timestamp(&["--query-out", &query, "--key-id", "ab"]);
    assert_eq!(out.status.code(), Some(2));
    ok(&fixture.timestamp(&["--query-out", &query, "--key-id", &second]));

    std::fs::remove_file(&bundle).expect("remove");
    let journal = fixture.arg("journal");
    ok(&akmon(&[
        "bundle",
        "export",
        &fixture.session,
        "--journal",
        &journal,
        "--output",
        &bundle,
    ]));
    let out = fixture.timestamp(&["--query-out", &fixture.arg("q2.tsq")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("unsigned"), "{}", stderr(&out));
}

/// Signing writes the current `agef_version` into an unsigned bundle. Once a timestamp covers the
/// version, it must stay.
#[test]
fn t_signing_a_timestamped_bundle_keeps_its_version_and_timestamp() {
    let fixture = Fixture::new();
    let bundle = fixture.path("b.akmon");
    ok(&akmon(&[
        "bundle",
        "export",
        &fixture.session,
        "--journal",
        &fixture.arg("journal"),
        "--output",
        &s(&bundle),
    ]));
    let read = || {
        let mut file = std::fs::File::open(&bundle).expect("open");
        read_bundle(&mut file, &ReadBundleOptions::default()).expect("read")
    };
    let mut contents = read();
    contents.manifest.agef_version = "0.1.1".to_owned();
    let mut file = std::fs::File::create(&bundle).expect("create");
    write_bundle(
        &mut file,
        &contents.manifest,
        &contents.events,
        &contents.objects,
        &WriteBundleOptions::default(),
    )
    .expect("write");

    let statement = fixture.statement(&TimestampTarget::HeadStatement);
    std::fs::write(
        fixture.path("t.der"),
        fixture.signer.token(&statement).build(),
    )
    .expect("write");
    ok(&fixture.timestamp(&[
        "--token",
        &fixture.arg("t.der"),
        "--target",
        "head-statement",
        "--tsa-ca",
        &fixture.arg("ca.pem"),
    ]));
    ok(&akmon(&[
        "bundle",
        "sign",
        &s(&bundle),
        "--key",
        &fixture.arg("signer.pk8"),
    ]));
    assert_eq!(read().manifest.agef_version, "0.1.1");
    assert_eq!(fixture.verify("ca.pem").0, Some(0));
}

#[test]
fn t_seal_adds_a_timestamp_and_its_proof_files() {
    let mut fixture = Fixture::new();
    // The statement is only known once seal has signed; Ed25519 is deterministic, so sealing the
    // same session with the same key beforehand gives the same bytes.
    ok(&fixture.seal(&[]));
    let statement = fixture.signature_statement();
    let signer = std::mem::replace(&mut fixture.signer, Identity::root("unused"));
    let server = honest_tsa(signer, move || statement.clone());
    let (ca, proof) = (fixture.arg("ca.pem"), fixture.arg("proof"));
    let out = fixture.seal(&[
        "--force",
        "--tsa-url",
        &server.url,
        "--tsa-ca",
        &ca,
        "--proof-dir",
        &proof,
        "--format",
        "json",
    ]);
    ok(&out);
    let json: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(json["timestamp_gen_time"], "2026-06-01T12:00:00Z");
    assert_eq!(json["timestamp_tsa_verified"], true);
    let command = json["verify_command"].as_str().expect("command");
    assert!(command.ends_with("--require-timestamp"), "{command}");
    assert_eq!(fixture.verify("ca.pem").0, Some(0));
    for name in ["timestamp_1_statement.bin", "timestamp_1_token.der"] {
        assert!(Path::new(&proof).join(name).is_file(), "{name}");
    }
    let blocked = fixture.seal(&["--tsa-url", &server.url, "--proof-dir", &proof]);
    assert_eq!(
        blocked.status.code(),
        Some(2),
        "no overwrite without --force"
    );
}

#[test]
fn t_a_failing_tsa_does_not_cost_the_seal() {
    for format in ["human", "json"] {
        let fixture = Fixture::new();
        let server = serve(|_| http("503 Service Unavailable", "", b""));
        let out = fixture.seal(&["--tsa-url", &server.url, "--format", format]);
        assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
        if format == "json" {
            let json: Value = serde_json::from_slice(&out.stdout).expect("json");
            let why = json["timestamp_error"].as_str().expect("error");
            assert!(why.contains("503"), "{why}");
        } else {
            assert!(stderr(&out).contains("NO TIMESTAMP"), "{}", stderr(&out));
        }
        ok(&akmon(&[
            "bundle",
            "verify",
            &fixture.arg("b.akmon"),
            "--verify-key",
            &fixture.arg("b.akmon.pub"),
            "--require-signature",
        ]));
    }
    // A token that the given CA does not vouch for is a failure too, not a silent downgrade.
    let fixture = Fixture::sealed();
    let statement = fixture.signature_statement();
    let signer = Identity::root("Rogue CA").issue("Rogue TSA", &Profile::tsa());
    let server = honest_tsa(signer, move || statement.clone());
    let ca = fixture.arg("ca.pem");
    let out = fixture.seal(&["--force", "--tsa-url", &server.url, "--tsa-ca", &ca]);
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    let (_, report) = fixture.verify("ca.pem");
    assert_eq!(report["timestamps"], serde_json::json!([]));
    assert_eq!(report["signature_verified"], true);
}

#[test]
fn t_prove_openssl_exports_timestamps_only_when_there_are_any() {
    let mut fixture = Fixture::sealed();
    // Like the CAs of public TSAs, this one is itself signed by another CA, which the user lacks.
    let ca = fixture.root.issue("Cross-signed CA", &Profile::ca());
    fixture.signer = ca.issue("Test TSA", &Profile::tsa());
    std::fs::write(fixture.path("ca.pem"), ca.pem()).expect("write CA");
    let prove = || {
        let out = akmon(&[
            "bundle",
            "prove-openssl",
            &fixture.arg("b.akmon"),
            "--verify-key",
            &fixture.arg("signer.pub"),
            "--out-dir",
            &fixture.arg("proof"),
            "--format",
            "json",
        ]);
        ok(&out);
        serde_json::from_slice::<Value>(&out.stdout).expect("json")
    };
    assert!(prove().get("timestamps").is_none());
    assert_eq!(
        std::fs::read_dir(fixture.path("proof"))
            .expect("dir")
            .count(),
        3
    );

    let statement = fixture.signature_statement();
    let token = fixture.signer.token(&statement).build();
    std::fs::write(fixture.path("t.der"), &token).expect("write");
    ok(&fixture.timestamp(&["--token", &fixture.arg("t.der")]));
    let report = prove();
    let exported = &report["timestamps"][0];
    let read = |field: &str| std::fs::read(exported[field].as_str().expect("path")).expect("read");
    assert_eq!(read("statement_path"), statement);
    assert_eq!(read("token_path"), token);
    let command = exported["openssl_command"].as_str().expect("command");
    assert!(
        command.ends_with("-partial_chain -attime 1780315200"),
        "{command}"
    );

    // The printed command works as printed, with the CA saved as tsa-ca.pem.
    let Some(bin) = openssl() else { return };
    std::fs::copy(fixture.path("ca.pem"), fixture.path("tsa-ca.pem")).expect("copy");
    let run = |command: &str| {
        Command::new("/bin/sh")
            .args(["-c", &command.replacen("openssl", &format!("'{bin}'"), 1)])
            .current_dir(fixture.dir.path())
            .output()
            .expect("run openssl")
    };
    let out = run(command);
    assert!(out.status.success(), "{}", stderr(&out));
    std::fs::copy(fixture.path("other-ca.pem"), fixture.path("tsa-ca.pem")).expect("copy");
    assert!(!run(command).status.success());
}

/// A token need not carry its signer certificate. The printed command must then ask for it.
#[test]
fn t_prove_openssl_asks_for_a_certificate_that_the_token_lacks() {
    let fixture = Fixture::sealed();
    let statement = fixture.signature_statement();
    let mut builder = fixture.signer.token(&statement);
    builder.certificates.clear();
    std::fs::write(fixture.path("t.der"), builder.build()).expect("write");
    ok(&fixture.timestamp(&["--token", &fixture.arg("t.der")]));
    let prove = |format: &str| {
        let out = akmon(&[
            "bundle",
            "prove-openssl",
            &fixture.arg("b.akmon"),
            "--verify-key",
            &fixture.arg("signer.pub"),
            "--out-dir",
            &fixture.arg("proof"),
            "--format",
            format,
        ]);
        ok(&out);
        out
    };
    let report: Value = serde_json::from_slice(&prove("json").stdout).expect("json");
    let exported = &report["timestamps"][0];
    assert_eq!(exported["needs_tsa_certificate"], true);
    let command = exported["openssl_command"].as_str().expect("command");
    assert!(command.contains(" -untrusted tsa-cert.pem "), "{command}");
    let text = stderr(&prove("human"));
    assert!(
        text.contains("the token does not carry it") && text.contains("--tsa-cert"),
        "{text}"
    );

    let Some(bin) = openssl() else { return };
    std::fs::copy(fixture.path("ca.pem"), fixture.path("tsa-ca.pem")).expect("copy");
    std::fs::write(fixture.path("tsa-cert.pem"), fixture.signer.pem()).expect("write");
    let out = Command::new("/bin/sh")
        .args(["-c", &command.replacen("openssl", &format!("'{bin}'"), 1)])
        .current_dir(fixture.dir.path())
        .output()
        .expect("run openssl");
    assert!(out.status.success(), "{}", stderr(&out));
}

/// Stamping has no public key, so it must not let a damaged signature look checked.
#[test]
fn t_stamping_a_signature_says_that_the_signature_was_not_checked() {
    let fixture = Fixture::sealed();
    let path = fixture.path("b.akmon");
    let mut file = std::fs::File::open(&path).expect("open");
    let mut contents = read_bundle(&mut file, &ReadBundleOptions::default()).expect("read");
    let signatures = contents.manifest.signatures.as_mut().expect("signatures");
    signatures[0].signature = "00".repeat(64);
    write_bundle(
        &mut std::fs::File::create(&path).expect("create"),
        &contents.manifest,
        &contents.events,
        &contents.objects,
        &WriteBundleOptions::default(),
    )
    .expect("write");
    let stamp = |target: &str, statement: &[u8], format: &str| {
        std::fs::write(
            fixture.path("t.der"),
            fixture.signer.token(statement).build(),
        )
        .expect("write");
        let out = fixture.timestamp(&[
            "--token",
            &fixture.arg("t.der"),
            "--tsa-ca",
            &fixture.arg("ca.pem"),
            "--target",
            target,
            "--format",
            format,
        ]);
        ok(&out);
        out
    };
    let statement = fixture.signature_statement();
    let text = stderr(&stamp("signature", &statement, "human"));
    assert!(
        text.contains("the signature itself was not checked here"),
        "{text}"
    );
    let json = |out: Output| serde_json::from_slice::<Value>(&out.stdout).expect("json");
    let report = json(stamp("signature", &statement, "json"));
    assert_eq!(report["signature_checked"], false);
    let head = fixture.statement(&TimestampTarget::HeadStatement);
    let report = json(stamp("head-statement", &head, "json"));
    assert!(report.get("signature_checked").is_none(), "{report:#}");
}

/// End to end with tokens made by OpenSSL instead of the test TSA.
#[test]
fn t_tokens_from_a_local_openssl_tsa_verify() {
    let Some(bin) = openssl() else { return };
    let fixture = Fixture::sealed();
    std::fs::write(
        fixture.path("tsa.cnf"),
        "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = Local OpenSSL TSA\n\
         [ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign\n\
         [leaf]\nbasicConstraints = CA:FALSE\nkeyUsage = critical, digitalSignature\n\
         extendedKeyUsage = critical, timeStamping\n\
         [tsa]\ndefault_tsa = t\n[t]\nserial = serial\ncrypto_device = builtin\n\
         signer_digest = sha256\ndefault_policy = 1.2.3.4\ndigests = sha256\n\
         ess_cert_id_alg = sha256\n",
    )
    .expect("write");
    let run = |args: &str| {
        let out = Command::new(&bin)
            .args(args.split(' '))
            .current_dir(fixture.dir.path())
            .output()
            .expect("run openssl");
        assert!(out.status.success(), "{args}: {}", stderr(&out));
    };
    std::fs::write(fixture.path("serial"), "01\n").expect("write");
    run(
        "req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out osslca.pem -days 2 -subj /CN=CA -config tsa.cnf -extensions ca",
    );
    run("req -new -newkey rsa:2048 -nodes -keyout tsa.key -out tsa.csr -config tsa.cnf");
    run(
        "x509 -req -in tsa.csr -CA osslca.pem -CAkey ca.key -set_serial 2 -days 2 -extfile tsa.cnf -extensions leaf -out tsa.pem",
    );
    ok(&fixture.timestamp(&["--query-out", &fixture.arg("q.tsq")]));
    run(
        "ts -reply -config tsa.cnf -section t -queryfile q.tsq -signer tsa.pem -inkey tsa.key -out r.tsr",
    );
    ok(&fixture.timestamp(&[
        "--token",
        &fixture.arg("r.tsr"),
        "--tsa-ca",
        &fixture.arg("osslca.pem"),
    ]));
    let (code, report) = fixture.verify("osslca.pem");
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["warnings"], serde_json::json!([]), "{report:#}");
}
