//! Opening the key and bundle files a user names, with messages that say what to do when the wrong
//! file was given. Shared by every command that signs or reads a bundle.

use std::io::ErrorKind;
use std::path::Path;

use akmon_bundle::{parse_public_key_hex, public_key_from_pkcs8};

use crate::bundle_cmd::BundleStepError;
use crate::otel_cmd::shell_quote;

/// A private key file and the public key derived from it.
pub(crate) struct SigningKey {
    /// The PKCS#8 bytes as read from the file.
    pub(crate) pkcs8: Vec<u8>,
    /// The raw 32-byte Ed25519 public key.
    pub(crate) public_key: Vec<u8>,
}

/// Reads the PKCS#8 v2 Ed25519 private key given with `flag` (unreadable: exit 3, wrong: exit 2).
pub(crate) fn load_signing_key(path: &Path, flag: &str) -> Result<SigningKey, BundleStepError> {
    let shown = path.display();
    let pkcs8 = std::fs::read(path).map_err(|err| {
        let hint = if err.kind() == ErrorKind::NotFound {
            format!(
                "; to create a key: akmon bundle keygen --out {}",
                shell_quote(&shown.to_string())
            )
        } else {
            String::new()
        };
        (
            "io_error",
            format!("cannot read {flag} {shown}: {err}{hint}"),
            3,
        )
    })?;
    match public_key_from_pkcs8(&pkcs8) {
        Ok(public_key) => Ok(SigningKey { pkcs8, public_key }),
        Err(_) if is_public_key(&pkcs8) => Err((
            "invalid_key",
            format!(
                "{flag} {shown}: this is a public key; {flag} takes the private key file that `akmon bundle keygen --out` writes"
            ),
            2,
        )),
        Err(err) => Err((
            "invalid_key",
            format!(
                "{flag} {shown}: {err}; {flag} takes the private key file that `akmon bundle keygen --out` writes"
            ),
            2,
        )),
    }
}

/// Whether `bytes` are a public key file: 64 hex characters as Akmon writes it, or PEM.
fn is_public_key(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        parse_public_key_hex(text).is_ok() || text.starts_with("-----BEGIN PUBLIC KEY-----")
    })
}

/// Opens the bundle file at `path`; a session id given instead of a file is pointed elsewhere.
pub(crate) fn open_bundle(path: &Path) -> Result<std::fs::File, BundleStepError> {
    std::fs::File::open(path).map_err(|err| {
        let session = path.to_str().and_then(|p| uuid::Uuid::parse_str(p).ok());
        let hint = match session {
            Some(id) if err.kind() == ErrorKind::NotFound => format!(
                "; this is a session id, not a file; to check a recorded session: akmon verify {id}; to write its bundle: akmon bundle export {id}"
            ),
            _ => String::new(),
        };
        (
            "io_error",
            format!("cannot open bundle {}: {err}{hint}", path.display()),
            3,
        )
    })
}
