//! The timestamp half of `akmon bundle prove-openssl`: each stored token, the exact bytes it covers,
//! and the `openssl ts -verify` command that checks it.

use std::path::Path;

use akmon_bundle::{
    Manifest, ManifestTimestamp, TimestampTarget, TsaTrust, check_new_token, token_carries_signer,
    token_gen_time,
};
use serde::{Deserialize, Serialize};

use crate::bundle_cmd::bundle_export_output_display;
use crate::bundle_prove::{ProofFile, command_path};
use crate::otel_cmd::shell_quote;

/// What the user has to supply and know for the printed commands.
pub(crate) const TIMESTAMP_COMMAND_NOTE: &str = "replace tsa-ca.pem with the TSA's CA certificate, obtained from the TSA and not from this bundle; \
-partial_chain lets that certificate be one that another CA signed; \
-attime is the time the token claims, so that the check still works after the TSA certificate \
expires; openssl does not check revocation here";

/// Added for a token that does not carry its signer certificate; openssl cannot check it otherwise.
pub(crate) const TSA_CERTIFICATE_NOTE: &str = "replace tsa-cert.pem with the certificate that signed the token, \
obtained from the TSA: the token does not carry it. Akmon and agef-verify take it as --tsa-cert";

/// One stored timestamp laid out for openssl, not yet written.
pub(crate) struct PlannedTimestamp {
    /// The stamped bytes and the DER token, in that order.
    pub(crate) files: [ProofFile; 2],
    pub(crate) openssl_command: String,
    pub(crate) needs_tsa_certificate: bool,
    target: String,
    key_id: Option<String>,
}

/// The timestamp block of the `prove-openssl` JSON report.
#[derive(Debug, Serialize, Deserialize)]
pub struct TimestampProveFields {
    /// `signature` or `head-statement`.
    pub(crate) target: String,
    /// The key_id of the stamped signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key_id: Option<String>,
    /// Path of the exact bytes the token covers.
    pub(crate) statement_path: String,
    /// Path of the DER token.
    pub(crate) token_path: String,
    /// The command that checks it, once `tsa-ca.pem` is supplied.
    pub(crate) openssl_command: String,
    /// `true` when the token does not carry its signer certificate, so that the command also needs
    /// `tsa-cert.pem` from the TSA. Omitted otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) needs_tsa_certificate: bool,
}

impl PlannedTimestamp {
    /// The JSON view, with displayable paths.
    pub(crate) fn fields(&self) -> TimestampProveFields {
        TimestampProveFields {
            target: self.target.clone(),
            key_id: self.key_id.clone(),
            statement_path: bundle_export_output_display(&self.files[0].path),
            token_path: bundle_export_output_display(&self.files[1].path),
            openssl_command: self.openssl_command.clone(),
            needs_tsa_certificate: self.needs_tsa_certificate,
        }
    }
}

/// File names for the timestamp at 1-based `position`: stamped bytes, token.
pub(crate) fn timestamp_file_names(position: usize) -> [String; 2] {
    [
        format!("timestamp_{position}_statement.bin"),
        format!("timestamp_{position}_token.der"),
    ]
}

/// Lays out every stored timestamp that covers this bundle. Returns the reasons for the others.
/// Whether a TSA can be trusted is left to openssl and the CA the user gives it.
pub(crate) fn plan_timestamps(
    manifest: &Manifest,
    out_dir: &Path,
) -> (Vec<PlannedTimestamp>, Vec<String>) {
    let (mut planned, mut skipped) = (Vec::new(), Vec::new());
    let entries = match manifest.timestamp_entries() {
        Ok(entries) => entries,
        Err(why) => return (planned, vec![why]),
    };
    for (index, value) in entries
        .iter()
        .enumerate()
        .take(akmon_bundle::MAX_TIMESTAMPS)
    {
        let position = index + 1;
        match plan_one(manifest, value, out_dir, position) {
            Ok(proof) => planned.push(proof),
            Err(why) => skipped.push(format!("timestamp {position}: {why}")),
        }
    }
    (planned, skipped)
}

fn plan_one(
    manifest: &Manifest,
    value: &serde_json::Value,
    out_dir: &Path,
    position: usize,
) -> Result<PlannedTimestamp, String> {
    let entry = ManifestTimestamp::from_value(value)?;
    let (target, token) = entry.decode().map_err(|err| err.to_string())?;
    let statement = manifest
        .stamped_statement(&target)
        .ok_or("the signature it names is not in the bundle")?;
    check_new_token(&token, statement.as_bytes(), &TsaTrust::default())
        .map_err(|err| err.to_string())?;
    let at = token_gen_time(&token)
        .map_err(|err| err.to_string())?
        .unix_timestamp();
    let needs_tsa_certificate = !token_carries_signer(&token).map_err(|err| err.to_string())?;
    let untrusted = if needs_tsa_certificate {
        " -untrusted tsa-cert.pem"
    } else {
        ""
    };
    let [statement_name, token_name] = timestamp_file_names(position);
    let openssl_command = format!(
        "openssl ts -verify -data {} -in {} -token_in -CAfile tsa-ca.pem{untrusted} -partial_chain -attime {at}",
        shell_quote(&command_path(out_dir, &statement_name)),
        shell_quote(&command_path(out_dir, &token_name)),
    );
    Ok(PlannedTimestamp {
        files: [
            ProofFile {
                path: out_dir.join(statement_name),
                bytes: statement.into_bytes(),
            },
            ProofFile {
                path: out_dir.join(token_name),
                bytes: token,
            },
        ],
        openssl_command,
        needs_tsa_certificate,
        target: entry.target,
        key_id: match target {
            TimestampTarget::HeadStatement => None,
            TimestampTarget::Signature { key_id } => Some(key_id),
        },
    })
}
