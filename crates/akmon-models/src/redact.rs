//! Keeps credentials out of provider errors.
//!
//! A gateway can repeat the request's credentials in its error reply, and errors are printed,
//! journaled and sealed into bundles that go to third parties. Every backend therefore passes its
//! errors through a [`SecretRedactor`]. Model output is never changed.

use std::sync::Arc;

use akmon_core::Secret;
use akmon_journal::{AttemptRecord, AttemptStatus, Hash, JournalError};
use futures::StreamExt;
use tokio::sync::mpsc;

use crate::{AttemptObserver, CompletionStream, ModelError, StreamEvent};

const PLACEHOLDER: &str = "[REDACTED]";

/// Shorter values are not credentials; replacing them would only garble the message.
const MIN_SECRET_LEN: usize = 4;

/// Replaces a backend's configured credentials, and any bearer token, in error text.
#[derive(Clone)]
pub(crate) struct SecretRedactor {
    /// Each credential in the spellings a reply may use, longest first.
    secrets: Arc<[Secret<String>]>,
}

impl SecretRedactor {
    pub(crate) fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> Self {
        let mut spellings: Vec<String> = Vec::new();
        for secret in secrets {
            let secret = secret.trim();
            if secret.len() < MIN_SECRET_LEN {
                continue;
            }
            let json = serde_json::Value::from(secret).to_string();
            let json = json.trim_matches('"').to_owned();
            for spelling in [
                secret.to_owned(),
                json.replace('/', "\\/"),
                json,
                urlencoding::encode(secret).into_owned(),
            ] {
                if !spellings.contains(&spelling) {
                    spellings.push(spelling);
                }
            }
        }
        spellings.sort_by_key(|s| std::cmp::Reverse(s.len()));
        Self {
            secrets: spellings.into_iter().map(Secret::new).collect(),
        }
    }

    /// Call this on a reply body before it is shortened: a credential that is cut in half would no
    /// longer be found.
    pub(crate) fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for secret in self.secrets.iter() {
            out = out.replace(secret.expose_secret().as_str(), PLACEHOLDER);
        }
        redact_bearer_tokens(&out)
    }

    fn redact_error(&self, error: ModelError) -> ModelError {
        match error {
            ModelError::BackendUnavailable { message } => ModelError::BackendUnavailable {
                message: self.redact(&message),
            },
            ModelError::StreamInterrupted { message } => ModelError::StreamInterrupted {
                message: self.redact(&message),
            },
            other @ (ModelError::FirstTokenTimeout
            | ModelError::RateLimited { .. }
            | ModelError::AuthError
            | ModelError::ContextWindowExceeded
            | ModelError::ModelNotFound { .. }) => other,
        }
    }

    /// The completion stream of `rx`, with credentials removed from its errors.
    pub(crate) fn stream(
        &self,
        rx: mpsc::Receiver<Result<StreamEvent, ModelError>>,
    ) -> CompletionStream {
        let redactor = self.clone();
        Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx).map(move |item| match item {
                Ok(StreamEvent::Error { error }) => Ok(StreamEvent::Error {
                    error: redactor.redact_error(error),
                }),
                Ok(event) => Ok(event),
                Err(error) => Err(redactor.redact_error(error)),
            }),
        )
    }

    /// An observer that removes credentials from attempt errors before `inner` records them.
    pub(crate) fn observer(&self, inner: Arc<dyn AttemptObserver>) -> Arc<dyn AttemptObserver> {
        Arc::new(RedactingObserver {
            redactor: self.clone(),
            inner,
        })
    }
}

struct RedactingObserver {
    redactor: SecretRedactor,
    inner: Arc<dyn AttemptObserver>,
}

impl AttemptObserver for RedactingObserver {
    fn record_attempt(&self, mut attempt: AttemptRecord) {
        attempt.error_message = attempt.error_message.map(|m| self.redactor.redact(&m));
        if let AttemptStatus::Other(detail) = attempt.status {
            attempt.status = AttemptStatus::Other(self.redactor.redact(&detail));
        }
        self.inner.record_attempt(attempt);
    }

    fn put_object(&self, bytes: &[u8]) -> Result<Hash, JournalError> {
        self.inner.put_object(bytes)
    }
}

/// Replaces the token of every `Bearer <token>`, whoever it belongs to.
fn redact_bearer_tokens(text: &str) -> String {
    const SCHEME: &str = "bearer";
    // Same byte offsets as `text`: only ASCII letters change.
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = lower[from..].find(SCHEME) {
        let start = from + found;
        let after_scheme = start + SCHEME.len();
        from = after_scheme;
        if lower[..start].ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let rest = &text[after_scheme..];
        let token = rest.trim_start_matches("%20").trim_start();
        let token_start = text.len() - token.len();
        let token_len = token
            .find(|c: char| !(c.is_ascii_alphanumeric() || "-._~+/=%\\".contains(c)))
            .unwrap_or(token.len());
        // The backslash is there for `\/`; one that escapes a closing quote is not part of it.
        let token_len = token[..token_len].trim_end_matches('\\').len();
        if token_start == after_scheme || token_len == 0 {
            continue;
        }
        out.push_str(&text[copied..token_start]);
        out.push_str(PLACEHOLDER);
        copied = token_start + token_len;
        from = copied;
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_secrets_are_replaced_in_every_spelling() {
        let redactor = SecretRedactor::new(["ab/cd+ef", "", "x"]);
        assert_eq!(
            redactor.redact(r#"raw ab/cd+ef json ab\/cd+ef url ab%2Fcd%2Bef x"#),
            "raw [REDACTED] json [REDACTED] url [REDACTED] x"
        );
    }

    #[test]
    fn bearer_tokens_are_replaced_whoever_they_belong_to() {
        let redactor = SecretRedactor::new([]);
        assert_eq!(
            redactor.redact(
                r#"é {"m":"bad key Bearer sk-1.2_3~+/= ","h":"authorization: bearer  abc"} \"BEARER xyz\" Bearer%20tok"#
            ),
            r#"é {"m":"bad key Bearer [REDACTED] ","h":"authorization: bearer  [REDACTED]"} \"BEARER [REDACTED]\" Bearer%20[REDACTED]"#
        );
        for untouched in [
            "forbearer token",
            "Bearer",
            "Bearer [REDACTED]",
            "bearers x",
        ] {
            assert_eq!(redactor.redact(untouched), untouched);
        }
    }
}
