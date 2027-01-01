//! Keeps credentials out of provider errors.
//!
//! A gateway can repeat the request's credentials in its error reply, and errors are printed,
//! journaled and sealed into bundles that go to third parties. Every backend therefore passes its
//! errors through a [`SecretRedactor`]. Model output is never changed.

use std::sync::Arc;

use akmon_core::Secret;
use akmon_journal::{AttemptRecord, AttemptStatus, Hash, JournalError};
use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::prelude::BASE64_STANDARD;
use futures::StreamExt;
use tokio::sync::mpsc;

use crate::{AttemptObserver, CompletionStream, ModelError, StreamEvent};

const PLACEHOLDER: &str = "[REDACTED]";

/// Shorter values are not credentials; replacing them would only garble the message.
const MIN_SECRET_LEN: usize = 4;

/// Replaces a backend's configured credentials, and any bearer or basic credentials, in error text.
#[derive(Clone)]
pub(crate) struct SecretRedactor {
    /// Each credential in the spellings a reply may use, longest first.
    secrets: Arc<[Secret<String>]>,
}

impl SecretRedactor {
    /// A redactor for `secrets` and for the user name and password in `url`, which are sent as
    /// basic authentication.
    pub(crate) fn new<'a>(url: &str, secrets: impl IntoIterator<Item = &'a str>) -> Self {
        let mut spellings: Vec<String> = Vec::new();
        let from_url = url_credentials(url);
        let secrets = secrets.into_iter().map(str::to_owned);
        for secret in secrets.chain(from_url) {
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
        let out = redact_scheme(&out, "bearer", |_| true);
        redact_scheme(&out, "basic", is_basic_credential)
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

/// The secrets in the user part of `url`, as written, decoded, and as the `Authorization` header
/// carries them. A user name without a password is a token.
fn url_credentials(url: &str) -> Vec<String> {
    let Ok(url) = reqwest::Url::parse(url) else {
        return Vec::new();
    };
    if url.username().is_empty() && url.password().is_none() {
        return Vec::new();
    }
    let decoded = |s: &str| urlencoding::decode(s).map_or_else(|_| s.to_owned(), Into::into);
    let user = decoded(url.username());
    let secret = url.password().unwrap_or(url.username());
    let password = url.password().map(decoded).unwrap_or_default();
    vec![
        secret.to_owned(),
        decoded(secret),
        BASE64_STANDARD.encode(format!("{user}:{password}")),
    ]
}

/// Whether `token` is base64 of `user:password`, and not a word as in "basic authentication".
fn is_basic_credential(token: &str) -> bool {
    let config = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    // A token may be JSON- or URL-encoded, or cut off.
    let token = token.replace('\\', "");
    let token = urlencoding::decode(&token).unwrap_or_else(|_| token.as_str().into());
    let token = token.trim_end_matches(['=', '.']);
    let whole = &token[..token.len() - usize::from(token.len() % 4 == 1)];
    [&alphabet::STANDARD, &alphabet::URL_SAFE]
        .into_iter()
        .any(|alphabet| {
            GeneralPurpose::new(alphabet, config)
                .decode(whole)
                .is_ok_and(|bytes| bytes.contains(&b':'))
        })
}

/// Replaces the token of every `<scheme> <token>` that `is_secret` accepts, whoever it belongs to.
fn redact_scheme(text: &str, scheme: &str, is_secret: impl Fn(&str) -> bool) -> String {
    // Same byte offsets as `text`: only ASCII letters change.
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = lower[from..].find(scheme) {
        let start = from + found;
        let after_scheme = start + scheme.len();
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
        if token_start == after_scheme || token_len == 0 || !is_secret(&token[..token_len]) {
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
        let redactor = SecretRedactor::new("", ["ab/cd+ef", "", "x"]);
        assert_eq!(
            redactor.redact(r#"raw ab/cd+ef json ab\/cd+ef url ab%2Fcd%2Bef x"#),
            "raw [REDACTED] json [REDACTED] url [REDACTED] x"
        );
    }

    #[test]
    fn credentials_in_a_url_are_replaced_as_written_decoded_and_as_sent() {
        let redactor = SecretRedactor::new("http://bob:p%40ss%2Fw0rd@host/v1", []);
        assert_eq!(
            redactor.redact("Ym9iOnBAc3MvdzByZA== bob p@ss/w0rd p%40ss%2Fw0rd p%40ss/w0rd"),
            "[REDACTED] bob [REDACTED] [REDACTED] p%40ss/w0rd"
        );
        let token_only = SecretRedactor::new("https://sk%2Dtoken@host", []);
        assert_eq!(
            token_only.redact("sk-token c2stdG9rZW46"),
            "[REDACTED] [REDACTED]"
        );
    }

    #[test]
    fn basic_credentials_are_replaced_and_ordinary_words_are_kept() {
        let redactor = SecretRedactor::new("", []);
        assert_eq!(
            redactor.redact(
                r#"["Basic Ym9iOnBAc3MvdzByZA=="] basic Ym9iOnBAc3M\/dzByZA Basic%20Ym9iOnBAc3MvdzByZA%3D%3D"#
            ),
            r#"["Basic [REDACTED]"] basic [REDACTED] Basic%20[REDACTED]"#
        );
        // Cut off by the server, at every length that still holds part of the password.
        let token = "Ym9iOnBAc3MvdzByZA";
        for len in 7..token.len() {
            let text = format!("Basic {}", &token[..len]);
            assert_eq!(redactor.redact(&text), "Basic [REDACTED]", "{text}");
        }
        for untouched in [
            "Basic authentication required",
            "the basic plan does not include this model",
            "Basic",
        ] {
            assert_eq!(redactor.redact(untouched), untouched);
        }
    }

    #[test]
    fn bearer_tokens_are_replaced_whoever_they_belong_to() {
        let redactor = SecretRedactor::new("", []);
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
