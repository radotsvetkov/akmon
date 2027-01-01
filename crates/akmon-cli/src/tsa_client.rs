//! The one place where Akmon talks to a time-stamping authority (TSA).
//!
//! Nothing here runs unless the user gave `--tsa-url`, and there is no default URL. The request
//! holds a SHA-256 hash, a random nonce, and `certReq`; no header identifies the user or the
//! session. Redirects are not followed, and the answer is bounded in size and time.

use std::time::Duration;

use akmon_bundle::{
    MAX_TOKEN_BYTES, TimestampRequest, TsaTrust, check_new_token, token_from_response,
};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, StatusCode, Url, redirect};

use crate::bundle_cmd::BundleStepError;

/// Exit code for every failure to get a usable token from a TSA.
pub(crate) const TSA_FAILURE_EXIT: u8 = 4;

/// Time allowed for the whole exchange.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Largest answer read: a token plus room for the status around it.
const MAX_RESPONSE_BYTES: usize = MAX_TOKEN_BYTES + 4096;

/// Checks `--tsa-url` without contacting it.
pub(crate) fn parse_tsa_url(url: &str) -> Result<Url, BundleStepError> {
    let usage = |why: String| ("invalid_tsa_url", format!("--tsa-url: {why}"), 2);
    let parsed = Url::parse(url).map_err(|err| usage(err.to_string()))?;
    if matches!(parsed.scheme(), "http" | "https") {
        Ok(parsed)
    } else {
        Err(usage("only http and https URLs are supported".to_owned()))
    }
}

/// Asks the TSA at `url` to stamp `statement` and returns the DER token. The token answers this very
/// request and covers `statement`; whether the TSA can be trusted is for the caller to decide.
pub(crate) fn request_token(
    url: &Url,
    statement: &[u8],
    trust: &TsaTrust,
) -> Result<Vec<u8>, BundleStepError> {
    let fail = |why: String| {
        let host = url.host_str().unwrap_or("?");
        (
            "tsa_request_failed",
            format!("no timestamp from the TSA at {host}: {why}"),
            TSA_FAILURE_EXIT,
        )
    };
    let request = TimestampRequest::new(statement).map_err(fail)?;
    // The bundle commands are synchronous but run inside the CLI's async runtime, which must not be
    // blocked on or nested. A thread with its own small runtime avoids both.
    let answer = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| err.to_string())?
                    .block_on(exchange(url.clone(), request.der().to_vec()))
            })
            .join()
            .unwrap_or_else(|_| Err("the request ended unexpectedly".to_owned()))
    })
    .map_err(fail)?;
    let token = token_from_response(&answer).map_err(|err| fail(err.to_string()))?;
    request
        .check_nonce(token)
        .and_then(|()| check_new_token(token, statement, trust))
        .map_err(|err| fail(err.to_string()))?;
    Ok(token.to_vec())
}

/// Sends one request and reads a bounded answer.
async fn exchange(url: Url, query: Vec<u8>) -> Result<Vec<u8>, String> {
    // Error texts leave out the URL, which may hold credentials.
    let text = |err: reqwest::Error| {
        let timed_out = err.is_timeout();
        let err = err.without_url();
        let mut text = if timed_out {
            format!("no complete answer within {} s", TIMEOUT.as_secs())
        } else {
            err.to_string()
        };
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            text.push_str(&format!(": {cause}"));
            source = cause.source();
        }
        text
    };
    let client = Client::builder()
        .redirect(redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()
        .map_err(text)?;
    let mut response = client
        .post(url)
        .header(CONTENT_TYPE, "application/timestamp-query")
        .header(ACCEPT, "application/timestamp-reply")
        .body(query)
        .send()
        .await
        .map_err(text)?;
    let status = response.status();
    if status.is_redirection() {
        return Err(format!(
            "it answered with a redirect ({status}), which is not followed"
        ));
    }
    if status != StatusCode::OK {
        return Err(format!("it answered with HTTP status {status}"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(text)? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(format!(
                "its answer is larger than {MAX_RESPONSE_BYTES} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_only_http_urls_are_accepted() {
        assert!(parse_tsa_url("http://tsa.example/tsr").is_ok());
        assert!(parse_tsa_url("https://tsa.example").is_ok());
        for bad in ["tsa.example", "file:///etc/passwd", "ftp://tsa.example", ""] {
            assert_eq!(parse_tsa_url(bad).expect_err(bad).2, 2);
        }
    }
}
