//! HTTP error text that is safe to store and to show to the model.

use std::error::Error as _;

/// Describes `error` with its causes but without the request URL, which may carry credentials.
pub(crate) fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn describe_omits_the_url() {
        let error = reqwest::Client::new()
            .get("http://127.0.0.1:1/mcp?api_key=SECRETKEY")
            .send()
            .await
            .expect_err("nothing listens on port 1");
        let text = describe(error);
        assert!(!text.contains("SECRETKEY"), "{text}");
        assert!(!text.contains("/mcp"), "{text}");
        assert!(text.contains("error sending request"), "{text}");
    }
}
