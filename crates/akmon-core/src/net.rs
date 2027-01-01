//! URL handling shared by policy and by everything that records a URL.
//!
//! Policy must judge the host the HTTP client will actually connect to, so hosts are extracted with
//! the same `url` parser the client uses. Records (journal, audit, error messages) must not carry
//! credentials, so URLs are redacted here before they are stored or printed.

use std::net::Ipv6Addr;

use url::{Host, Url};

/// Why a URL cannot be reduced to a policy host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyHostError {
    /// The URL does not parse, or has no host.
    Invalid,
    /// The URL embeds a username or password.
    Credentials,
}

/// The host of `url` as a policy subject: lowercase, without a trailing dot, IPv6 without brackets,
/// and IPv4-mapped IPv6 as the IPv4 address it denotes.
pub(crate) fn policy_host(url: &str) -> Result<String, PolicyHostError> {
    let parsed = Url::parse(url).map_err(|_| PolicyHostError::Invalid)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PolicyHostError::Credentials);
    }
    let host = match parsed.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => ipv6_subject(v6),
        None => return Err(PolicyHostError::Invalid),
    };
    if host.is_empty() {
        return Err(PolicyHostError::Invalid);
    }
    Ok(host)
}

fn ipv6_subject(v6: Ipv6Addr) -> String {
    v6.to_ipv4_mapped()
        .map_or_else(|| v6.to_string(), |v4| v4.to_string())
}

/// Brings a configured domain glob into the form [`policy_host`] produces: lowercase, no trailing
/// dot, no IPv6 brackets, and punycode for internationalized names.
pub(crate) fn normalize_domain_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|p| p.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return ipv6_subject(v6);
    }
    let trimmed = trimmed.trim_end_matches('.');
    if !trimmed.is_ascii()
        && let Ok(Host::Domain(ascii)) = Host::parse(trimmed)
    {
        return ascii;
    }
    trimmed.to_lowercase()
}

/// Removes everything from `url` that commonly carries a credential: userinfo, query and fragment.
///
/// Removed parts are marked so a reader can tell the URL was shortened. Text that does not parse as
/// a URL is redacted conservatively rather than returned unchanged. The path is kept; use
/// [`url_origin`] when the path may hold a token.
#[must_use]
pub fn redact_url(url: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return redact_unparsed(url);
    };
    if parsed.cannot_be_a_base() {
        return format!("{}:[redacted]", parsed.scheme());
    }
    let had_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    if had_userinfo
        && (parsed.set_password(None).is_err() || parsed.set_username("redacted").is_err())
    {
        return redact_unparsed(url);
    }
    if parsed.query().is_some() {
        parsed.set_query(Some("redacted"));
    }
    parsed.set_fragment(None);
    parsed.to_string()
}

fn redact_unparsed(url: &str) -> String {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    let (head, tail) = url.split_at(end);
    let head = match head.rfind('@') {
        Some(at) => {
            let start = head.find("://").map_or(0, |i| i + 3).min(at);
            format!("{}redacted{}", &head[..start], &head[at..])
        }
        None => head.to_string(),
    };
    if tail.starts_with('?') {
        format!("{head}?redacted")
    } else {
        head
    }
}

/// `scheme://host[:port]/` of `url`, or `None` when it has no host.
///
/// Enough for domain policy and for telling servers apart, without the path, query or userinfo.
#[must_use]
pub fn url_origin(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    let host = parsed.host_str().filter(|h| !h.is_empty())?;
    Some(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}/", parsed.scheme()),
        None => format!("{}://{host}/", parsed.scheme()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_removes_query_userinfo_and_fragment() {
        assert_eq!(
            redact_url("https://user:pw@h.example:8443/mcp?api_key=SECRET#frag"),
            "https://redacted@h.example:8443/mcp?redacted"
        );
        assert_eq!(redact_url("http://h.example/a/b"), "http://h.example/a/b");
    }

    #[test]
    fn redact_url_is_conservative_for_unparsable_text() {
        for url in [
            "h.example/mcp?api_key=SECRET",
            "http://u:SECRET@/x",
            "http://u:SECRET@bad host/?k=SECRET",
            "data:SECRET",
            "/x?SECRET",
        ] {
            assert!(!redact_url(url).contains("SECRET"), "{url}");
        }
    }

    #[test]
    fn url_origin_keeps_only_scheme_host_and_port() {
        assert_eq!(
            url_origin("http://u:p@127.0.0.1:9/s/TOKEN/mcp?k=v").as_deref(),
            Some("http://127.0.0.1:9/")
        );
        assert_eq!(
            url_origin("https://h.example").as_deref(),
            Some("https://h.example/")
        );
        assert_eq!(url_origin("nope"), None);
    }

    #[test]
    fn domain_patterns_normalize_like_hosts() {
        assert_eq!(normalize_domain_pattern("*.Example.COM."), "*.example.com");
        assert_eq!(normalize_domain_pattern("[::1]"), "::1");
        assert_eq!(
            normalize_domain_pattern("*.bücher.example"),
            "*.xn--bcher-kva.example"
        );
        assert_eq!(
            policy_host("http://a.bücher.example/").as_deref(),
            Ok("a.xn--bcher-kva.example")
        );
    }
}
