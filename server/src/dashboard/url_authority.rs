use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy)]
pub struct AuthorityPolicy {
    pub max_len: usize,
    pub origin_only: bool,
    pub allow_http_loopback: bool,
    pub case_insensitive_localhost: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAuthority {
    pub https: bool,
    /// Unbracketed IPv6 literal, IPv4 literal, or DNS hostname.
    pub host: String,
    /// Explicit decimal port (1..=65535) or default (443 for HTTPS, 80 for HTTP).
    pub port: u16,
    /// Lowercased `host[:port]` authority (IPv6 bracketed) preserving explicit port if present.
    pub authority_lower: String,
    /// RFC 9110 §7.2 `Host` header (IPv6 bracketed even on default port; `:port` iff non-default).
    pub host_header: String,
    /// Request target path/query (`/` for empty path, `/?...` for query-only, empty if `origin_only`).
    pub path_and_query: String,
}

fn valid_decimal_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match port.parse::<u16>() {
        Ok(p @ 1..=65535) => Some(p),
        _ => None,
    }
}

fn is_valid_hostname_or_ipv4(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    // Reject malformed numeric-only aliases (e.g. 127.1, 0177.0.0.1, 2130706433, 999.0.0.1)
    // and any hostname whose TLD label is all-numeric (RFC 3696 §2) or hex IPv4 alias.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

/// Parses and validates an HTTP(S) URI using a strict ASCII authority grammar.
///
/// - Rejects control chars, whitespace, `#`, `\`, non-ASCII, and userinfo (`@`).
/// - Validates IPv6 literals via `std::net::Ipv6Addr::from_str`.
/// - Validates IPv4 literals via `std::net::Ipv4Addr::from_str` and RFC 1035/1123/3696 DNS labels.
/// - Validates optional decimal ports strictly in `1..=65535`.
/// - Restricts `http://` strictly to exact loopback literals (`127.0.0.1`, `localhost`, `[::1]`)
///   when `policy.allow_http_loopback` is true.
pub fn parse_http_authority(uri: &str, policy: AuthorityPolicy) -> Result<ParsedAuthority, &'static str> {
    if uri.is_empty()
        || uri.len() > policy.max_len
        || uri.contains('#')
        || uri.contains('\\')
        || !uri.is_ascii()
        || uri.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid URI characters or length");
    }
    let (https, rest) = if let Some(r) = uri.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = uri.strip_prefix("http://") {
        if !policy.allow_http_loopback {
            return Err("callback URL must use HTTPS");
        }
        (false, r)
    } else {
        return Err("invalid URI scheme (expected https:// or loopback http://)");
    };

    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split_idx);
    if policy.origin_only && !tail.is_empty() {
        return Err("--public-origin must be an origin only (scheme + host[:port], no path)");
    }
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid URI authority");
    }

    let (host, is_ipv6, port_opt) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err("unterminated IPv6 literal");
        };
        let inner = &bracketed[..end];
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal");
        }
        let after = &bracketed[end + 1..];
        let port_opt = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            Some(valid_decimal_port(p_str).ok_or("invalid URI port")?)
        } else {
            return Err("unexpected characters after IPv6 literal");
        };
        (inner, true, port_opt)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if p_str.contains(':') || !is_valid_hostname_or_ipv4(h) {
            return Err("invalid URI host");
        }
        let p = valid_decimal_port(p_str).ok_or("invalid URI port")?;
        (h, false, Some(p))
    } else {
        if !is_valid_hostname_or_ipv4(authority) {
            return Err("invalid URI host");
        }
        (authority, false, None)
    };

    if !https {
        let is_localhost = if policy.case_insensitive_localhost {
            host.eq_ignore_ascii_case("localhost")
        } else {
            host == "localhost"
        };
        let is_loopback = is_localhost || host == "127.0.0.1" || (is_ipv6 && host == "::1");
        if !is_loopback {
            return Err("non-loopback http URL is not allowed");
        }
    }

    let default_port = if https { 443 } else { 80 };
    let port = port_opt.unwrap_or(default_port);
    let host_header = match (is_ipv6, port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_string(),
        (false, false) => format!("{host}:{port}"),
    };
    let path_and_query = if policy.origin_only {
        String::new()
    } else if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    Ok(ParsedAuthority {
        https,
        host: host.to_string(),
        port,
        authority_lower: authority.to_ascii_lowercase(),
        host_header,
        path_and_query,
    })
}
