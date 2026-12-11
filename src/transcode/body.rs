//! Request body media type.
//!
//! The body itself is read straight into the request message by
//! [`super::request::build_request_message`], as JSON or as a
//! `application/x-www-form-urlencoded` form.

use axum::http::HeaderMap;

/// Extract content type from headers (just the media type, no parameters).
pub fn content_type(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.split(';').next().unwrap_or(ct).trim())
}

/// Whether `media_type` (no parameters) names JSON: `application/json`, or an
/// `application/` subtype with the `+json` structured syntax suffix (RFC 6839
/// §3.1), in any letter case (RFC 9110 §8.3.1).
pub(crate) fn is_json(media_type: &str) -> bool {
    let Some((kind, subtype)) = media_type.split_once('/') else {
        return false;
    };
    if !kind.eq_ignore_ascii_case("application") {
        return false;
    }
    if subtype.eq_ignore_ascii_case("json") {
        return true;
    }
    // The whole subtype is one restricted name, so the suffix needs a name
    // before it: `+json` alone does not start with a letter or digit.
    let Some(split) = subtype.len().checked_sub(5) else {
        return false;
    };
    is_restricted_name(subtype) && subtype[split..].eq_ignore_ascii_case("+json")
}

/// A `restricted-name` of RFC 6838 §4.2: 1 to 127 letters, digits and
/// `!#$&-^_.+`, starting with a letter or digit. Anything else (a space, a
/// second `/`, a `tspecial`) makes the media type malformed.
fn is_restricted_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    bytes.len() <= 127
        && first.is_ascii_alphanumeric()
        && bytes.iter().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
                )
        })
}

#[cfg(test)]
mod tests;
