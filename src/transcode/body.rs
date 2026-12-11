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
    // A suffix needs a subtype name before it (RFC 6838 §4.2: a name starts
    // with a letter or digit).
    let Some(split) = subtype.len().checked_sub(5) else {
        return false;
    };
    split > 0
        && subtype.is_char_boundary(split)
        && subtype[split..].eq_ignore_ascii_case("+json")
        && subtype.as_bytes()[0].is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests;
