use super::*;

#[test]
fn test_content_type_extraction() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        "application/json; charset=utf-8".parse().unwrap(),
    );
    assert_eq!(content_type(&headers), Some("application/json"));
}

/// JSON is `application/json` or a `+json` suffix with a name before it, in
/// any case; a subtype that only contains the word is not, so a
/// `json_bodies_only` route refuses it.
#[test]
fn is_json_names_json_and_its_suffix_only() {
    for json in [
        "application/json",
        "APPLICATION/JSON",
        "application/problem+json",
        "application/vnd.acme.item+JSON",
        "application/a+json",
    ] {
        assert!(is_json(json), "{json}");
    }
    for other in [
        "",
        "application",
        "application/",
        "application/+json",
        "application/jsonx",
        "application/json-seq",
        "application/x-json-stream",
        "application/vnd+json+xml",
        "application/-a+json",
        "text/json",
        "text/plain",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
        "application/é+json",
        // The name before the suffix must be a whole restricted name, not
        // just start like one: no separator, space or second slash.
        "application/a/b+json",
        "application/a b+json",
        "application/a,b+json",
        "application/a=b+json",
        "application/a\"b+json",
    ] {
        assert!(!is_json(other), "{other}");
    }
    // A subtype is at most 127 characters, suffix included.
    let longest = format!("application/{}+json", "a".repeat(122));
    assert!(is_json(&longest), "{longest}");
    let too_long = format!("application/{}+json", "a".repeat(123));
    assert!(!is_json(&too_long), "{too_long}");
}

#[test]
fn test_content_type_missing() {
    let headers = HeaderMap::new();
    assert_eq!(content_type(&headers), None);
}
