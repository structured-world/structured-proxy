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
    ] {
        assert!(!is_json(other), "{other}");
    }
}

#[test]
fn test_content_type_missing() {
    let headers = HeaderMap::new();
    assert_eq!(content_type(&headers), None);
}
