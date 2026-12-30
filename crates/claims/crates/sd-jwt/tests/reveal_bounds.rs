//! Bounds on revealing: nesting depth through chained disclosures, the size
//! of the pointers bound to disclosures, and disclosures sent more than once.
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use ssi_sd_jwt::{
    DecodeError, DisclosureDescription, RevealError, RevealedSdJwt, SdAlg, SdJwt, MAX_REVEAL_DEPTH,
};

fn b64(value: &Value) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}

fn digest(disclosure: &str) -> String {
    SdAlg::Sha256.hash(disclosure)
}

/// Builds a compact SD-JWT. The signature is a placeholder: revealing does
/// not verify it.
fn sd_jwt(payload: &Value, disclosures: &[String]) -> String {
    let mut s = format!(
        "{}.{}.c2ln~",
        b64(&json!({"alg": "ES256", "typ": "dc+sd-jwt"})),
        b64(payload)
    );
    for d in disclosures {
        s.push_str(d);
        s.push('~');
    }
    s
}

fn reveal(compact: &str) -> Result<RevealedSdJwt<'_>, RevealError> {
    SdJwt::new(compact).unwrap().decode_reveal_any()
}

/// Reveals `compact`, keeping only the error.
fn reveal_err(compact: &str) -> Option<RevealError> {
    reveal(compact).err()
}

/// `n` object-entry disclosures, each one's value holding the digest of the
/// next: the revealed claims nest `n` objects deep, the root included.
fn object_chain(n: usize) -> String {
    let mut disclosures = Vec::with_capacity(n);
    let mut next: Option<String> = None;
    for i in (0..n).rev() {
        let value = match &next {
            Some(d) => json!({"_sd": [digest(d)]}),
            None => json!("leaf"),
        };
        let d = b64(&json!([format!("salt-{i}"), "c", value]));
        disclosures.push(d.clone());
        next = Some(d);
    }
    disclosures.reverse();
    let payload = json!({"_sd_alg": "sha-256", "_sd": [digest(&next.unwrap())]});
    sd_jwt(&payload, &disclosures)
}

/// `n` array-item disclosures, each one's value an array holding the digest
/// of the next, under one array claim: the revealed claims nest `n + 2`
/// deep, the root object and that claim included.
fn array_chain(n: usize) -> String {
    let mut disclosures = Vec::with_capacity(n);
    let mut next: Option<String> = None;
    for i in (0..n).rev() {
        let value = match &next {
            Some(d) => json!([{"...": digest(d)}]),
            None => json!([]),
        };
        let d = b64(&json!([format!("salt-{i}"), value]));
        disclosures.push(d.clone());
        next = Some(d);
    }
    disclosures.reverse();
    let payload = json!({"_sd_alg": "sha-256", "c": [{"...": digest(&next.unwrap())}]});
    sd_jwt(&payload, &disclosures)
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

#[test]
fn the_depth_limit_is_the_deepest_document_serde_json_parses() {
    let nested = |n| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert!(serde_json::from_str::<Value>(&nested(MAX_REVEAL_DEPTH)).is_ok());
    assert!(serde_json::from_str::<Value>(&nested(MAX_REVEAL_DEPTH + 1)).is_err());
}

#[test]
fn chained_disclosures_at_the_depth_limit_reveal() {
    let compact = object_chain(MAX_REVEAL_DEPTH);
    let revealed = reveal(&compact).unwrap();
    assert_eq!(revealed.disclosures.len(), MAX_REVEAL_DEPTH);

    let claims = serde_json::to_value(revealed.claims()).unwrap();
    assert_eq!(depth(&claims), MAX_REVEAL_DEPTH);
    let reparsed: Value = serde_json::from_str(&claims.to_string()).unwrap();
    assert_eq!(reparsed, claims);

    let deepest = format!("{}/c", "/c".repeat(MAX_REVEAL_DEPTH - 1));
    assert!(revealed.disclosures.keys().any(|p| p.as_str() == deepest));
}

#[test]
fn chained_object_disclosures_past_the_depth_limit_are_refused() {
    assert!(matches!(
        reveal_err(&object_chain(MAX_REVEAL_DEPTH + 1)),
        Some(RevealError::DepthLimitExceeded)
    ));
}

#[test]
fn chained_array_disclosures_past_the_depth_limit_are_refused() {
    assert!(reveal(&array_chain(MAX_REVEAL_DEPTH - 2)).is_ok());
    assert!(matches!(
        reveal_err(&array_chain(MAX_REVEAL_DEPTH - 1)),
        Some(RevealError::DepthLimitExceeded)
    ));
}

#[test]
fn a_long_chain_is_refused_on_a_test_thread_stack() {
    assert!(matches!(
        reveal_err(&object_chain(20_000)),
        Some(RevealError::DepthLimitExceeded)
    ));
}

#[test]
fn a_repeated_disclosure_is_refused() {
    let a = b64(&json!(["salt-1", "given_name", "Erika"]));
    let b = b64(&json!(["salt-2", "family_name", "Mustermann"]));
    let payload = json!({"_sd_alg": "sha-256", "_sd": [digest(&a), digest(&b)]});

    for disclosures in [
        [a.clone(), a.clone(), b.clone()],
        [a.clone(), b.clone(), a.clone()],
    ] {
        assert!(matches!(
            reveal_err(&sd_jwt(&payload, &disclosures)),
            Some(RevealError::Decode(
                DecodeError::MultipleDisclosuresWithSameHash
            ))
        ));
    }

    let compact = sd_jwt(&payload, &[a, b]);
    let revealed = reveal(&compact).unwrap();
    for (pointer, disclosure) in &revealed.disclosures {
        let DisclosureDescription::ObjectEntry { key, .. } = &disclosure.desc else {
            panic!("expected object entry disclosures");
        };
        assert_eq!(pointer.as_str(), format!("/{key}"));
    }
}

#[test]
fn pointers_far_larger_than_the_input_are_refused() {
    let items = |n: usize| -> (Vec<String>, Vec<Value>) {
        let disclosures: Vec<String> = (0..n)
            .map(|i| b64(&json!([format!("salt-{i}"), i])))
            .collect();
        let digests = disclosures
            .iter()
            .map(|d| json!({"...": digest(d)}))
            .collect();
        (disclosures, digests)
    };

    // Every disclosure's pointer repeats the 64 KiB key.
    let key = "k".repeat(64 * 1024);
    let (disclosures, digests) = items(1000);
    let payload = json!({"_sd_alg": "sha-256", key: digests});
    assert!(matches!(
        reveal_err(&sd_jwt(&payload, &disclosures)),
        Some(RevealError::PointersTooLarge)
    ));

    // The same number of disclosures under a 1 KiB key: below the bound,
    // however many items there are.
    let key = "k".repeat(1024);
    let (disclosures, digests) = items(1000);
    let payload = json!({"_sd_alg": "sha-256", key: digests});
    let compact = sd_jwt(&payload, &disclosures);
    assert_eq!(reveal(&compact).unwrap().disclosures.len(), 1000);

    // The same number of disclosures under a short key.
    let (disclosures, digests) = items(1000);
    let payload = json!({"_sd_alg": "sha-256", "nationalities": digests});
    let compact = sd_jwt(&payload, &disclosures);
    let revealed = reveal(&compact).unwrap();
    assert_eq!(revealed.disclosures.len(), 1000);
}

#[test]
fn pointers_escape_reserved_characters() {
    let entry = b64(&json!(["salt-1", "a/b~c", "x"]));
    let item = b64(&json!(["salt-2", "y"]));
    let payload = json!({
        "_sd_alg": "sha-256",
        "o~/": {"_sd": [digest(&entry)], "list": ["z", {"...": digest(&item)}]},
    });
    let compact = sd_jwt(&payload, &[entry, item]);
    let revealed = reveal(&compact).unwrap();
    let pointers: Vec<&str> = revealed.disclosures.keys().map(|p| p.as_str()).collect();
    assert_eq!(pointers, ["/o~0~1/a~1b~0c", "/o~0~1/list/1"]);
}
