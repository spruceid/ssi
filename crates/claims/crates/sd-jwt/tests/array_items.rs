//! Array items: the pointers bound to array item disclosures address the
//! revealed array, and claims inside array items can be concealed.
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use ssi_sd_jwt::{
    json_pointer, DisclosureDescription, JsonPointerBuf, RevealedSdJwt, SdAlg, SdJwt, SdJwtPayload,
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

fn reveal(compact: &str) -> RevealedSdJwt<'_> {
    SdJwt::new(compact).unwrap().decode_reveal_any().unwrap()
}

fn claims(revealed: &RevealedSdJwt) -> Value {
    serde_json::to_value(revealed.claims()).unwrap()
}

/// Asserts that every pointer bound to a disclosure addresses, in the
/// revealed claims, the value that disclosure revealed.
fn assert_pointers_address_their_values(revealed: &RevealedSdJwt) {
    let claims = claims(revealed);
    for (pointer, disclosure) in &revealed.disclosures {
        let value = match &disclosure.desc {
            DisclosureDescription::ArrayItem(value) => value,
            DisclosureDescription::ObjectEntry { value, .. } => value,
        };
        let at = claims.pointer(pointer.as_str());
        // Arrays and objects can hold digests that are revealed in turn, so
        // only their position is checked.
        if value.is_array() || value.is_object() {
            assert_eq!(at.map(Value::is_array), Some(value.is_array()), "{pointer}");
        } else {
            assert_eq!(at, Some(value), "pointer {pointer}");
        }
    }
}

/// Item disclosures A, B and C in one array. The tests send only some of
/// them.
struct Items {
    a: String,
    b: String,
    c: String,
    payload: Value,
}

fn items() -> Items {
    let a = b64(&json!(["salt-a", "A"]));
    let b = b64(&json!(["salt-b", "B"]));
    let c = b64(&json!(["salt-c", "C"]));
    let payload = json!({
        "_sd_alg": "sha-256",
        "items": [{"...": digest(&a)}, {"...": digest(&b)}, {"...": digest(&c)}, "D"],
    });
    Items { a, b, c, payload }
}

#[test]
fn item_pointers_count_only_the_revealed_items() {
    let Items { b, c, payload, .. } = items();
    let compact = sd_jwt(&payload, &[b.clone(), c.clone()]);
    let revealed = reveal(&compact);

    assert_eq!(claims(&revealed)["items"], json!(["B", "C", "D"]));
    let pointers: Vec<(&str, &str)> = revealed
        .disclosures
        .iter()
        .map(|(p, d)| (p.as_str(), d.encoded.as_str()))
        .collect();
    assert_eq!(pointers, [("/items/0", &*b), ("/items/1", &*c)]);
    assert_pointers_address_their_values(&revealed);
}

#[test]
fn nested_pointers_after_an_undisclosed_item_count_only_the_revealed_items() {
    let name = b64(&json!(["salt-n", "name", "Erika"]));
    let a = b64(&json!(["salt-a", "A"]));
    let b = b64(&json!(["salt-b", {"_sd": [digest(&name)]}]));
    let payload = json!({
        "_sd_alg": "sha-256",
        "items": [{"...": digest(&a)}, {"...": digest(&b)}, "x"],
    });
    let compact = sd_jwt(&payload, &[b, name]);
    let revealed = reveal(&compact);

    assert_eq!(claims(&revealed)["items"], json!([{"name": "Erika"}, "x"]));
    let pointers: Vec<&str> = revealed.disclosures.keys().map(|p| p.as_str()).collect();
    assert_eq!(pointers, ["/items/0", "/items/0/name"]);
    assert_pointers_address_their_values(&revealed);
}

#[test]
fn retain_and_reject_use_pointers_into_the_revealed_array() {
    let Items { a, b, c, payload } = items();
    let compact = sd_jwt(&payload, &[b.clone(), c.clone()]);

    // Revealed: ["B", "C", "D"].
    let mut revealed = reveal(&compact);
    revealed.retain(&[json_pointer!("/items/1")]);
    let kept: Vec<&str> = revealed
        .disclosures
        .values()
        .map(|d| d.encoded.as_str())
        .collect();
    assert_eq!(kept, [&*c]);

    // The re-encoded SD-JWT reveals only C.
    let encoded = revealed.into_encoded();
    let revealed = reveal(encoded.as_str());
    assert_eq!(claims(&revealed)["items"], json!(["C", "D"]));

    let mut revealed = reveal(&compact);
    let rejected = revealed.reject(&[json_pointer!("/items/0")]);
    let rejected: Vec<&str> = rejected.values().map(|d| d.encoded.as_str()).collect();
    assert_eq!(rejected, [&*b]);
    let kept: Vec<&str> = revealed
        .disclosures
        .values()
        .map(|d| d.encoded.as_str())
        .collect();
    assert_eq!(kept, [&*c]);

    // With every disclosure sent, the revealed and concealed indices agree.
    let compact = sd_jwt(&payload, &[a, b, c]);
    let revealed = reveal(&compact);
    let pointers: Vec<&str> = revealed.disclosures.keys().map(|p| p.as_str()).collect();
    assert_eq!(pointers, ["/items/0", "/items/1", "/items/2"]);
}

#[test]
fn a_claim_inside_an_array_item_can_be_concealed() {
    let claims = json!({"people": [{"name": "Erika", "age": 40}, {"name": "Max"}]});
    let pointers: [JsonPointerBuf; 2] = [
        "/people/0/name".parse().unwrap(),
        "/people/1/name".parse().unwrap(),
    ];
    let (payload, disclosures) = SdJwtPayload::conceal(&claims, SdAlg::Sha256, &pointers).unwrap();

    let people = &payload.claims["people"];
    assert!(people[0].get("name").is_none());
    assert_eq!(people[0]["age"], 40);
    assert_eq!(people[0]["_sd"].as_array().unwrap().len(), 1);
    assert_eq!(people[1]["_sd"].as_array().unwrap().len(), 1);

    let encoded: Vec<String> = disclosures
        .iter()
        .map(|d| d.encoded.as_str().to_owned())
        .collect();
    let payload = serde_json::to_value(&payload).unwrap();
    let compact = sd_jwt(&payload, &encoded);
    let revealed = reveal(&compact);
    assert_eq!(self::claims(&revealed), claims);
    let pointers: Vec<&str> = revealed.disclosures.keys().map(|p| p.as_str()).collect();
    assert_eq!(pointers, ["/people/0/name", "/people/1/name"]);
}
