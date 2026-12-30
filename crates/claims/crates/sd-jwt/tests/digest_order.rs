//! Issuance orders `_sd` digests by value, independently of the claim names
//! (RFC 9901 Section 4.2.4.1).
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};
use ssi_sd_jwt::{DisclosureDescription, JsonPointerBuf, SdAlg, SdJwtPayload};

const NAMES: [&str; 8] = [
    "address",
    "birthdate",
    "email",
    "family_name",
    "given_name",
    "nationality",
    "phone_number",
    "sub",
];

fn digests(sd: &Value) -> Vec<&str> {
    sd.as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap())
        .collect()
}

fn is_sorted(digests: &[&str]) -> bool {
    digests.windows(2).all(|w| w[0] <= w[1])
}

#[test]
fn sd_digests_are_sorted_by_value_not_by_claim_name() {
    let mut claims = serde_json::Map::new();
    let mut nested = serde_json::Map::new();
    let mut pointers = Vec::new();
    for name in NAMES {
        claims.insert(name.to_owned(), json!("value"));
        nested.insert(name.to_owned(), json!("value"));
        pointers.push(format!("/{name}").parse::<JsonPointerBuf>().unwrap());
        pointers.push(format!("/nested/{name}").parse().unwrap());
    }
    claims.insert("nested".to_owned(), Value::Object(nested));

    let mut name_orders = Vec::new();
    for seed in 0..4 {
        let (payload, disclosures) = SdJwtPayload::conceal_with(
            &claims,
            SdAlg::Sha256,
            &pointers,
            StdRng::seed_from_u64(seed),
        )
        .unwrap();

        let top = digests(&payload.claims["_sd"]);
        let inner = digests(&payload.claims["nested"]["_sd"]);
        assert_eq!(top.len(), NAMES.len());
        assert_eq!(inner.len(), NAMES.len());
        assert!(is_sorted(&top), "top-level `_sd` is not sorted: {top:?}");
        assert!(is_sorted(&inner), "nested `_sd` is not sorted: {inner:?}");

        let names: Vec<String> = top
            .iter()
            .map(|d| {
                let disclosure = disclosures
                    .iter()
                    .find(|disclosure| SdAlg::Sha256.hash(&*disclosure.encoded) == *d)
                    .unwrap();
                match &disclosure.desc {
                    DisclosureDescription::ObjectEntry { key, .. } => key.clone(),
                    DisclosureDescription::ArrayItem(_) => unreachable!(),
                }
            })
            .collect();
        name_orders.push(names);
    }

    // The salts differ from seed to seed, and so does the order of the names.
    let first = &name_orders[0];
    assert!(name_orders.iter().any(|names| names != first));
    let alphabetical: Vec<&str> = NAMES.to_vec();
    let reverse: Vec<&str> = NAMES.iter().rev().copied().collect();
    for names in &name_orders {
        assert_ne!(names, &alphabetical);
        assert_ne!(names, &reverse);
    }
}

#[test]
fn sd_digests_inside_a_concealed_object_are_sorted() {
    let mut inner = serde_json::Map::new();
    let mut pointers = vec!["/outer".parse::<JsonPointerBuf>().unwrap()];
    for name in NAMES {
        inner.insert(name.to_owned(), json!("value"));
        pointers.push(format!("/outer/{name}").parse().unwrap());
    }
    let claims = json!({"outer": inner});

    for seed in 0..4 {
        let (payload, disclosures) = SdJwtPayload::conceal_with(
            &claims,
            SdAlg::Sha256,
            &pointers,
            StdRng::seed_from_u64(seed),
        )
        .unwrap();
        assert!(payload.claims.get("outer").is_none());
        let outer = disclosures
            .iter()
            .find_map(|d| match &d.desc {
                DisclosureDescription::ObjectEntry { key, value } if key == "outer" => Some(value),
                _ => None,
            })
            .unwrap();
        let inner = digests(&outer["_sd"]);
        assert_eq!(inner.len(), NAMES.len());
        assert!(
            is_sorted(&inner),
            "`_sd` of `/outer` is not sorted: {inner:?}"
        );
    }
}

#[test]
fn sd_digests_already_in_the_claims_are_sorted_with_the_new_ones() {
    let claims = json!({
        "_sd": ["zzzz", "aaaa", "mmmm"],
        "given_name": "Erika",
        "family_name": "Mustermann",
    });
    let pointers: [JsonPointerBuf; 2] = [
        "/given_name".parse().unwrap(),
        "/family_name".parse().unwrap(),
    ];
    let (payload, _) = SdJwtPayload::conceal(&claims, SdAlg::Sha256, &pointers).unwrap();
    let sd = digests(&payload.claims["_sd"]);
    assert_eq!(sd.len(), 5);
    assert!(is_sorted(&sd), "`_sd` is not sorted: {sd:?}");
}
