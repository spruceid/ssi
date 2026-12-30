//! Limits on array dimensions, value nesting and encoding work, and the hashes
//! of typed data within them.

use std::str::FromStr;

use serde_json::json;
use ssi_eip712::{
    TypeParseError, TypeRef, TypedData, TypedDataHashError, MAX_ARRAY_DIMENSIONS,
    MAX_ENCODING_DEPTH, MAX_ENCODING_WORK,
};

/// Runs `f` on a thread with a small stack, so unbounded recursion fails the
/// test instead of passing on a large main-thread stack.
fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

/// Example from the EIP-712 specification
/// (<https://eips.ethereum.org/EIPS/eip-712>, `Example.js`): two `Person`
/// instances share one type hash.
#[test]
fn specification_example_hash() {
    let typed_data: TypedData = serde_json::from_value(json!({
        "types": {
            "EIP712Domain": [
                { "name": "name", "type": "string" },
                { "name": "version", "type": "string" },
                { "name": "chainId", "type": "uint256" },
                { "name": "verifyingContract", "type": "address" }
            ],
            "Person": [
                { "name": "name", "type": "string" },
                { "name": "wallet", "type": "address" }
            ],
            "Mail": [
                { "name": "from", "type": "Person" },
                { "name": "to", "type": "Person" },
                { "name": "contents", "type": "string" }
            ]
        },
        "primaryType": "Mail",
        "domain": {
            "name": "Ether Mail",
            "version": "1",
            "chainId": "0x01",
            "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
        },
        "message": {
            "from": { "name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" },
            "to": { "name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB" },
            "contents": "Hello, Bob!"
        }
    }))
    .unwrap();
    assert_eq!(
        hex::encode(typed_data.hash().unwrap()),
        "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
    );
}

#[test]
fn array_types_parse_outermost_last() {
    assert_eq!(
        TypeRef::from_str("uint8[2][]").unwrap(),
        TypeRef::Array(Box::new(TypeRef::ArrayN(Box::new(TypeRef::UintN(8)), 2)))
    );
    assert_eq!(
        TypeRef::from_str("Person[]").unwrap(),
        TypeRef::Array(Box::new(TypeRef::Struct("Person".to_owned())))
    );
    assert!(matches!(
        TypeRef::from_str("uint8]"),
        Err(TypeParseError::UnmatchedBracket)
    ));
}

#[test]
fn array_dimensions_are_bounded() {
    let at_limit = format!("uint8{}", "[]".repeat(MAX_ARRAY_DIMENSIONS));
    let type_ = TypeRef::from_str(&at_limit).unwrap();
    assert_eq!(type_.to_string(), at_limit);

    let deep = format!("uint8{}", "[]".repeat(100_000));
    let parsed = on_small_stack(move || TypeRef::from_str(&deep).map(|_| ()));
    assert!(matches!(
        parsed,
        Err(TypeParseError::TooManyDimensions(MAX_ARRAY_DIMENSIONS))
    ));
}

/// Struct types `T0 -> T1 -> ... -> Tn`, hashed as `T0`.
fn reference_chain(n: usize) -> TypedData {
    let mut types = serde_json::Map::new();
    types.insert("EIP712Domain".into(), json!([]));
    for i in 0..n {
        types.insert(
            format!("T{i}"),
            json!([{ "name": "next", "type": format!("T{}", i + 1) }]),
        );
    }
    types.insert(format!("T{n}"), json!([{ "name": "x", "type": "string" }]));
    serde_json::from_value(json!({
        "types": types,
        "primaryType": "T0",
        "domain": {},
        "message": {}
    }))
    .unwrap()
}

#[test]
fn long_reference_chains_do_not_recurse() {
    let typed_data = reference_chain(20_000);
    assert!(on_small_stack(move || typed_data.hash().is_ok()));
}

/// `Node` refers to itself; the value nests `depth` levels of `Node`, the
/// innermost one with a string member.
fn nested_value(depth: usize) -> TypedData {
    let mut value = json!({ "label": "leaf" });
    for _ in 1..depth {
        value = json!({ "child": value });
    }
    serde_json::from_value(json!({
        "types": {
            "EIP712Domain": [],
            "Node": [
                { "name": "child", "type": "Node" },
                { "name": "label", "type": "string" }
            ]
        },
        "primaryType": "Node",
        "domain": {},
        "message": value
    }))
    .unwrap()
}

#[test]
fn value_nesting_is_bounded() {
    assert!(nested_value(MAX_ENCODING_DEPTH).hash().is_ok());
    assert!(matches!(
        nested_value(MAX_ENCODING_DEPTH + 1).hash(),
        Err(TypedDataHashError::TooDeep(MAX_ENCODING_DEPTH))
    ));
}

/// Many instances of a struct type whose type hash covers a long chain of
/// referenced types: the type hash is computed once, not once per instance.
#[test]
fn type_hash_is_computed_once_per_struct_type() {
    let chain = 2_000;
    let instances = 20_000;
    let mut types = serde_json::Map::new();
    types.insert("EIP712Domain".into(), json!([]));
    types.insert("Msg".into(), json!([{ "name": "items", "type": "Item[]" }]));
    types.insert("Item".into(), json!([{ "name": "head", "type": "S0" }]));
    for i in 0..chain {
        types.insert(
            format!("S{i}"),
            json!([{ "name": "next", "type": format!("S{}", i + 1) }]),
        );
    }
    types.insert(
        format!("S{chain}"),
        json!([{ "name": "v", "type": "string" }]),
    );
    let items: Vec<_> = (0..instances).map(|_| json!({})).collect();
    let typed_data: TypedData = serde_json::from_value(json!({
        "types": types,
        "primaryType": "Msg",
        "domain": {},
        "message": { "items": items }
    }))
    .unwrap();
    let start = std::time::Instant::now();
    typed_data.hash().unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
}

/// `instances` empty instances of a struct with `members` struct-typed members.
fn empty_instances(instances: usize, members: usize) -> TypedData {
    let mut types = serde_json::Map::new();
    types.insert("EIP712Domain".into(), json!([]));
    types.insert("Msg".into(), json!([{ "name": "items", "type": "Item[]" }]));
    types.insert(
        "Item".into(),
        (0..members)
            .map(|i| json!({ "name": format!("f{i}"), "type": format!("S{i}") }))
            .collect(),
    );
    for i in 0..members {
        types.insert(format!("S{i}"), json!([{ "name": "v", "type": "string" }]));
    }
    let items: Vec<_> = (0..instances).map(|_| json!({})).collect();
    serde_json::from_value(json!({
        "types": types,
        "primaryType": "Msg",
        "domain": {},
        "message": { "items": items }
    }))
    .unwrap()
}

/// Missing members encode as 32 bytes each and count towards the work limit,
/// like members that are present.
#[test]
fn encoding_work_of_missing_members_is_bounded() {
    assert!(empty_instances(1_000, 100).hash().is_ok());
    assert!(matches!(
        empty_instances(4_000, 1_600).hash(),
        Err(TypedDataHashError::TooMuchWork(MAX_ENCODING_WORK))
    ));
}

/// `distinct` struct types, each referencing the same chain of `chain` types:
/// every type's `encodeType` repeats the whole chain.
fn distinct_types_sharing_a_chain(distinct: usize, chain: usize) -> TypedData {
    let mut types = serde_json::Map::new();
    types.insert("EIP712Domain".into(), json!([]));
    types.insert(
        "Msg".into(),
        (0..distinct)
            .map(|i| json!({ "name": format!("d{i}"), "type": format!("D{i}") }))
            .collect(),
    );
    for i in 0..distinct {
        types.insert(format!("D{i}"), json!([{ "name": "head", "type": "S0" }]));
    }
    for i in 0..chain {
        types.insert(
            format!("S{i}"),
            json!([{ "name": "next", "type": format!("S{}", i + 1) }]),
        );
    }
    types.insert(
        format!("S{chain}"),
        json!([{ "name": "v", "type": "string" }]),
    );
    let message: serde_json::Map<_, _> = (0..distinct)
        .map(|i| (format!("d{i}"), json!({})))
        .collect();
    serde_json::from_value(json!({
        "types": types,
        "primaryType": "Msg",
        "domain": {},
        "message": message
    }))
    .unwrap()
}

#[test]
fn encoding_work_of_type_hashes_is_bounded() {
    assert!(distinct_types_sharing_a_chain(50, 50).hash().is_ok());
    assert!(matches!(
        distinct_types_sharing_a_chain(4_000, 4_000).hash(),
        Err(TypedDataHashError::TooMuchWork(MAX_ENCODING_WORK))
    ));
}

/// The length of a member's name counts towards the work limit in every
/// instance of its struct.
#[test]
fn encoding_work_of_member_names_is_bounded() {
    let name = "n".repeat(100_000);
    let instances = 20_000;
    let items: Vec<_> = (0..instances).map(|_| json!({})).collect();
    let typed_data: TypedData = serde_json::from_value(json!({
        "types": {
            "EIP712Domain": [],
            "Msg": [{ "name": "items", "type": "Item[]" }],
            "Item": [{ "name": name, "type": "string" }]
        },
        "primaryType": "Msg",
        "domain": {},
        "message": { "items": items }
    }))
    .unwrap();
    assert!(matches!(
        typed_data.hash(),
        Err(TypedDataHashError::TooMuchWork(MAX_ENCODING_WORK))
    ));
}
