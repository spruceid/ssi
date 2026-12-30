use ssi_eip712::TypedData;

fn typed_data(type_: &str, value: &str) -> TypedData {
    serde_json::from_value(serde_json::json!({
        "types": {
            "EIP712Domain": [],
            "Document": [{ "name": "n", "type": type_ }]
        },
        "primaryType": "Document",
        "domain": {},
        "message": { "n": value }
    }))
    .unwrap()
}

#[test]
fn empty_int_value_encodes_as_zero() {
    let empty = typed_data("int256", "0x").hash().unwrap();
    let zero = typed_data("int256", "0x00").hash().unwrap();
    assert_eq!(empty, zero);
}

#[test]
fn empty_uint_value_encodes_as_zero() {
    let empty = typed_data("uint256", "0x").hash().unwrap();
    let zero = typed_data("uint256", "0x00").hash().unwrap();
    assert_eq!(empty, zero);
}

#[test]
fn negative_int_value_is_sign_extended() {
    let short = typed_data("int256", "0xff").hash().unwrap();
    let full = typed_data("int256", &format!("0x{}", "ff".repeat(32)))
        .hash()
        .unwrap();
    assert_eq!(short, full);
}
