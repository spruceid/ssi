//! Pinned hashes for typed data with nested array types and a recursive struct
//! type, the shapes whose parsing and encoding are bounded in this crate.

use serde_json::json;
use ssi_eip712::TypedData;

fn cases() -> Vec<(&'static str, serde_json::Value)> {
    vec![
        (
            "nested_arrays",
            json!({
                "types": {
                    "EIP712Domain": [{ "name": "name", "type": "string" }],
                    "Grid": [
                        { "name": "cells", "type": "uint8[2][]" },
                        { "name": "people", "type": "Person[][]" },
                        { "name": "tags", "type": "string[3]" }
                    ],
                    "Person": [
                        { "name": "name", "type": "string" },
                        { "name": "wallet", "type": "address" }
                    ]
                },
                "primaryType": "Grid",
                "domain": { "name": "Grid test" },
                "message": {
                    "cells": [["0x01", "0x02"], ["0x03", "0x04"], ["0x05", "0x06"]],
                    "people": [
                        [{ "name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" }],
                        [
                            { "name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB" },
                            { "name": "Alice", "wallet": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC" }
                        ]
                    ],
                    "tags": ["a", "b", "c"]
                }
            }),
        ),
        (
            "recursive_type",
            json!({
                "types": {
                    "EIP712Domain": [],
                    "Node": [
                        { "name": "label", "type": "string" },
                        { "name": "children", "type": "Node[]" },
                        { "name": "leaf", "type": "Leaf" }
                    ],
                    "Leaf": [{ "name": "value", "type": "uint256" }]
                },
                "primaryType": "Node",
                "domain": {},
                "message": {
                    "label": "root",
                    "children": [
                        { "label": "a", "children": [{ "label": "a1", "children": [], "leaf": { "value": "0x2a" } }] },
                        { "label": "b", "children": [] }
                    ],
                    "leaf": { "value": "0x01" }
                }
            }),
        ),
    ]
}

#[test]
fn hashes_are_pinned() {
    let expected = [
        (
            "nested_arrays",
            "42dc7b2d2fdabd167f7326b5115236c1fd60721303a7eedc1923e06eebbcae9a",
        ),
        (
            "recursive_type",
            "894698d1074cff65c30a8fb012642c9fe0fc15655ba385e23c3c692f405d8eab",
        ),
    ];
    for ((name, doc), (expected_name, expected_hash)) in cases().into_iter().zip(expected) {
        assert_eq!(name, expected_name);
        let typed_data: TypedData = serde_json::from_value(doc).unwrap();
        assert_eq!(
            hex::encode(typed_data.hash().unwrap()),
            expected_hash,
            "{name}"
        );
    }
}
