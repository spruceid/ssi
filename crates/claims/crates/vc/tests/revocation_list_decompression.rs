//! The v1 revocation list decoder rejects data that decompresses past its
//! limit, accepts data of exactly the limit, and decodes normal lists.
use std::io::Write;

use base64::Engine;
use flate2::{write::GzEncoder, Compression};
use ssi_vc::v1::revocation::{DecodeListError, EncodedList, List, MIN_BITSTRING_LENGTH};

/// Limit used by the small-limit cases, in bytes.
const LIMIT: u64 = 64 * 1024;

fn encoded_zeros(len: u64) -> EncodedList {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&vec![0; len as usize]).unwrap();
    let compressed = encoder.finish().unwrap();
    EncodedList(base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(compressed))
}

fn assert_too_large(result: Result<List, DecodeListError>, expected: u64) {
    assert!(
        matches!(result, Err(DecodeListError::TooLarge { limit }) if limit == expected),
        "{result:?}"
    );
}

#[test]
fn normal_list_decodes() {
    let mut list = List(vec![0; MIN_BITSTRING_LENGTH / 8]);
    list.0[3] = 0b0001_0010;
    let encoded = EncodedList::try_from(&list).unwrap();
    assert_eq!(List::try_from(&encoded).unwrap(), list);
}

#[test]
fn exactly_at_limit_decodes() {
    let list = encoded_zeros(LIMIT).decode(Some(LIMIT)).unwrap();
    assert_eq!(list.0.len() as u64, LIMIT);
}

#[test]
fn one_byte_past_limit_is_an_error() {
    assert_too_large(encoded_zeros(LIMIT + 1).decode(Some(LIMIT)), LIMIT);
}

#[test]
fn list_over_limit_is_an_error() {
    assert_too_large(encoded_zeros(64 * LIMIT).decode(Some(LIMIT)), LIMIT);
}

/// `List::try_from` applies the default limit: a list one MiB past it fails.
#[test]
fn try_from_list_over_default_limit_is_an_error() {
    let over_limit_list = encoded_zeros(EncodedList::DEFAULT_LIMIT + 1024 * 1024);
    assert_too_large(List::try_from(&over_limit_list), EncodedList::DEFAULT_LIMIT);
}

#[test]
fn try_from_exactly_at_default_limit_decodes() {
    let list = List::try_from(&encoded_zeros(EncodedList::DEFAULT_LIMIT)).unwrap();
    assert_eq!(list.0.len() as u64, EncodedList::DEFAULT_LIMIT);
}
