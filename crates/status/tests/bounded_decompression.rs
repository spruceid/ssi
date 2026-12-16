//! Status list decoders reject data that decompresses past their limit,
//! accept data of exactly the limit, and decode normal lists.
use std::io::{ErrorKind, Write};

use flate2::{
    write::{GzEncoder, ZlibEncoder},
    Compression,
};
use multibase::Base;
use ssi_status::token_status_list::{BitString, StatusSize};

/// Limit used by the small-limit cases, in bytes.
const LIMIT: u64 = 64 * 1024;

fn gzip_zeros(len: u64) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&vec![0; len as usize]).unwrap();
    encoder.finish().unwrap()
}

fn zlib_zeros(len: u64) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&vec![0; len as usize]).unwrap();
    encoder.finish().unwrap()
}

/// The same cases for both bitstring status list versions, which have
/// separate (identical) `EncodedList` and `DecodeError` types.
macro_rules! bitstring_cases {
    ($name:ident, $module:path) => {
        mod $name {
            use super::*;
            use $module::{DecodeError, EncodedList};

            fn encoded_zeros(len: u64) -> EncodedList {
                EncodedList::new(multibase::encode(Base::Base64Url, gzip_zeros(len)))
            }

            #[test]
            fn normal_list_decodes() {
                let bytes = vec![0b1010_0000; EncodedList::MINIMUM_SIZE];
                assert_eq!(EncodedList::encode(&bytes).decode(None).unwrap(), bytes);
            }

            #[test]
            fn exactly_at_limit_decodes() {
                let decoded = encoded_zeros(LIMIT).decode(Some(LIMIT)).unwrap();
                assert_eq!(decoded.len() as u64, LIMIT);
            }

            #[test]
            fn one_byte_past_limit_is_an_error() {
                let result = encoded_zeros(LIMIT + 1).decode(Some(LIMIT));
                assert!(
                    matches!(result, Err(DecodeError::TooLarge { limit }) if limit == LIMIT),
                    "{result:?}"
                );
            }

            #[test]
            fn list_over_limit_is_an_error() {
                let result = encoded_zeros(64 * LIMIT).decode(Some(LIMIT));
                assert!(
                    matches!(result, Err(DecodeError::TooLarge { limit }) if limit == LIMIT),
                    "{result:?}"
                );
            }

            #[test]
            fn list_over_default_limit_is_an_error() {
                let result = encoded_zeros(EncodedList::DEFAULT_LIMIT + 1024).decode(None);
                assert!(
                    matches!(
                        result,
                        Err(DecodeError::TooLarge { limit }) if limit == EncodedList::DEFAULT_LIMIT
                    ),
                    "{result:?}"
                );
            }
        }
    };
}

bitstring_cases!(bitstring, ssi_status::bitstring_status_list);
bitstring_cases!(
    bitstring_20240406,
    ssi_status::bitstring_status_list_20240406
);

mod token {
    use super::*;

    fn one_bit() -> StatusSize {
        StatusSize::try_from(1u8).unwrap()
    }

    #[test]
    fn normal_list_decodes() {
        let bytes = vec![0b0101_1010; 16 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&bytes).unwrap();
        let compressed = encoder.finish().unwrap();
        let list = BitString::from_compressed_bytes(one_bit(), &compressed, None).unwrap();
        assert_eq!(list.as_bytes(), bytes.as_slice());
    }

    #[test]
    fn exactly_at_limit_decodes() {
        let list =
            BitString::from_compressed_bytes(one_bit(), &zlib_zeros(LIMIT), Some(LIMIT)).unwrap();
        assert_eq!(list.as_bytes().len() as u64, LIMIT);
    }

    fn assert_too_large(result: Result<BitString, std::io::Error>, limit: u64) {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(
            error
                .to_string()
                .contains(&format!("limit of {limit} bytes")),
            "{error}"
        );
    }

    #[test]
    fn one_byte_past_limit_is_an_error() {
        assert_too_large(
            BitString::from_compressed_bytes(one_bit(), &zlib_zeros(LIMIT + 1), Some(LIMIT)),
            LIMIT,
        );
    }

    #[test]
    fn list_over_limit_is_an_error() {
        assert_too_large(
            BitString::from_compressed_bytes(one_bit(), &zlib_zeros(64 * LIMIT), Some(LIMIT)),
            LIMIT,
        );
    }

    #[test]
    fn list_over_default_limit_is_an_error() {
        let over_limit_list = zlib_zeros(BitString::DEFAULT_LIMIT + 1024);
        assert_too_large(
            BitString::from_compressed_bytes(one_bit(), &over_limit_list, None),
            BitString::DEFAULT_LIMIT,
        );
    }
}
