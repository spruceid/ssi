use std::io::{Read, Write};

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use multibase::Base;
use serde::{Deserialize, Serialize};

mod status_list;
pub use status_list::*;

mod entry_set;
pub use entry_set::*;

/// Multibase-encoded base64url (with no padding) representation of the
/// GZIP-compressed bitstring values for the associated range of a bitstring
/// status list verifiable credential.
#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EncodedList(String);

impl EncodedList {
    /// Minimum bitstring size (16KB).
    pub const MINIMUM_SIZE: usize = 16 * 1024;

    /// Default maximum bitstring size allowed by the `decode` function.
    ///
    /// 16MB.
    pub const DEFAULT_LIMIT: u64 = 16 * 1024 * 1024;

    /// Maximum length, in bytes, of a list encoded in a multibase base whose
    /// decoder takes quadratic time, accepted by [`Self::decode`].
    ///
    /// These are the bases with prefixes listed in
    /// [`Self::QUADRATIC_BASE_PREFIXES`]: base10, base36 and base58.
    pub const MAX_QUADRATIC_BASE_INPUT_LEN: usize = 4096;

    /// Multibase prefixes of the bases whose decoder takes quadratic time in
    /// the input length: base10 (`9`), base36 (`k`, `K`) and base58 (`z`,
    /// `Z`).
    pub const QUADRATIC_BASE_PREFIXES: &'static [u8] = b"9kKzZ";

    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn encode(bytes: &[u8]) -> Self {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();

        // Add padding to satisfy the minimum bitstring size constraint.
        const PADDING_BUFFER_LEN: usize = 1024;
        let padding = [0; PADDING_BUFFER_LEN];
        let mut it = (bytes.len()..Self::MINIMUM_SIZE)
            .step_by(PADDING_BUFFER_LEN)
            .peekable();
        while let Some(start) = it.next() {
            let end = it.peek().copied().unwrap_or(Self::MINIMUM_SIZE);
            let len = end - start;
            encoder.write_all(&padding[..len]).unwrap();
        }

        let compressed = encoder.finish().unwrap();
        Self(multibase::encode(Base::Base64Url, compressed))
    }

    /// Decodes the multibase string and decompresses the GZIP bitstring.
    ///
    /// `limit` is the maximum decompressed size in bytes, [`Self::DEFAULT_LIMIT`]
    /// when `None`. Data that decompresses to more than `limit` bytes is
    /// rejected with [`DecodeError::TooLarge`]. The limit bounds only the
    /// decompressed data, of which at most `limit + 1` bytes are held in
    /// memory; the encoded string and its multibase-decoded bytes are held in
    /// full, so callers that accept untrusted input should bound its length.
    ///
    /// Values in a base whose decoder takes quadratic time (prefixes in
    /// [`Self::QUADRATIC_BASE_PREFIXES`]: base10, base36 and base58) that are
    /// longer than [`Self::MAX_QUADRATIC_BASE_INPUT_LEN`] bytes fail with
    /// [`multibase::Error::InvalidBaseString`] before decoding. Other bases,
    /// such as base64url (`u`), have no such limit.
    pub fn decode(&self, limit: Option<u64>) -> Result<Vec<u8>, DecodeError> {
        let limit = limit.unwrap_or(Self::DEFAULT_LIMIT);
        if self
            .0
            .as_bytes()
            .first()
            .is_some_and(|prefix| Self::QUADRATIC_BASE_PREFIXES.contains(prefix))
            && self.0.len() > Self::MAX_QUADRATIC_BASE_INPUT_LEN
        {
            return Err(multibase::Error::InvalidBaseString.into());
        }
        let (_base, compressed) = multibase::decode(&self.0)?;
        // One byte past the limit tells a list of exactly `limit` bytes apart
        // from a longer one.
        let mut decoder = GzDecoder::new(compressed.as_slice()).take(limit.saturating_add(1));
        let mut bytes = Vec::new();
        decoder.read_to_end(&mut bytes).map_err(DecodeError::Gzip)?;
        if bytes.len() as u64 > limit {
            return Err(DecodeError::TooLarge { limit });
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn decode_short_quadratic_bases() {
        let bytes = vec![0b1010_0000; 8];
        let compressed = gzip(&bytes);
        for base in [
            Base::Base10,
            Base::Base36Lower,
            Base::Base36Upper,
            Base::Base58Btc,
            Base::Base58Flickr,
        ] {
            let encoded = multibase::encode(base, &compressed);
            assert!(encoded.len() <= EncodedList::MAX_QUADRATIC_BASE_INPUT_LEN);
            let decoded = EncodedList::new(encoded).decode(None).unwrap();
            assert_eq!(decoded, bytes, "{base:?}");
        }
    }

    #[test]
    fn decode_quadratic_base_length_limit() {
        // Every prefix uses a digit valid in its alphabet, so only the length
        // check can reject the value.
        for (prefix, digit) in [('9', '1'), ('k', '1'), ('K', '1'), ('z', '2'), ('Z', '2')] {
            let at_limit = EncodedList::new(format!(
                "{prefix}{}",
                digit
                    .to_string()
                    .repeat(EncodedList::MAX_QUADRATIC_BASE_INPUT_LEN - 1)
            ));
            assert!(
                !matches!(
                    at_limit.decode(None),
                    Err(DecodeError::Multibase(multibase::Error::InvalidBaseString))
                ),
                "prefix {prefix} rejected at the limit"
            );

            let long = EncodedList::new(format!(
                "{prefix}{}",
                digit
                    .to_string()
                    .repeat(EncodedList::MAX_QUADRATIC_BASE_INPUT_LEN)
            ));
            assert!(
                matches!(
                    long.decode(None),
                    Err(DecodeError::Multibase(multibase::Error::InvalidBaseString))
                ),
                "prefix {prefix} accepted past the limit"
            );
        }
    }

    #[test]
    fn decode_base64url_has_no_length_limit() {
        // Pseudo-random bytes (xorshift64) do not compress, so the encoded
        // value is longer than the quadratic-base limit.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let bytes: Vec<u8> = (0..8192)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect();
        let encoded = multibase::encode(Base::Base64Url, gzip(&bytes));
        assert!(encoded.len() > EncodedList::MAX_QUADRATIC_BASE_INPUT_LEN);
        assert_eq!(EncodedList::new(encoded).decode(None).unwrap(), bytes);
    }
}
