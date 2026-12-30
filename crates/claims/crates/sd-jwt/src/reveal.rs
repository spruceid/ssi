use crate::{
    disclosure::{DecodedDisclosure, DisclosureDescription},
    utils::TryRetainMut,
    DecodeError, DecodedSdJwt, RevealedSdJwt, SdAlg, SdJwtPayload, ARRAY_CLAIM_ITEM_PROPERTY_NAME,
    SD_CLAIM_NAME,
};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde_json::Value;
use ssi_core::JsonPointerBuf;
use ssi_jwt::JWTClaims;
use std::fmt::Write;

/// Deepest nesting of arrays and objects that [`DecodedSdJwt::reveal`]
/// accepts in the revealed claims, the claims object itself counting as one
/// level.
///
/// Disclosures can carry the digests of other disclosures, so the revealed
/// claims can nest deeper than the payload or any single disclosure. This is
/// the deepest document `serde_json` parses with its default recursion limit,
/// so revealed claims can always be serialized and parsed back.
pub const MAX_REVEAL_DEPTH: usize = 127;

/// Bound on the total length of the JSON pointers that
/// [`DecodedSdJwt::reveal`] binds to disclosures, as a multiple of the length
/// of the encoded JWT header, payload and disclosures.
///
/// Every disclosure gets its own copy of its pointer, and many disclosures can
/// share one long path, so without a bound the pointers could grow with the
/// square of the input. Pointers of real claims are short next to the
/// disclosures and digests that produce them: each array item disclosure adds
/// at least some 110 bytes of input (SHA-256), so only paths longer than about
/// 1.7 KB reach the bound.
pub const MAX_POINTER_BYTES_PER_INPUT_BYTE: usize = 16;

/// Reveal error.
///
/// Error type used by the [`DecodedSdJwt::reveal`] function.
#[derive(Debug, thiserror::Error)]
pub enum RevealError {
    /// SD-JWT decoding failed.
    #[error(transparent)]
    Decode(#[from] DecodeError),

    /// Unused disclosure.
    #[error("unused disclosure `{0:?}`")]
    UnusedDisclosure(DecodedDisclosure<'static>),

    /// Claim collision.
    #[error("claim collision")]
    Collision,

    /// `_sd` claim value is not an array.
    #[error("`_sd` claim value is not an array")]
    SdClaimValueNotArray,

    /// Invalid disclosure hash.
    #[error("invalid disclosure hash value")]
    InvalidDisclosureHash,

    /// Disclosure used multiple times.
    #[error("disclosure is used multiple times")]
    DisclosureUsedMultipleTimes,

    /// Expected object entry, found array item disclosure.
    #[error("expected object entry disclosure, found array item disclosure")]
    ExpectedObjectEntryDisclosure,

    /// Expected array item disclosure, found object entry disclosure.
    #[error("expected array item disclosure, found object entry disclosure")]
    ExpectedArrayItemDisclosure,

    /// JSON deserialization failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),

    /// The revealed claims nest arrays and objects deeper than
    /// [`MAX_REVEAL_DEPTH`].
    #[error("revealed claims nest deeper than {MAX_REVEAL_DEPTH} levels")]
    DepthLimitExceeded,

    /// The JSON pointers bound to the disclosures add up to more than
    /// [`MAX_POINTER_BYTES_PER_INPUT_BYTE`] times the length of the encoded
    /// JWT header, payload and disclosures.
    #[error("disclosure pointers are too large for the size of the SD-JWT")]
    PointersTooLarge,
}

impl<'a> DecodedSdJwt<'a> {
    /// Reveal the SD-JWT.
    ///
    /// Each disclosure is bound to the JSON pointer of the value it reveals,
    /// in the revealed claims: array indices count only the revealed items.
    ///
    /// Refuses a disclosure sent more than once, revealed claims nesting
    /// deeper than [`MAX_REVEAL_DEPTH`], and disclosures whose JSON pointers
    /// would add up to more than [`MAX_POINTER_BYTES_PER_INPUT_BYTE`] times
    /// the length of the encoded JWT header, payload and disclosures.
    pub fn reveal<T: DeserializeOwned>(self) -> Result<RevealedSdJwt<'a, T>, RevealError> {
        let mut pointers = Vec::with_capacity(self.disclosures.len());
        let sd_alg = self.jwt.signing_bytes.payload.sd_alg;
        let input_len = self.jwt.signing_bytes.bytes.len()
            + self
                .disclosures
                .iter()
                .map(|d| d.encoded.as_bytes().len())
                .sum::<usize>();
        let jwt = self
            .jwt
            .try_map(|payload| payload.reveal(&self.disclosures, input_len, &mut pointers))?;

        Ok(RevealedSdJwt {
            jwt,
            sd_alg,
            disclosures: pointers.into_iter().zip(self.disclosures).collect(),
        })
    }

    /// Reveal the SD-JWT.
    pub fn reveal_any(self) -> Result<RevealedSdJwt<'a>, RevealError> {
        self.reveal()
    }
}

impl SdJwtPayload {
    /// Reveal the SD-JWT payload.
    ///
    /// Pushes one pointer per disclosure to `pointers`, in the order of
    /// `disclosures`.
    fn reveal<T: DeserializeOwned>(
        &self,
        disclosures: &[DecodedDisclosure],
        input_len: usize,
        pointers: &mut Vec<JsonPointerBuf>,
    ) -> Result<JWTClaims<T>, RevealError> {
        let mut in_progress = IndexMap::with_capacity(disclosures.len());
        for disclosure in disclosures {
            let disclosure = InProgressDisclosure::new(disclosure, self.sd_alg);
            // A Holder sends each disclosure at most once (RFC 9901 Section
            // 4). A second copy has no place of its own in the claims, and
            // `pointers` would no longer line up with `disclosures`.
            if in_progress
                .insert(disclosure.hash.clone(), disclosure)
                .is_some()
            {
                return Err(DecodeError::MultipleDisclosuresWithSameHash.into());
            }
        }

        let mut state = RevealState {
            disclosures: in_progress,
            path: String::new(),
            depth: 0,
            pointer_budget: input_len.saturating_mul(MAX_POINTER_BYTES_PER_INPUT_BYTE),
        };

        let mut disclosed_claims = self.claims.clone();
        state.reveal_object(&mut disclosed_claims)?;

        for (_, disclosure) in state.disclosures {
            pointers.push(disclosure.pointer.ok_or_else(|| {
                RevealError::UnusedDisclosure(disclosure.disclosure.clone().into_owned())
            })?);
        }

        serde_json::from_value(Value::Object(disclosed_claims)).map_err(Into::into)
    }
}

#[derive(Debug)]
struct InProgressDisclosure<'a> {
    disclosure: &'a DecodedDisclosure<'a>,
    hash: String,
    pointer: Option<JsonPointerBuf>,
}

impl<'a> InProgressDisclosure<'a> {
    fn new(disclosure: &'a DecodedDisclosure<'a>, sd_alg: SdAlg) -> Self {
        InProgressDisclosure {
            disclosure,
            hash: sd_alg.hash(&*disclosure.encoded),
            pointer: None,
        }
    }
}

/// State of one walk over the claims, revealing disclosures as it goes.
///
/// The walk keeps a single JSON pointer to the value it visits, extended on
/// the way down and truncated on the way back up. A pointer is copied only
/// when a disclosure is bound to it, so the walk itself is linear in the size
/// of the claims.
struct RevealState<'a> {
    /// Disclosures by digest.
    disclosures: IndexMap<String, InProgressDisclosure<'a>>,

    /// RFC 6901 pointer to the visited value, already escaped.
    path: String,

    /// Number of arrays and objects enclosing the visited value, the root
    /// claims object included.
    depth: usize,

    /// Bytes still available for the pointers bound to disclosures.
    pointer_budget: usize,
}

impl<'a> RevealState<'a> {
    fn enter_container(&mut self) -> Result<(), RevealError> {
        if self.depth >= MAX_REVEAL_DEPTH {
            return Err(RevealError::DepthLimitExceeded);
        }
        self.depth += 1;
        Ok(())
    }

    fn leave_container(&mut self) {
        self.depth -= 1;
    }

    /// Appends an object key to the path and returns the length to truncate
    /// back to.
    fn push_key(&mut self, key: &str) -> usize {
        let len = self.path.len();
        self.path.reserve(1 + key.len());
        self.path.push('/');
        for c in key.chars() {
            match c {
                '~' => self.path.push_str("~0"),
                '/' => self.path.push_str("~1"),
                c => self.path.push(c),
            }
        }
        len
    }

    /// Appends an array index to the path and returns the length to truncate
    /// back to.
    fn push_index(&mut self, i: usize) -> usize {
        let len = self.path.len();
        write!(self.path, "/{i}").unwrap();
        len
    }

    /// Binds the disclosure at `index` to the current path.
    fn bind(&mut self, index: usize) -> Result<(), RevealError> {
        if self.disclosures[index].pointer.is_some() {
            return Err(RevealError::DisclosureUsedMultipleTimes);
        }

        self.pointer_budget = self
            .pointer_budget
            .checked_sub(self.path.len())
            .ok_or(RevealError::PointersTooLarge)?;

        let pointer = JsonPointerBuf::new(self.path.clone())
            .expect("the path is escaped as RFC 6901 requires");
        self.disclosures[index].pointer = Some(pointer);
        Ok(())
    }

    fn reveal_value(&mut self, value: &mut Value) -> Result<(), RevealError> {
        match value {
            Value::Object(object) => self.reveal_object(object),
            Value::Array(array) => self.reveal_array(array),
            _ => Ok(()),
        }
    }

    fn reveal_array(&mut self, array: &mut Vec<Value>) -> Result<(), RevealError> {
        self.enter_container()?;

        // `i` counts the items kept so far, which is the item's index in the
        // revealed array: pointers address the revealed claims.
        array.try_retain_mut(|i, item| -> Result<bool, RevealError> {
            let len = self.push_index(i);
            let keep = self.reveal_array_item(item)?;
            self.path.truncate(len);
            Ok(keep)
        })?;

        self.leave_container();
        Ok(())
    }

    /// Reveals an array item. Returns `false` when the item is the digest of
    /// a disclosure that was not sent, so the item must be dropped.
    fn reveal_array_item(&mut self, item: &mut Value) -> Result<bool, RevealError> {
        let Some(hash) = as_concealed_array_item(item) else {
            self.reveal_value(item)?;
            return Ok(true);
        };

        let Some(index) = self.disclosures.get_index_of(hash) else {
            return Ok(false);
        };

        let disclosure = self.disclosures[index].disclosure;
        let DisclosureDescription::ArrayItem(value) = &disclosure.desc else {
            return Err(RevealError::ExpectedArrayItemDisclosure);
        };

        self.bind(index)?;
        *item = value.clone();
        self.reveal_value(item)?;
        Ok(true)
    }

    fn reveal_object(
        &mut self,
        object: &mut serde_json::Map<String, Value>,
    ) -> Result<(), RevealError> {
        self.enter_container()?;

        // Process `_sd` claim.
        if let Some(sd_claims) = object.remove(SD_CLAIM_NAME) {
            for (key, value) in self.reveal_sd_claim(&sd_claims)? {
                if object.insert(key, value).is_some() {
                    return Err(RevealError::Collision);
                }
            }
        }

        // Visit sub-values, including the ones just disclosed.
        for (key, sub_value) in object {
            let len = self.push_key(key);
            self.reveal_value(sub_value)?;
            self.path.truncate(len);
        }

        self.leave_container();
        Ok(())
    }

    fn reveal_sd_claim(
        &mut self,
        sd_claim: &serde_json::Value,
    ) -> Result<Vec<(String, serde_json::Value)>, RevealError> {
        let hashes = sd_claim
            .as_array()
            .ok_or(RevealError::SdClaimValueNotArray)?;

        let mut found_disclosures = vec![];

        for disclosure_hash in hashes {
            let disclosure_hash = disclosure_hash
                .as_str()
                .ok_or(RevealError::InvalidDisclosureHash)?;

            let Some(index) = self.disclosures.get_index_of(disclosure_hash) else {
                continue;
            };

            let disclosure = self.disclosures[index].disclosure;
            match &disclosure.desc {
                DisclosureDescription::ArrayItem(_) => {
                    return Err(RevealError::ExpectedObjectEntryDisclosure)
                }
                DisclosureDescription::ObjectEntry { key, value } => {
                    let len = self.push_key(key);
                    self.bind(index)?;
                    self.path.truncate(len);

                    found_disclosures.push((key.clone(), value.clone()))
                }
            }
        }

        Ok(found_disclosures)
    }
}

fn as_concealed_array_item(item: &serde_json::Value) -> Option<&str> {
    let obj = item.as_object()?;

    if obj.len() != 1 {
        return None;
    }

    obj.get(ARRAY_CLAIM_ITEM_PROPERTY_NAME)?.as_str()
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use std::sync::LazyLock;

    use crate::SdJwt;

    const SD_JWT: &str = concat!(
        "eyJhbGciOiAiRVMyNTYifQ.eyJfc2QiOiBbIkM5aW5wNllvUmFFWFI0Mjd6WUpQN1Fya",
        "zFXSF84YmR3T0FfWVVyVW5HUVUiLCAiS3VldDF5QWEwSElRdlluT1ZkNTloY1ZpTzlVZ",
        "zZKMmtTZnFZUkJlb3d2RSIsICJNTWxkT0ZGekIyZDB1bWxtcFRJYUdlcmhXZFVfUHBZZ",
        "kx2S2hoX2ZfOWFZIiwgIlg2WkFZT0lJMnZQTjQwVjd4RXhad1Z3ejd5Um1MTmNWd3Q1R",
        "Ew4Ukx2NGciLCAiWTM0em1JbzBRTExPdGRNcFhHd2pCZ0x2cjE3eUVoaFlUMEZHb2ZSL",
        "WFJRSIsICJmeUdwMFdUd3dQdjJKRFFsbjFsU2lhZW9iWnNNV0ExMGJRNTk4OS05RFRzI",
        "iwgIm9tbUZBaWNWVDhMR0hDQjB1eXd4N2ZZdW8zTUhZS08xNWN6LVJaRVlNNVEiLCAic",
        "zBCS1lzTFd4UVFlVTh0VmxsdE03TUtzSVJUckVJYTFQa0ptcXhCQmY1VSJdLCAiaXNzI",
        "jogImh0dHBzOi8vZXhhbXBsZS5jb20vaXNzdWVyIiwgImlhdCI6IDE2ODMwMDAwMDAsI",
        "CJleHAiOiAxODgzMDAwMDAwLCAiYWRkcmVzcyI6IHsiX3NkIjogWyI2YVVoelloWjdTS",
        "jFrVm1hZ1FBTzN1MkVUTjJDQzFhSGhlWnBLbmFGMF9FIiwgIkF6TGxGb2JrSjJ4aWF1c",
        "FJFUHlvSnotOS1OU2xkQjZDZ2pyN2ZVeW9IemciLCAiUHp6Y1Z1MHFiTXVCR1NqdWxmZ",
        "Xd6a2VzRDl6dXRPRXhuNUVXTndrclEtayIsICJiMkRrdzBqY0lGOXJHZzhfUEY4WmN2b",
        "mNXN3p3Wmo1cnlCV3ZYZnJwemVrIiwgImNQWUpISVo4VnUtZjlDQ3lWdWIyVWZnRWs4a",
        "nZ2WGV6d0sxcF9KbmVlWFEiLCAiZ2xUM2hyU1U3ZlNXZ3dGNVVEWm1Xd0JUdzMyZ25Vb",
        "GRJaGk4aEdWQ2FWNCIsICJydkpkNmlxNlQ1ZWptc0JNb0d3dU5YaDlxQUFGQVRBY2k0M",
        "G9pZEVlVnNBIiwgInVOSG9XWWhYc1poVkpDTkUyRHF5LXpxdDd0NjlnSkt5NVFhRnY3R",
        "3JNWDQiXX0sICJfc2RfYWxnIjogInNoYS0yNTYifQ.rFsowW-KSZe7EITlWsGajR9nnG",
        "BLlQ78qgtdGIZg3FZuZnxtapP0H8CUMnffJAwPQJmGnpFpulTkLWHiI1kMmw~WyJHMDJ",
        "OU3JRZmpGWFE3SW8wOXN5YWpBIiwgInJlZ2lvbiIsICJcdTZlMmZcdTUzM2EiXQ~WyJs",
        "a2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgImNvdW50cnkiLCAiSlAiXQ~"
    );

    static DISCLOSED_CLAIMS: LazyLock<serde_json::Value> = LazyLock::new(|| {
        json!({
            "iss": "https://example.com/issuer",
            "iat": 1683000000,
            "exp": 1883000000,
            // "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
            // "given_name": "太郎",
            // "family_name": "山田",
            // "email": "\"unusual email address\"@example.jp",
            // "phone_number": "+81-80-1234-5678",
            "address": {
                // "street_address": "東京都港区芝公園４丁目２−８",
                // "locality": "東京都",
                "region": "港区",
                "country": "JP"
            },
            // "birthdate": "1940-01-01"
        })
    });

    #[test]
    fn disclose() {
        let sd_jwt = SdJwt::new(SD_JWT).unwrap();
        let decoded = sd_jwt.decode().unwrap();
        let disclosed = decoded.reveal_any().unwrap();
        let output = serde_json::to_value(disclosed.claims()).unwrap();
        assert_eq!(output, *DISCLOSED_CLAIMS)
    }
}
