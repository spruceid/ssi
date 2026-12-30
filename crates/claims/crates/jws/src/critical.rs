//! Processing of the `crit` (critical) header parameter.
//!
//! See: <https://www.rfc-editor.org/rfc/rfc7515#section-4.1.11>
use serde::{Deserialize, Deserializer};

use crate::Header;

/// Header parameter names defined by RFC 7515 for JWS.
///
/// RFC 7515 §4.1.11 forbids these names in `crit`.
pub const REGISTERED_HEADER_PARAMETERS: [&str; 11] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// Extension header parameters this crate processes itself.
///
/// Every decoder accepts these in `crit`. `b64` (RFC 7797) selects whether
/// the payload is base64url-encoded.
pub const UNDERSTOOD_CRITICAL_EXTENSIONS: [&str; 1] = ["b64"];

/// Invalid `crit` header parameter.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CriticalHeaderError {
    /// `crit` is an empty list.
    #[error("`crit` is an empty list")]
    Empty,

    /// `crit` lists a header parameter defined by RFC 7515.
    #[error("`crit` lists `{0}`, a header parameter defined by RFC 7515")]
    Registered(String),

    /// `crit` lists the same name more than once.
    #[error("`crit` lists `{0}` more than once")]
    Duplicate(String),

    /// `crit` lists an extension the decoder was not told it understands.
    #[error("`crit` lists `{0}`, an extension this decoder does not understand")]
    Unknown(String),

    /// `crit` lists a name that is not in the protected header.
    #[error("`crit` lists `{0}`, which is missing from the protected header")]
    Missing(String),

    /// The header sets `b64` to `false` but `crit` does not list `b64`.
    ///
    /// RFC 7797 §6 requires `crit` to list `b64` so that a decoder that does
    /// not implement RFC 7797 refuses the JWS instead of reading the
    /// unencoded payload as base64url.
    #[error("`b64` is `false` but `crit` does not list `b64`")]
    UnencodedPayloadNotCritical,
}

impl Header {
    /// Checks the `crit` header parameter against RFC 7515 §4.1.11.
    ///
    /// `extensions` names the extension header parameters the caller
    /// understands and processes, in addition to
    /// [`UNDERSTOOD_CRITICAL_EXTENSIONS`]. A header without `crit` passes.
    ///
    /// Fails if `crit` is empty, lists a name more than once, lists a name
    /// from [`REGISTERED_HEADER_PARAMETERS`], lists a name that is not
    /// understood, or lists a name the header does not contain.
    ///
    /// Also fails if `b64` is `false` and `crit` does not list `b64`
    /// (RFC 7797 §6). `b64: true` without `crit` is accepted: it selects the
    /// RFC 7515 encoding, so every decoder reads the payload the same way.
    pub fn check_critical(&self, extensions: &[&str]) -> Result<(), CriticalHeaderError> {
        if self.base64urlencode_payload == Some(false)
            && !self.critical.iter().flatten().any(|name| name == "b64")
        {
            return Err(CriticalHeaderError::UnencodedPayloadNotCritical);
        }

        let Some(critical) = &self.critical else {
            return Ok(());
        };

        if critical.is_empty() {
            return Err(CriticalHeaderError::Empty);
        }

        for (i, name) in critical.iter().enumerate() {
            let name = name.as_str();

            if REGISTERED_HEADER_PARAMETERS.contains(&name) {
                return Err(CriticalHeaderError::Registered(name.to_owned()));
            }

            if critical[..i].iter().any(|n| n == name) {
                return Err(CriticalHeaderError::Duplicate(name.to_owned()));
            }

            if !UNDERSTOOD_CRITICAL_EXTENSIONS.contains(&name) && !extensions.contains(&name) {
                return Err(CriticalHeaderError::Unknown(name.to_owned()));
            }

            if !self.has_extension_parameter(name) {
                return Err(CriticalHeaderError::Missing(name.to_owned()));
            }
        }

        Ok(())
    }

    /// Checks whether the header contains the given extension parameter.
    ///
    /// Names from [`REGISTERED_HEADER_PARAMETERS`] are not looked up.
    fn has_extension_parameter(&self, name: &str) -> bool {
        match name {
            "b64" => self.base64urlencode_payload.is_some(),
            _ => self.additional_parameters.contains_key(name),
        }
    }
}

/// Deserializes a `crit` value that is present in the header.
///
/// Used with `#[serde(default)]`: an absent `crit` gives `None`, and any value
/// other than an array of strings (`null` included) is an error.
pub(crate) fn deserialize_critical<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_jws_parts, DecodeError, Error, JwsSlice};
    use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};

    /// Builds a compact JWS with the given header JSON and a dummy signature.
    fn compact(header_json: &str) -> String {
        format!(
            "{}.{}.{}",
            BASE64_URL_SAFE_NO_PAD.encode(header_json),
            BASE64_URL_SAFE_NO_PAD.encode("payload"),
            BASE64_URL_SAFE_NO_PAD.encode("signature")
        )
    }

    fn decode(header_json: &str) -> Result<(), DecodeError> {
        let jws = compact(header_json);
        JwsSlice::new(&jws).unwrap().decode().map(|_| ())
    }

    fn critical_error(header_json: &str) -> CriticalHeaderError {
        match decode(header_json) {
            Err(DecodeError::Critical(e)) => e,
            other => panic!("expected a `crit` error, got {other:?}"),
        }
    }

    #[test]
    fn refuses_unknown_extension() {
        assert_eq!(
            critical_error(
                r#"{"alg":"ES256","crit":["urn:example:unknown"],"urn:example:unknown":1}"#
            ),
            CriticalHeaderError::Unknown("urn:example:unknown".to_owned())
        );
    }

    #[test]
    fn refuses_empty_list() {
        assert_eq!(
            critical_error(r#"{"alg":"ES256","crit":[]}"#),
            CriticalHeaderError::Empty
        );
    }

    #[test]
    fn refuses_registered_names() {
        for name in REGISTERED_HEADER_PARAMETERS {
            let header = format!(r#"{{"alg":"ES256","crit":["{name}"]}}"#);
            assert_eq!(
                critical_error(&header),
                CriticalHeaderError::Registered(name.to_owned())
            );
        }
    }

    #[test]
    fn refuses_duplicates() {
        assert_eq!(
            critical_error(r#"{"alg":"ES256","b64":true,"crit":["b64","b64"]}"#),
            CriticalHeaderError::Duplicate("b64".to_owned())
        );
    }

    #[test]
    fn refuses_names_missing_from_header() {
        assert_eq!(
            critical_error(r#"{"alg":"ES256","crit":["b64"]}"#),
            CriticalHeaderError::Missing("b64".to_owned())
        );
    }

    #[test]
    fn refuses_values_other_than_string_arrays() {
        for crit in ["null", "\"b64\"", "[1]", "{}", "[\"b64\",null]"] {
            let header = format!(r#"{{"alg":"ES256","b64":true,"crit":{crit}}}"#);
            assert!(
                matches!(decode(&header), Err(DecodeError::Header(_))),
                "crit = {crit}"
            );
        }
    }

    #[test]
    fn refuses_unencoded_payload_without_crit() {
        for header in [
            r#"{"alg":"ES256","b64":false}"#,
            r#"{"alg":"ES256","b64":false,"crit":["urn:example:ext"],"urn:example:ext":1}"#,
        ] {
            let jws = compact(header);
            let result = JwsSlice::new(&jws)
                .unwrap()
                .decode_with_extensions(&["urn:example:ext"])
                .map(|_| ());
            assert!(
                matches!(
                    result,
                    Err(DecodeError::Critical(
                        CriticalHeaderError::UnencodedPayloadNotCritical
                    ))
                ),
                "{header}: {result:?}"
            );
        }
        // `b64: true` reads the payload as RFC 7515 does, with or without `crit`.
        decode(r#"{"alg":"ES256","b64":true}"#).unwrap();
    }

    #[test]
    fn accepts_b64() {
        decode(r#"{"alg":"ES256","b64":true,"crit":["b64"]}"#).unwrap();
        decode(r#"{"alg":"ES256","b64":false,"crit":["b64"]}"#).unwrap();
    }

    #[test]
    fn accepts_registered_extensions() {
        let jws = compact(r#"{"alg":"ES256","crit":["urn:example:ext"],"urn:example:ext":1}"#);
        let jws = JwsSlice::new(&jws).unwrap();
        jws.decode().unwrap_err();
        jws.decode_with_extensions(&["urn:example:ext"]).unwrap();
        // Registering an extension does not lift the other rules.
        let jws = compact(r#"{"alg":"ES256","crit":["urn:example:ext"]}"#);
        assert!(matches!(
            JwsSlice::new(&jws)
                .unwrap()
                .decode_with_extensions(&["urn:example:ext"]),
            Err(DecodeError::Critical(CriticalHeaderError::Missing(_)))
        ));
    }

    #[test]
    fn decode_jws_parts_checks_crit() {
        let parts = |header_json: &str| {
            let header = BASE64_URL_SAFE_NO_PAD.encode(header_json);
            let signature = BASE64_URL_SAFE_NO_PAD.encode("signature");
            decode_jws_parts(&header, b"cGF5bG9hZA", &signature).map(|_| ())
        };
        assert!(matches!(
            parts(r#"{"alg":"ES256","crit":["urn:example:unknown"],"urn:example:unknown":1}"#),
            Err(Error::UnknownCriticalHeader)
        ));
        assert!(matches!(
            parts(r#"{"alg":"ES256","crit":[]}"#),
            Err(Error::InvalidCriticalHeader)
        ));
        assert!(matches!(
            parts(r#"{"alg":"ES256","crit":["b64"]}"#),
            Err(Error::InvalidCriticalHeader)
        ));
        assert!(matches!(
            parts(r#"{"alg":"ES256","b64":false}"#),
            Err(Error::InvalidCriticalHeader)
        ));
        parts(r#"{"alg":"ES256","b64":true,"crit":["b64"]}"#).unwrap();
    }

    /// Every way this crate produces a `b64: false` JWS with `crit: ["b64"]`
    /// must verify with this crate's own decoders.
    #[test]
    #[cfg(feature = "secp256r1")]
    fn own_unencoded_payload_output_verifies() {
        use crate::{
            complete_sign_unencoded_payload, detached_sign_unencoded_payload, detached_verify,
            prepare_detached_unencoded_payload, sign_bytes, sign_bytes_b64, verify_bytes,
            JwsString,
        };
        use ssi_jwk::{Algorithm, JWK};

        let key = JWK::generate_p256();
        let payload = b"payload bytes, not base64url";

        let jws = detached_sign_unencoded_payload(Algorithm::ES256, payload, &key).unwrap();
        let header = detached_verify(&jws, payload, &key).unwrap();
        assert_eq!(header.critical.as_deref(), Some(&["b64".to_owned()][..]));
        assert_eq!(header.base64urlencode_payload, Some(false));
        detached_verify(&jws, b"other payload", &key).unwrap_err();

        let (header, signing_input) =
            prepare_detached_unencoded_payload(Algorithm::ES256, payload).unwrap();
        let signature = sign_bytes_b64(Algorithm::ES256, &signing_input, &key).unwrap();
        let jws = complete_sign_unencoded_payload(&header, &signature).unwrap();
        detached_verify(&jws, payload, &key).unwrap();

        let header = Header::new_unencoded(Algorithm::ES256, None);
        let signature = sign_bytes(
            Algorithm::ES256,
            &header.encode_signing_bytes(payload),
            &key,
        )
        .unwrap();
        let jws = JwsString::encode_detached(header, &signature);
        let decoded = jws.decode().unwrap();
        let header = &decoded.signing_bytes.header;
        verify_bytes(
            header.algorithm,
            &header.encode_signing_bytes(payload),
            &key,
            &decoded.signature,
        )
        .unwrap();
    }

    #[test]
    #[cfg(feature = "secp256r1")]
    fn verify_with_extensions_accepts_listed_extensions() {
        use crate::JwsBuf;
        use ssi_jwk::{Algorithm, JWK};

        let key = JWK::generate_p256();
        let mut header = Header {
            algorithm: Algorithm::ES256,
            critical: Some(vec!["urn:example:ext".to_owned()]),
            ..Default::default()
        };
        header
            .additional_parameters
            .insert("urn:example:ext".to_owned(), true.into());
        let signing_bytes = header.encode_signing_bytes(b"payload");
        let signature = crate::sign_bytes(Algorithm::ES256, &signing_bytes, &key).unwrap();
        let jws =
            JwsBuf::encode_from_signing_bytes_and_signature(signing_bytes, &signature).unwrap();

        async_std::task::block_on(async {
            assert!(jws.verify(&key).await.is_err());
            assert_eq!(
                jws.verify_with_extensions(&key, &["urn:example:ext"])
                    .await
                    .unwrap(),
                Ok(())
            );
        });
    }

    #[test]
    fn serializes_without_crit_when_absent() {
        let header = Header::default();
        assert!(!header.to_json_string().contains("crit"));
        let decoded = Header::decode(header.encode().as_bytes()).unwrap();
        assert_eq!(decoded.critical, None);
    }
}
