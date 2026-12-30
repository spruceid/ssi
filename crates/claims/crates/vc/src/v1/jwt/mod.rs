use serde::{de::DeserializeOwned, Serialize};
use ssi_data_integrity::{CryptographicSuite, DataIntegrity};
use ssi_jwt::{ClaimSet, RegisteredClaims};

mod decode;
mod encode;

pub use decode::*;
pub use encode::*;

/// Names of the credential properties that hold the validity period, which
/// the JWT claims `nbf` and `exp` map to.
///
/// They depend on the data model version: `issuanceDate`/`expirationDate` in
/// VC Data Model 1.1, `validFrom`/`validUntil` in 2.0. The properties of the
/// other version are left as they are.
struct ValidityProperties {
    start: &'static str,
    end: &'static str,
}

impl ValidityProperties {
    /// Picks the properties from the first entry of the credential's
    /// `@context`, which names the data model version.
    fn of(credential: &json_syntax::Object) -> Self {
        let first_context = credential
            .get("@context")
            .next()
            .and_then(|context| match context {
                json_syntax::Value::Array(entries) => entries.first(),
                value => Some(value),
            })
            .and_then(json_syntax::Value::as_str);

        if first_context == Some(crate::v2::CREDENTIALS_V2_CONTEXT_IRI.as_str()) {
            Self {
                start: "validFrom",
                end: "validUntil",
            }
        } else {
            Self {
                start: "issuanceDate",
                end: "expirationDate",
            }
        }
    }
}

pub trait FromJwtClaims: Sized {
    type Error;

    fn from_jwt_claims(jwt: impl ClaimSet) -> Result<Self, Self::Error>;
}

pub trait ToJwtClaims {
    type Error;

    fn to_jwt_claims(&self) -> Result<RegisteredClaims, Self::Error>;
}

impl<S> FromJwtClaims for DataIntegrity<super::SpecializedJsonCredential, S>
where
    S: CryptographicSuite + TryFrom<ssi_data_integrity::Type>,
    S::VerificationMethod: DeserializeOwned,
    S::ProofOptions: DeserializeOwned,
    S::Signature: DeserializeOwned,
{
    type Error = JwtVcDecodeError;

    /// Decodes a verifiable credential from the claims of a JWT following the
    /// standard [JWT-VC encoding].
    ///
    /// [JWT-VC encoding]: <https://www.w3.org/TR/vc-data-model/#jwt-encoding>
    fn from_jwt_claims(jwt: impl ClaimSet) -> Result<Self, JwtVcDecodeError> {
        decode_jwt_vc_claims(jwt)
    }
}

impl<S: CryptographicSuite> ToJwtClaims for DataIntegrity<super::SpecializedJsonCredential, S>
where
    S::VerificationMethod: Serialize,
    S::ProofOptions: Serialize,
    S::Signature: Serialize,
{
    type Error = JwtVcEncodeError;

    /// Encodes this verifiable credential into the claims of a JWT following
    /// the standard [JWT-VC encoding].
    ///
    /// [JWT-VC encoding]: <https://www.w3.org/TR/vc-data-model/#jwt-encoding>
    fn to_jwt_claims(&self) -> Result<RegisteredClaims, JwtVcEncodeError> {
        encode_jwt_vc_claims(self)
    }
}

impl ToJwtClaims for super::SpecializedJsonCredential {
    type Error = JwtVcEncodeError;

    /// Encodes this credential into the claims of a JWT following the standard
    /// [JWT-VC encoding].
    ///
    /// [JWT-VC encoding]: <https://www.w3.org/TR/vc-data-model/#jwt-encoding>
    fn to_jwt_claims(&self) -> Result<RegisteredClaims, JwtVcEncodeError> {
        encode_jwt_vc_claims(self)
    }
}

impl<C: DeserializeOwned, S> FromJwtClaims for DataIntegrity<super::JsonPresentation<C>, S>
where
    S: CryptographicSuite + TryFrom<ssi_data_integrity::Type>,
    S::VerificationMethod: DeserializeOwned,
    S::ProofOptions: DeserializeOwned,
    S::Signature: DeserializeOwned,
{
    type Error = JwtVpDecodeError;

    /// Decodes a verifiable presentation from the claims of a JWT following the
    /// standard [JWT-VP encoding].
    ///
    /// [JWT-VP encoding]: <https://www.w3.org/TR/vc-data-model/#jwt-encoding>
    fn from_jwt_claims(jwt: impl ClaimSet) -> Result<Self, JwtVpDecodeError> {
        decode_jwt_vp_claims(jwt)
    }
}

impl<C: Serialize, S: CryptographicSuite> ToJwtClaims
    for DataIntegrity<super::JsonPresentation<C>, S>
where
    S::VerificationMethod: Serialize,
    S::ProofOptions: Serialize,
    S::Signature: Serialize,
{
    type Error = JwtVpEncodeError;

    /// Encodes this verifiable presentation into the claims of a JWT following
    /// the standard [JWT-VP encoding].
    ///
    /// [JWT-VP encoding]: <https://www.w3.org/TR/vc-data-model/#jwt-encoding>
    fn to_jwt_claims(&self) -> Result<RegisteredClaims, JwtVpEncodeError> {
        encode_jwt_vp_claims(self)
    }
}

impl<C: Serialize> ToJwtClaims for super::JsonPresentation<C> {
    type Error = JwtVpEncodeError;

    /// Encodes this presentation into the claims of a JWT following the
    /// standard [JWT-VP encoding].
    ///
    /// [JWT-VP encoding]: <https://www.w3.org/TR/vc-data-model/#jwt-encoding>
    fn to_jwt_claims(&self) -> Result<RegisteredClaims, JwtVpEncodeError> {
        encode_jwt_vp_claims(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::Credential;
    use serde_json::json;
    use ssi_claims_core::{InvalidClaims, ValidateClaims, VerificationParameters};
    use ssi_jwt::{AnyClaims, ExpirationTime, NotBefore};

    const NBF: i64 = 946_684_800; // 2000-01-01T00:00:00Z
    const EXP: i64 = NBF + 3600; // 2000-01-01T01:00:00Z

    fn jwt_claims(context: &str) -> AnyClaims {
        serde_json::from_value(json!({
            "iss": "https://issuer.example",
            "nbf": NBF,
            "exp": EXP,
            "vc": {
                "@context": [context],
                "type": ["VerifiableCredential"],
                "credentialSubject": { "id": "did:example:subject" }
            }
        }))
        .unwrap()
    }

    #[test]
    fn decode_v1_maps_exp_to_expiration_date() {
        let value: serde_json::Value =
            decode_jwt_vc_claims(jwt_claims(crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str()))
                .unwrap();
        assert_eq!(value["expirationDate"], "2000-01-01T01:00:00Z");
        assert_eq!(value["issuanceDate"], "2000-01-01T00:00:00Z");
        assert!(value["credentialSubject"].get("expirationDate").is_none());
    }

    #[test]
    fn decode_v2_maps_exp_to_valid_until() {
        let value: serde_json::Value =
            decode_jwt_vc_claims(jwt_claims(crate::v2::CREDENTIALS_V2_CONTEXT_IRI.as_str()))
                .unwrap();
        assert_eq!(value["validUntil"], "2000-01-01T01:00:00Z");
        assert_eq!(value["validFrom"], "2000-01-01T00:00:00Z");
        assert!(value.get("expirationDate").is_none());
        assert!(value.get("issuanceDate").is_none());
        assert!(value["credentialSubject"].get("expirationDate").is_none());
    }

    #[test]
    fn decoded_credential_keeps_expiry() {
        let vc: crate::v1::JsonCredential =
            decode_jwt_vc_claims(jwt_claims(crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str()))
                .unwrap();
        assert!(vc.expiration_date().is_some());

        let params = VerificationParameters::from_resolver(());
        assert!(matches!(
            vc.validate_claims(&params, &()),
            Err(InvalidClaims::Expired { .. })
        ));
    }

    #[test]
    fn encode_maps_expiration_date_to_exp() {
        let vc: crate::v1::JsonCredential = serde_json::from_value(json!({
            "@context": [crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str()],
            "type": ["VerifiableCredential"],
            "issuer": "https://issuer.example",
            "issuanceDate": "2000-01-01T00:00:00Z",
            "expirationDate": "2000-01-01T01:00:00Z",
            "credentialSubject": { "id": "did:example:subject" }
        }))
        .unwrap();

        let claims = vc.to_jwt_claims().unwrap();
        assert_eq!(
            claims.get::<ExpirationTime>().unwrap().0.as_seconds(),
            EXP as f64
        );
        assert_eq!(
            claims.get::<NotBefore>().unwrap().0.as_seconds(),
            NBF as f64
        );

        let ssi_jwt::VerifiableCredential(inner) = claims
            .get::<ssi_jwt::VerifiableCredential>()
            .unwrap()
            .clone();
        let inner = inner.into_object().unwrap();
        assert!(inner.get("expirationDate").next().is_none());

        // Decoding the claims gives the expiry back.
        let decoded: crate::v1::JsonCredential = decode_jwt_vc_claims(claims).unwrap();
        assert_eq!(decoded.expiration_date(), vc.expiration_date());
    }

    #[test]
    fn encode_maps_valid_until_to_exp() {
        let vc = json!({
            "@context": [crate::v2::CREDENTIALS_V2_CONTEXT_IRI.as_str()],
            "type": ["VerifiableCredential"],
            "issuer": "https://issuer.example",
            "validFrom": "2000-01-01T00:00:00Z",
            "validUntil": "2000-01-01T01:00:00Z",
            "credentialSubject": { "id": "did:example:subject" }
        });

        let claims = encode_jwt_vc_claims(&vc).unwrap();
        assert_eq!(
            claims.get::<ExpirationTime>().unwrap().0.as_seconds(),
            EXP as f64
        );
        assert_eq!(
            claims.get::<NotBefore>().unwrap().0.as_seconds(),
            NBF as f64
        );

        let decoded: serde_json::Value = decode_jwt_vc_claims(claims).unwrap();
        assert_eq!(decoded["validUntil"], "2000-01-01T01:00:00Z");
        assert_eq!(decoded["validFrom"], "2000-01-01T00:00:00Z");
    }

    #[test]
    fn decode_prefers_nbf_over_iat() {
        for (context, property) in [
            (
                crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str(),
                "issuanceDate",
            ),
            (crate::v2::CREDENTIALS_V2_CONTEXT_IRI.as_str(), "validFrom"),
        ] {
            let mut claims = jwt_claims(context);
            claims.set("iat".into(), json!(NBF - 3600));
            let value: serde_json::Value = decode_jwt_vc_claims(claims).unwrap();
            assert_eq!(value[property], "2000-01-01T00:00:00Z");
        }
    }

    #[test]
    fn decode_uses_iat_without_nbf() {
        let mut claims = jwt_claims(crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str());
        claims.remove("nbf");
        claims.set("iat".into(), json!(NBF - 3600));
        let value: serde_json::Value = decode_jwt_vc_claims(claims).unwrap();
        assert_eq!(value["issuanceDate"], "1999-12-31T23:00:00Z");
    }

    #[test]
    fn decode_presentation_prefers_nbf_over_iat() {
        let claims: AnyClaims = serde_json::from_value(json!({
            "iss": "did:example:holder",
            "iat": NBF - 3600,
            "nbf": NBF,
            "vp": {
                "@context": [crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str()],
                "type": ["VerifiablePresentation"]
            }
        }))
        .unwrap();
        let value: serde_json::Value = decode_jwt_vp_claims(claims).unwrap();
        assert_eq!(value["issuanceDate"], "2000-01-01T00:00:00Z");
    }

    /// Encodes `credential` and returns the `exp` and `nbf` claims (in
    /// seconds) and the credential left in the `vc` claim.
    fn encode(credential: serde_json::Value) -> (Option<f64>, Option<f64>, serde_json::Value) {
        let claims = encode_jwt_vc_claims(&credential).unwrap();
        let exp = claims.get::<ExpirationTime>().map(|t| t.0.as_seconds());
        let nbf = claims.get::<NotBefore>().map(|t| t.0.as_seconds());
        let ssi_jwt::VerifiableCredential(vc) = claims
            .get::<ssi_jwt::VerifiableCredential>()
            .unwrap()
            .clone();
        (exp, nbf, serde_json::to_value(vc).unwrap())
    }

    #[test]
    fn encode_v1_leaves_v2_properties_alone() {
        let (exp, nbf, vc) = encode(json!({
            "@context": [crate::v1::CREDENTIALS_V1_CONTEXT_IRI.as_str()],
            "type": ["VerifiableCredential"],
            "issuanceDate": "2000-01-01T00:00:00Z",
            "expirationDate": "2000-01-01T01:00:00Z",
            "validFrom": "2030-01-01T00:00:00Z",
            "validUntil": "not a date",
            "credentialSubject": { "id": "did:example:subject" }
        }));
        assert_eq!(exp, Some(EXP as f64));
        assert_eq!(nbf, Some(NBF as f64));
        assert!(vc.get("expirationDate").is_none());
        assert!(vc.get("issuanceDate").is_none());
        assert_eq!(vc["validFrom"], "2030-01-01T00:00:00Z");
        assert_eq!(vc["validUntil"], "not a date");
    }

    #[test]
    fn encode_v2_leaves_v1_properties_alone() {
        let (exp, nbf, vc) = encode(json!({
            "@context": [crate::v2::CREDENTIALS_V2_CONTEXT_IRI.as_str()],
            "type": ["VerifiableCredential"],
            "validFrom": "2000-01-01T00:00:00Z",
            "validUntil": "2000-01-01T01:00:00Z",
            "issuanceDate": "2030-01-01T00:00:00Z",
            "expirationDate": "2030-01-01T01:00:00Z",
            "credentialSubject": { "id": "did:example:subject" }
        }));
        assert_eq!(exp, Some(EXP as f64));
        assert_eq!(nbf, Some(NBF as f64));
        assert!(vc.get("validUntil").is_none());
        assert!(vc.get("validFrom").is_none());
        assert_eq!(vc["issuanceDate"], "2030-01-01T00:00:00Z");
        assert_eq!(vc["expirationDate"], "2030-01-01T01:00:00Z");
    }
}
