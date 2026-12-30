mod credential;
pub use credential::*;

mod presentation;
pub use presentation::*;

/// Error that can occur when decoding a JOSE VC or VP.
#[derive(Debug, thiserror::Error)]
pub enum JoseDecodeError {
    /// JWS error.
    #[error(transparent)]
    JWS(#[from] ssi_jws::DecodeError),

    /// JSON payload error.
    #[error(transparent)]
    JSON(#[from] serde_json::Error),
}

pub const MEDIA_TYPE_VC_JWT: &str = "application/vc+jwt";

pub const MEDIA_TYPE_VP_JWT: &str = "application/vp+jwt";

#[cfg(test)]
mod tests {
    use serde_json::json;
    use ssi_claims_core::{
        chrono, ClaimsValidity, Invalid, InvalidClaims, ValidateClaims, VerificationParameters,
    };
    use ssi_jwk::JWK;
    use ssi_jws::JwsPayload;

    use crate::{JoseVc, JoseVp};

    const NOW: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

    /// Payload type that keeps none of the JWT claims when decoded.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct WithoutJwtClaims {
        #[serde(rename = "type")]
        types: Vec<String>,
    }

    impl<E, P> ValidateClaims<E, P> for WithoutJwtClaims {
        fn validate_claims(&self, _env: &E, _proof: &P) -> ClaimsValidity {
            Ok(())
        }
    }

    fn params(key: &JWK) -> VerificationParameters<&JWK> {
        VerificationParameters::from_resolver(key)
            .with_date_time("2025-01-01T00:00:00Z".parse().unwrap())
    }

    /// A JOSE VC or VP whose `exp`, `nbf` or `iat` is a little off is accepted
    /// only within the verifier's clock skew.
    #[async_std::test]
    async fn validity_claims_allow_the_clock_skew() {
        let key = JWK::generate_p256();

        for claims in [
            json!({ "type": ["VerifiableCredential"], "exp": NOW - 30 }),
            json!({ "type": ["VerifiableCredential"], "nbf": NOW + 30 }),
            json!({ "type": ["VerifiableCredential"], "iat": NOW + 30 }),
        ] {
            let jws = JoseVc(claims.clone()).sign(&key).await.unwrap();
            let with_skew =
                |seconds| params(&key).with_clock_skew(chrono::Duration::seconds(seconds));

            let vc = JoseVc::<WithoutJwtClaims>::decode(&jws).unwrap();
            assert!(vc.verify(with_skew(0)).await.unwrap().is_err(), "{claims}");
            assert_eq!(vc.verify(with_skew(60)).await.unwrap(), Ok(()), "{claims}");

            let vp = JoseVp::<WithoutJwtClaims>::decode(&jws).unwrap();
            assert!(vp.verify(with_skew(0)).await.unwrap().is_err(), "{claims}");
            assert_eq!(vp.verify(with_skew(60)).await.unwrap(), Ok(()), "{claims}");
        }
    }

    #[async_std::test]
    async fn validity_claims_are_read_from_the_signed_payload() {
        let key = JWK::generate_p256();

        for (claims, expected_expired) in [
            (
                json!({ "type": ["VerifiableCredential"], "exp": NOW - 10 }),
                true,
            ),
            (
                json!({ "type": ["VerifiableCredential"], "nbf": NOW + 10 }),
                false,
            ),
            (
                json!({ "type": ["VerifiableCredential"], "iat": NOW + 10 }),
                false,
            ),
        ] {
            let jws = JoseVc(claims).sign(&key).await.unwrap();

            let vc = JoseVc::<WithoutJwtClaims>::decode(&jws).unwrap();
            let result = vc.verify(params(&key)).await.unwrap();
            assert!(match result {
                Err(Invalid::Claims(InvalidClaims::Expired { .. })) => expected_expired,
                Err(Invalid::Claims(InvalidClaims::Premature { .. })) => !expected_expired,
                _ => false,
            });

            let vp = JoseVp::<WithoutJwtClaims>::decode(&jws).unwrap();
            let result = vp.verify(params(&key)).await.unwrap();
            assert!(match result {
                Err(Invalid::Claims(InvalidClaims::Expired { .. })) => expected_expired,
                Err(Invalid::Claims(InvalidClaims::Premature { .. })) => !expected_expired,
                _ => false,
            });
        }
    }
}
