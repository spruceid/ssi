//! Validity period checks of `verify_concealed`, which only sees the claims
//! that are not concealed.
use std::sync::LazyLock;

use serde_json::json;
use ssi_claims_core::{Invalid, InvalidClaims, VerificationParameters};
use ssi_jwk::JWK;
use ssi_jwt::{AnyClaims, JWTClaims};
use ssi_sd_jwt::{json_pointer, SdAlg, SdJwtBuf};

static JWK: LazyLock<JWK> = LazyLock::new(JWK::generate_p256);

/// 2025-01-01T00:00:00Z.
const NOW: i64 = 1_735_689_600;

async fn verify_concealed(claims: serde_json::Value, skew_seconds: i64) -> Result<(), Invalid> {
    let mut payload = json!({ "iss": "https://issuer.example", "given_name": "Alice" });
    payload
        .as_object_mut()
        .unwrap()
        .extend(claims.as_object().unwrap().clone());
    // Kept as private claims so that out-of-range dates reach the payload.
    let claims = JWTClaims {
        registered: Default::default(),
        private: serde_json::from_value::<AnyClaims>(payload).unwrap(),
    };

    let sd_jwt = SdJwtBuf::conceal_and_sign(
        &claims,
        SdAlg::Sha256,
        &[json_pointer!("/given_name")],
        &*JWK,
    )
    .await
    .unwrap();

    let params = VerificationParameters::from_resolver(&*JWK)
        .with_date_time(ssi_claims_core::chrono::DateTime::from_timestamp(NOW, 0).unwrap())
        .with_clock_skew(ssi_claims_core::chrono::Duration::seconds(skew_seconds));
    let (_, verification) = sd_jwt.decode_verify_concealed(params).await.unwrap();
    verification
}

#[async_std::test]
async fn concealed_valid() {
    assert_eq!(verify_concealed(json!({}), 0).await, Ok(()));
    assert_eq!(
        verify_concealed(
            json!({ "iat": NOW - 10, "nbf": NOW - 10, "exp": NOW + 10 }),
            0
        )
        .await,
        Ok(())
    );
}

#[async_std::test]
async fn concealed_expired() {
    assert!(matches!(
        verify_concealed(json!({ "exp": NOW - 10 }), 0).await,
        Err(Invalid::Claims(InvalidClaims::Expired { .. }))
    ));
    assert_eq!(
        verify_concealed(json!({ "exp": NOW - 10 }), 60).await,
        Ok(())
    );
}

#[async_std::test]
async fn concealed_not_yet_valid() {
    for claim in ["nbf", "iat"] {
        assert!(matches!(
            verify_concealed(json!({ claim: NOW + 10 }), 0).await,
            Err(Invalid::Claims(InvalidClaims::Premature { .. }))
        ));
        assert_eq!(
            verify_concealed(json!({ claim: NOW + 10 }), 60).await,
            Ok(())
        );
    }
}

#[async_std::test]
async fn concealed_out_of_range_dates() {
    assert!(matches!(
        verify_concealed(json!({ "exp": 1e300 }), 0).await,
        Err(Invalid::Claims(InvalidClaims::Other(_)))
    ));
}
