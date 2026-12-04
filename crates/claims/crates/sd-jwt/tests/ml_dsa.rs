//! SD-JWT issuance, disclosure and verification with ML-DSA (FIPS 204) keys.
#![cfg(feature = "ml-dsa")]
use serde::{Deserialize, Serialize};
use ssi_claims_core::{ValidateClaims, VerificationParameters};
use ssi_core::json_pointer;
use ssi_jwk::{Algorithm, JWK};
use ssi_jwt::{ClaimSet, JWTClaims};
use ssi_sd_jwt::*;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct BaseClaims {
    property0: Option<String>,
    property1: Option<String>,
}

impl ClaimSet for BaseClaims {}
impl<E, P> ValidateClaims<E, P> for BaseClaims {}

async fn full_pathway(jwk: JWK, algorithm: Algorithm) {
    let base_claims = JWTClaims::builder()
        .sub("user")
        .with_private_claims(BaseClaims {
            property0: Some("value0".to_owned()),
            property1: Some("value1".to_owned()),
        })
        .unwrap();

    let sd_jwt = base_claims
        .conceal_and_sign(
            SdAlg::Sha256,
            &[json_pointer!("/property0"), json_pointer!("/property1")],
            &jwk,
        )
        .await
        .unwrap();

    // The issuer-signed JWT uses the key's ML-DSA parameter set.
    let decoded = sd_jwt.decode().unwrap();
    assert_eq!(decoded.jwt.header().algorithm, algorithm);

    // Verify using only the public key.
    let public_jwk = jwk.to_public();
    let params = VerificationParameters::from_resolver(&public_jwk);

    let (mut revealed, verification) = sd_jwt
        .decode_reveal_verify::<BaseClaims, _>(&params)
        .await
        .unwrap();

    assert_eq!(verification, Ok(()));
    assert_eq!(*revealed.claims(), base_claims);

    // Retain only the `property1` property disclosure.
    revealed.retain(&[json_pointer!("/property1")]);

    let sd_jwt = revealed.into_encoded();

    let (revealed, verification) = sd_jwt
        .decode_reveal_verify::<BaseClaims, _>(&params)
        .await
        .unwrap();

    assert_eq!(verification, Ok(()));
    assert_eq!(
        *revealed.claims(),
        JWTClaims::builder()
            .sub("user")
            .with_private_claims(BaseClaims {
                property0: None, // concealed
                property1: Some("value1".to_owned()),
            })
            .unwrap()
    );

    // Verification fails with another key.
    let other_jwk = JWK::ml_dsa_from_seed(algorithm, &[42; 32]).unwrap();
    let other_params = VerificationParameters::from_resolver(&other_jwk);
    let (_, verification) = sd_jwt
        .decode_reveal_verify::<BaseClaims, _>(&other_params)
        .await
        .unwrap();
    assert!(verification.is_err());
}

#[async_std::test]
async fn full_pathway_ml_dsa_44() {
    full_pathway(JWK::generate_ml_dsa_44(), Algorithm::MlDsa44).await
}

#[async_std::test]
async fn full_pathway_ml_dsa_65() {
    full_pathway(JWK::generate_ml_dsa_65(), Algorithm::MlDsa65).await
}

#[async_std::test]
async fn full_pathway_ml_dsa_87() {
    full_pathway(JWK::generate_ml_dsa_87(), Algorithm::MlDsa87).await
}
