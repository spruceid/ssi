//! A proof's `created` and `expires` dates are checked against the verifier's
//! date and time, allowing its clock skew.
#![cfg(all(feature = "w3c", feature = "secp256r1"))]

use serde_json::json;
use ssi_claims_core::chrono::{DateTime, Duration, Utc};
use ssi_claims_core::{Invalid, InvalidProof, VerificationParameters};
use ssi_data_integrity::{AnySuite, CryptographicSuite, DataIntegrityDocument, ProofOptions};
use ssi_dids::{AnyDidMethod, DIDKey, VerificationMethodDIDResolver};
use ssi_jwk::JWK;
use ssi_verification_methods::{AnyMethod, ReferenceOrOwned, SingleSecretSigner};

const CREATED: &str = "2025-01-01T00:00:00Z";
const EXPIRES: &str = "2025-02-01T00:00:00Z";

fn date(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

/// Signs a document with a proof created at [`CREATED`] that expires at
/// [`EXPIRES`], then verifies it at `now` with the given clock skew.
async fn verify_at(now: DateTime<Utc>, skew: Duration) -> Result<(), Invalid> {
    verify_proof_dates(CREATED, EXPIRES, now, skew).await
}

/// Signs a document with a proof that has the given `created` and `expires`
/// dates, then verifies it at `now` with the given clock skew.
async fn verify_proof_dates(
    created: &str,
    expires: &str,
    now: DateTime<Utc>,
    skew: Duration,
) -> Result<(), Invalid> {
    let jwk = JWK::generate_p256();
    let vm = DIDKey::generate_url(&jwk).unwrap();
    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());

    let document: DataIntegrityDocument = serde_json::from_value(json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": vm.did().as_str(),
        "credentialSubject": { "id": "did:example:subject" }
    }))
    .unwrap();

    let mut options = ProofOptions::from_method(ReferenceOrOwned::Reference(vm.into_iri()));
    options.created = Some(created.parse().unwrap());
    options.expires = Some(expires.parse().unwrap());

    let signed = AnySuite::EcdsaRdfc2019
        .sign(
            document,
            &resolver,
            SingleSecretSigner::new(jwk).into_local(),
            options,
        )
        .await
        .unwrap();

    let params = VerificationParameters::from_resolver(resolver)
        .with_date_time(now)
        .with_clock_skew(skew);
    signed.verify(params).await.unwrap()
}

#[async_std::test]
async fn proof_within_validity_period() {
    assert_eq!(
        verify_at(date("2025-01-15T00:00:00Z"), Duration::zero()).await,
        Ok(())
    );
}

#[async_std::test]
async fn expired_proof() {
    let at_expiry = date(EXPIRES);
    assert!(matches!(
        verify_at(at_expiry, Duration::zero()).await,
        Err(Invalid::Proof(InvalidProof::Expired { .. }))
    ));

    let after_expiry = at_expiry + Duration::seconds(30);
    assert!(matches!(
        verify_at(after_expiry, Duration::zero()).await,
        Err(Invalid::Proof(InvalidProof::Expired { .. }))
    ));
    assert_eq!(verify_at(after_expiry, Duration::seconds(60)).await, Ok(()));
}

#[async_std::test]
async fn proof_created_in_the_future() {
    let before_creation = date(CREATED) - Duration::seconds(30);
    assert!(matches!(
        verify_at(before_creation, Duration::zero()).await,
        Err(Invalid::Proof(InvalidProof::Premature { .. }))
    ));
    assert_eq!(
        verify_at(before_creation, Duration::seconds(60)).await,
        Ok(())
    );
}

/// Dates whose offset moves them out of the range of `DateTime<Utc>` are
/// refused.
#[async_std::test]
async fn proof_dates_out_of_range() {
    let now = date("2025-01-15T00:00:00Z");
    for (created, expires) in [
        ("262142-12-31T23:59:59-14:00", EXPIRES),
        (CREATED, "262142-12-31T23:59:59-14:00"),
        ("-262143-01-01T00:00:00+14:00", EXPIRES),
    ] {
        assert!(matches!(
            verify_proof_dates(created, expires, now, Duration::zero()).await,
            Err(Invalid::Proof(InvalidProof::Other(_)))
        ));
    }
}
