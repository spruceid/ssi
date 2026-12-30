//! A proof's `created` and `expires` dates are checked against the verifier's
//! date and time, allowing its clock skew.
#![cfg(all(feature = "w3c", feature = "secp256r1"))]

use serde_json::json;
use ssi_claims_core::chrono::{DateTime, Duration, FixedOffset, NaiveDate, Utc};
use ssi_claims_core::{Invalid, InvalidProof, VerificationParameters};
use ssi_core::Lexical;
use ssi_data_integrity::{AnySuite, CryptographicSuite, DataIntegrityDocument, ProofOptions};
use ssi_dids::{AnyDidMethod, DIDKey, VerificationMethodDIDResolver};
use ssi_jwk::JWK;
use ssi_verification_methods::{AnyMethod, ReferenceOrOwned, SingleSecretSigner};
use xsd_types::DateTimeStamp;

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
/// refused. Built from their fields, not parsed, so the test does not depend on
/// which years the date parser accepts.
#[async_std::test]
async fn proof_dates_out_of_range() {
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
    let signed = AnySuite::EcdsaRdfc2019
        .sign(
            document,
            &resolver,
            SingleSecretSigner::new(jwk).into_local(),
            ProofOptions::from_method(ReferenceOrOwned::Reference(vm.into_iri())),
        )
        .await
        .unwrap();

    let params =
        VerificationParameters::from_resolver(()).with_date_time(date("2025-01-15T00:00:00Z"));
    let max = DateTimeStamp::new(
        NaiveDate::MAX.and_hms_opt(23, 59, 59).unwrap(),
        FixedOffset::west_opt(14 * 3600).unwrap(),
    );
    let min = DateTimeStamp::new(
        NaiveDate::MIN.and_hms_opt(0, 0, 0).unwrap(),
        FixedOffset::east_opt(14 * 3600).unwrap(),
    );

    for (created, expires) in [(Some(max), None), (None, Some(max)), (Some(min), None)] {
        let mut proof = signed.proofs[0].clone();
        proof.created = created.map(Lexical::new);
        proof.expires = expires.map(Lexical::new);
        assert!(matches!(
            proof.validate_validity_period(&params),
            Err(InvalidProof::Other(_))
        ));
    }
}

/// Signs a document twice: one proof without dates, one with the given
/// `expires` date. Returns the document with both proofs.
async fn sign_proof_set(
    expires: &str,
) -> (
    ssi_data_integrity::DataIntegrity<DataIntegrityDocument, AnySuite>,
    VerificationMethodDIDResolver<AnyDidMethod, AnyMethod>,
) {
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

    let sign = |expires: Option<&str>| {
        let mut options =
            ProofOptions::from_method(ReferenceOrOwned::Reference(vm.clone().into_iri()));
        options.created = Some(CREATED.parse().unwrap());
        options.expires = expires.map(|e| e.parse().unwrap());
        AnySuite::EcdsaRdfc2019.sign(
            document.clone(),
            &resolver,
            SingleSecretSigner::new(jwk.clone()).into_local(),
            options,
        )
    };

    let mut signed = sign(None).await.unwrap();
    let second = sign(Some(expires)).await.unwrap();
    signed.proofs.push(second.proofs[0].clone());
    (signed, resolver)
}

/// Every proof of a proof set is checked, not only the first.
#[async_std::test]
async fn expired_second_proof_of_a_set() {
    let (signed, resolver) = sign_proof_set(EXPIRES).await;
    assert_eq!(signed.proofs.len(), 2);

    let within = VerificationParameters::from_resolver(&resolver)
        .with_date_time(date("2025-01-15T00:00:00Z"));
    assert_eq!(signed.verify(within).await.unwrap(), Ok(()));

    let after = VerificationParameters::from_resolver(&resolver)
        .with_date_time(date(EXPIRES) + Duration::seconds(30));
    assert!(matches!(
        signed.verify(after).await.unwrap(),
        Err(Invalid::Proof(InvalidProof::Expired { .. }))
    ));
}

/// The dates are checked before the signature: an expired proof with a wrong
/// signature is reported as expired.
#[async_std::test]
async fn dates_are_checked_before_the_signature() {
    let (signed, resolver) = sign_proof_set(EXPIRES).await;
    // The first proof's signature does not match the second proof's
    // configuration.
    let mut proof = signed.proofs[1].clone();
    proof.signature = signed.proofs[0].signature.clone();
    let mismatched = ssi_data_integrity::DataIntegrity::new(signed.claims.clone(), proof.into());

    let within = VerificationParameters::from_resolver(&resolver)
        .with_date_time(date("2025-01-15T00:00:00Z"));
    assert!(matches!(
        mismatched.verify(within).await.unwrap(),
        Err(Invalid::Proof(InvalidProof::Signature))
    ));

    let after = VerificationParameters::from_resolver(&resolver)
        .with_date_time(date(EXPIRES) + Duration::seconds(30));
    assert!(matches!(
        mismatched.verify(after).await.unwrap(),
        Err(Invalid::Proof(InvalidProof::Expired { .. }))
    ));
}
