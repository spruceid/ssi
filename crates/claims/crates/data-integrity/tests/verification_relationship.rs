#![cfg(all(feature = "w3c", feature = "secp256r1"))]

mod common;

use common::TestResolver;
use iref::Iri;
use json_syntax::Parse;
use ssi_claims_core::{
    Invalid, InvalidProof, ProofValidationError, SignatureEnvironment, Verification,
    VerificationParameters,
};
use ssi_data_integrity::{
    AnyDataIntegrity, AnySignatureOptions, AnySuite, CryptographicSuite, DataIntegrityDocument,
    ProofConfiguration,
};
use ssi_verification_methods::{
    multikey::MultikeyPair, AnyMethod, ProofPurpose, SingleSecretSigner,
};

const CONTROLLER: &str = "https://vc.example/issuers/5678";
const ASSERTION_KEY: &str = "https://vc.example/issuers/5678#k1";
const AUTHENTICATION_KEY: &str = "https://vc.example/issuers/5678#k2";

const PUBLIC_KEY: &str = "zDnaenR9sHDyvnjoshtNXxNeSJZynEVC6m89YtBjwoDzC6vEj";
const SECRET_KEY: &str = "z42twqJM7wnxWrru6qnvQRbr59ndDZxEtmFg17KH4fN7of1Q";

const ATTACKER_PUBLIC_KEY: &str = "zDnaehg1g5yXXrnhktsBkCwbrNCY6g8C4BwYkoS2d1T3sLMtP";
const ATTACKER_SECRET_KEY: &str = "z42tpLeefjKCi4xRK2nqbgv9VFKHW24DWHfwADDL3xxCv3T7";

const CREDENTIAL: &str = r#"{
    "@context": [
        "https://www.w3.org/2018/credentials/v1",
        "https://w3id.org/security/data-integrity/v2",
        "https://w3id.org/security/multikey/v1"
    ],
    "type": ["VerifiableCredential"],
    "issuer": "https://vc.example/issuers/5678",
    "issuanceDate": "2023-01-01T00:00:00Z",
    "credentialSubject": { "id": "did:example:abcdefgh" }
}"#;

fn resolver() -> TestResolver {
    TestResolver::new([
        (
            parse(&multikey(ASSERTION_KEY, CONTROLLER, PUBLIC_KEY)),
            ProofPurpose::Assertion,
        ),
        (
            parse(&multikey(AUTHENTICATION_KEY, CONTROLLER, PUBLIC_KEY)),
            ProofPurpose::Authentication,
        ),
    ])
}

fn parse<T: serde::de::DeserializeOwned>(src: &str) -> T {
    let json = json_syntax::Value::parse_str(src).unwrap().0;
    json_syntax::from_value(json).unwrap()
}

fn multikey(id: &str, controller: &str, public_key: &str) -> String {
    format!(
        r#"{{
            "type": "Multikey",
            "id": "{id}",
            "controller": "{controller}",
            "publicKeyMultibase": "{public_key}"
        }}"#
    )
}

async fn sign(
    verification_method: &str,
    proof_purpose: &str,
    resolver: &TestResolver,
    public_key: &str,
    secret_key: &str,
) -> AnyDataIntegrity {
    let configuration: ProofConfiguration<AnySuite> = parse(&format!(
        r#"{{
            "type": "DataIntegrityProof",
            "cryptosuite": "ecdsa-rdfc-2019",
            "created": "2023-02-24T23:36:38Z",
            "verificationMethod": {verification_method},
            "proofPurpose": "{proof_purpose}"
        }}"#
    ));
    let key_pair: MultikeyPair = parse(&format!(
        r#"{{ "publicKeyMultibase": "{public_key}", "secretKeyMultibase": "{secret_key}" }}"#
    ));
    let document: DataIntegrityDocument = parse(CREDENTIAL);

    let (suite, options) = configuration.into_suite_and_options();
    suite
        .sign_with(
            SignatureEnvironment::default(),
            document,
            resolver,
            SingleSecretSigner::new(key_pair.secret_jwk().unwrap()).into_local(),
            options.cast(),
            AnySignatureOptions::default(),
        )
        .await
        .expect("signing")
}

async fn verify_reference(
    method_id: &str,
    proof_purpose: &str,
    resolver: TestResolver,
) -> Result<Verification, ProofValidationError> {
    sign(
        &format!(r#""{method_id}""#),
        proof_purpose,
        &resolver,
        PUBLIC_KEY,
        SECRET_KEY,
    )
    .await
    .verify(VerificationParameters::from_resolver(resolver))
    .await
}

async fn verify_embedded_attacker_key(
    resolver: TestResolver,
) -> Result<Verification, ProofValidationError> {
    let method = multikey(ASSERTION_KEY, CONTROLLER, ATTACKER_PUBLIC_KEY);
    let attacker_resolver = TestResolver::new([(parse(&method), ProofPurpose::Assertion)]);
    let vc = sign(
        &method,
        "assertionMethod",
        &attacker_resolver,
        ATTACKER_PUBLIC_KEY,
        ATTACKER_SECRET_KEY,
    )
    .await;

    let control = vc
        .verify(VerificationParameters::from_resolver(attacker_resolver))
        .await;
    assert!(matches!(control, Ok(Ok(()))), "{control:?}");

    vc.verify(VerificationParameters::from_resolver(resolver))
        .await
}

#[async_std::test]
async fn accepts_key_authorized_by_controller_for_proof_purpose() {
    for (key, proof_purpose) in [
        (ASSERTION_KEY, "assertionMethod"),
        (AUTHENTICATION_KEY, "authentication"),
    ] {
        let result = verify_reference(key, proof_purpose, resolver()).await;
        assert!(matches!(result, Ok(Ok(()))), "{proof_purpose}: {result:?}");
    }
}

#[async_std::test]
async fn rejects_key_not_authorized_by_controller_for_proof_purpose() {
    for (key, proof_purpose) in [
        (AUTHENTICATION_KEY, "assertionMethod"),
        (ASSERTION_KEY, "authentication"),
    ] {
        let result = verify_reference(key, proof_purpose, resolver()).await;
        assert!(
            matches!(result, Err(ProofValidationError::InvalidKeyUse)),
            "{proof_purpose}: {result:?}"
        );
    }
}

#[async_std::test]
async fn rejects_method_id_outside_its_controller_document() {
    for controller in [
        "https://vc.example/issuers/other",
        "https://vc.example/issuers/567",
        "https://vc.example/issuers/56789",
        "https://vc.example/ISSUERS/5678",
        ASSERTION_KEY,
    ] {
        let method: AnyMethod = parse(&multikey(ASSERTION_KEY, controller, PUBLIC_KEY));
        let resolver = TestResolver::new([(method, ProofPurpose::Assertion)]);
        let result = verify_reference(ASSERTION_KEY, "assertionMethod", resolver).await;
        assert!(
            matches!(
                result,
                Err(ProofValidationError::InvalidVerificationMethod(_))
            ),
            "{controller}: {result:?}"
        );
    }
}

#[async_std::test]
async fn rejects_resolved_method_with_id_different_from_proof() {
    for id in [AUTHENTICATION_KEY, "https://vc.example/issuers/5678#k%31"] {
        let mut resolver = resolver();
        let method = resolver.methods[Iri::new(ASSERTION_KEY).unwrap()].clone();
        resolver.methods.insert(id.parse().unwrap(), method);
        let result = verify_reference(id, "assertionMethod", resolver).await;
        assert!(
            matches!(
                result,
                Err(ProofValidationError::InvalidVerificationMethod(_))
            ),
            "{id}: {result:?}"
        );
    }
}

#[async_std::test]
async fn embedded_key_does_not_override_resolver_key() {
    let result = verify_embedded_attacker_key(resolver()).await;
    assert!(
        matches!(result, Ok(Err(Invalid::Proof(InvalidProof::Signature)))),
        "{result:?}"
    );
}

#[async_std::test]
async fn rejects_embedded_key_missing_from_resolver() {
    let mut resolver = resolver();
    resolver.methods.remove(Iri::new(ASSERTION_KEY).unwrap());
    let result = verify_embedded_attacker_key(resolver).await;
    assert!(
        matches!(&result, Err(ProofValidationError::Other(e)) if e == "unknown key"),
        "{result:?}"
    );
}
