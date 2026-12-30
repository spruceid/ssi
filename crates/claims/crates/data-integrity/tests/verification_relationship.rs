#![cfg(all(feature = "w3c", feature = "secp256r1"))]

mod common;

use common::TestResolver;
use json_syntax::Parse;
use ssi_claims_core::{
    ProofValidationError, SignatureEnvironment, Verification, VerificationParameters,
};
use ssi_data_integrity::{
    AnySignatureOptions, AnySuite, CryptographicSuite, DataIntegrityDocument, ProofConfiguration,
};
use ssi_verification_methods::{
    multikey::MultikeyPair, AnyMethod, ProofPurpose, SingleSecretSigner,
};

const CONTROLLER: &str = "https://vc.example/issuers/5678";
const ASSERTION_KEY: &str = "https://vc.example/issuers/5678#k1";
const AUTHENTICATION_KEY: &str = "https://vc.example/issuers/5678#k2";

const PUBLIC_KEY: &str = "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP";
const SECRET_KEY: &str = "z42twTcNeSYcnqg1FLuSFs2bsGH3ZqbRHFmvS9XMsYhjxvHN";

const CREDENTIAL: &str = r#"{
    "@context": [
        "https://www.w3.org/2018/credentials/v1",
        "https://w3id.org/security/data-integrity/v2"
    ],
    "type": ["VerifiableCredential"],
    "issuer": "https://vc.example/issuers/5678",
    "issuanceDate": "2023-01-01T00:00:00Z",
    "credentialSubject": { "id": "did:example:abcdefgh" }
}"#;

fn resolver() -> TestResolver {
    TestResolver::new([
        (multikey(ASSERTION_KEY), ProofPurpose::Assertion),
        (multikey(AUTHENTICATION_KEY), ProofPurpose::Authentication),
    ])
}

fn parse<T: serde::de::DeserializeOwned>(src: &str) -> T {
    let json = json_syntax::Value::parse_str(src).unwrap().0;
    json_syntax::from_value(json).unwrap()
}

fn multikey(id: &str) -> AnyMethod {
    parse(&format!(
        r#"{{
            "type": "Multikey",
            "id": "{id}",
            "controller": "{CONTROLLER}",
            "publicKeyMultibase": "{PUBLIC_KEY}"
        }}"#
    ))
}

async fn sign_and_verify_assertion(method_id: &str) -> Result<Verification, ProofValidationError> {
    let configuration: ProofConfiguration<AnySuite> = parse(&format!(
        r#"{{
            "type": "DataIntegrityProof",
            "cryptosuite": "ecdsa-rdfc-2019",
            "created": "2023-02-24T23:36:38Z",
            "verificationMethod": "{method_id}",
            "proofPurpose": "assertionMethod"
        }}"#
    ));
    let key_pair: MultikeyPair = parse(&format!(
        r#"{{ "publicKeyMultibase": "{PUBLIC_KEY}", "secretKeyMultibase": "{SECRET_KEY}" }}"#
    ));
    let document: DataIntegrityDocument = parse(CREDENTIAL);
    let resolver = resolver();

    let (suite, options) = configuration.into_suite_and_options();
    let vc = suite
        .sign_with(
            SignatureEnvironment::default(),
            document,
            &resolver,
            SingleSecretSigner::new(key_pair.secret_jwk().unwrap()).into_local(),
            options.cast(),
            AnySignatureOptions::default(),
        )
        .await
        .expect("signing");

    vc.verify(VerificationParameters::from_resolver(resolver))
        .await
}

#[async_std::test]
async fn accepts_key_listed_for_the_proof_purpose() {
    let result = sign_and_verify_assertion(ASSERTION_KEY).await;
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
}

#[async_std::test]
async fn rejects_key_not_listed_for_the_proof_purpose() {
    let result = sign_and_verify_assertion(AUTHENTICATION_KEY).await;
    assert!(
        matches!(result, Err(ProofValidationError::InvalidKeyUse)),
        "{result:?}"
    );
}
