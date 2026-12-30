use std::{borrow::Cow, collections::HashMap};

use iref::{Iri, IriBuf};
use ssi_claims_core::{ProofValidationError, ProofValidity, VerificationParameters};
use ssi_data_integrity::{
    suite::{
        standard::{
            HashingAlgorithm, HashingError, JsonObjectTransformation,
            SignatureAndVerificationAlgorithm, TransformedData, VerificationAlgorithm,
        },
        CryptographicSuiteVerification, NoConfiguration,
    },
    Proof, ProofConfigurationRef, ProofRef, StandardCryptographicSuite, TypeRef,
};
use ssi_verification_methods::{
    Controller, ControllerError, ControllerProvider, ProofPurpose, ProofPurposes, ReferenceOrOwned,
    ReferenceOrOwnedRef, ResolutionOptions, VerificationMethod, VerificationMethodResolutionError,
    VerificationMethodResolver, VerificationMethodSet,
};

const METHOD: &str = "https://vc.example/issuers/5678#k1";
const CONTROLLER: &str = "https://vc.example/issuers/5678";

#[derive(Clone)]
struct TestMethod {
    id: IriBuf,
    controller: Option<IriBuf>,
}

impl VerificationMethod for TestMethod {
    fn id(&self) -> &Iri {
        &self.id
    }

    fn controller(&self) -> Option<&Iri> {
        self.controller.as_deref()
    }
}

impl VerificationMethodSet for TestMethod {
    type TypeSet = &'static str;

    fn type_set() -> Self::TypeSet {
        "TestMethod"
    }
}

struct TestHashing;

impl HashingAlgorithm<TestSuite> for TestHashing {
    type Output = ();

    fn hash(
        _input: TransformedData<TestSuite>,
        _proof_configuration: ProofConfigurationRef<TestSuite>,
        _verification_method: &TestMethod,
    ) -> Result<(), HashingError> {
        Ok(())
    }
}

struct AcceptAnySignature;

impl SignatureAndVerificationAlgorithm for AcceptAnySignature {
    type Signature = String;
}

impl VerificationAlgorithm<TestSuite> for AcceptAnySignature {
    fn verify(
        _method: &TestMethod,
        _prepared_claims: (),
        _proof: ProofRef<TestSuite>,
    ) -> Result<ProofValidity, ProofValidationError> {
        Ok(Ok(()))
    }
}

#[derive(Clone)]
struct TestSuite;

impl StandardCryptographicSuite for TestSuite {
    type Configuration = NoConfiguration;
    type Transformation = JsonObjectTransformation;
    type Hashing = TestHashing;
    type VerificationMethod = TestMethod;
    type SignatureAlgorithm = AcceptAnySignature;
    type ProofOptions = ();

    fn type_(&self) -> TypeRef<'_> {
        TypeRef::Other("TestSuite")
    }
}

struct AllowAnyPurpose;

impl Controller for AllowAnyPurpose {
    fn allows_verification_method(&self, _id: &Iri, _proof_purposes: ProofPurposes) -> bool {
        true
    }
}

struct TestResolver(TestMethod);

impl VerificationMethodResolver for TestResolver {
    type Method = TestMethod;

    async fn resolve_verification_method_with(
        &self,
        _issuer: Option<&Iri>,
        _method: Option<ReferenceOrOwnedRef<'_, TestMethod>>,
        _options: ResolutionOptions,
    ) -> Result<Cow<'_, TestMethod>, VerificationMethodResolutionError> {
        Ok(Cow::Borrowed(&self.0))
    }
}

impl ControllerProvider for TestResolver {
    type Controller<'a> = AllowAnyPurpose;

    async fn get_controller<'a>(
        &'a self,
        _id: &'a Iri,
    ) -> Result<Option<AllowAnyPurpose>, ControllerError> {
        Ok(Some(AllowAnyPurpose))
    }
}

async fn verify(controller: Option<&str>) -> Result<ProofValidity, ProofValidationError> {
    let id: IriBuf = METHOD.parse().unwrap();
    let proof = Proof::new(
        TestSuite,
        serde_json::from_str(r#""2023-02-24T23:36:38Z""#).unwrap(),
        ReferenceOrOwned::Reference(id.clone()),
        ProofPurpose::Assertion,
        (),
        String::new(),
    );
    let claims: HashMap<String, String> = HashMap::new();
    let params = VerificationParameters::from_resolver(TestResolver(TestMethod {
        id,
        controller: controller.map(|c| c.parse().unwrap()),
    }));
    TestSuite
        .verify_proof(&params, &claims, proof.borrowed(), ())
        .await
}

#[async_std::test]
async fn accepts_verification_method_with_controller() {
    let result = verify(Some(CONTROLLER)).await;
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
}

#[async_std::test]
async fn rejects_verification_method_without_controller() {
    let result = verify(None).await;
    assert!(
        matches!(&result, Err(ProofValidationError::InvalidVerificationMethod(e)) if e == "missing controller"),
        "{result:?}"
    );
}
