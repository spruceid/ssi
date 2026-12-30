use std::{borrow::Cow, collections::HashMap};

use iref::{Iri, IriBuf};
use ssi_verification_methods::{
    AnyMethod, Controller, ControllerError, ControllerProvider, ProofPurpose, ProofPurposes,
    ReferenceOrOwnedRef, ResolutionOptions, VerificationMethod, VerificationMethodResolutionError,
    VerificationMethodResolver,
};

#[derive(Default)]
pub struct TestController {
    purposes: HashMap<IriBuf, ProofPurposes>,
}

impl Controller for TestController {
    fn allows_verification_method(&self, id: &Iri, proof_purposes: ProofPurposes) -> bool {
        self.purposes
            .get(id)
            .is_some_and(|allowed| allowed.contains_all(proof_purposes))
    }
}

pub struct TestResolver {
    pub methods: HashMap<IriBuf, AnyMethod>,
    controllers: HashMap<IriBuf, TestController>,
}

impl TestResolver {
    pub fn new(entries: impl IntoIterator<Item = (AnyMethod, ProofPurpose)>) -> Self {
        let mut methods = HashMap::new();
        let mut controllers: HashMap<IriBuf, TestController> = HashMap::new();

        for (method, purpose) in entries {
            let id = method.id().to_owned();
            let controller = method.controller().unwrap().to_owned();
            controllers
                .entry(controller)
                .or_default()
                .purposes
                .insert(id.clone(), purpose.into());
            methods.insert(id, method);
        }

        Self {
            methods,
            controllers,
        }
    }
}

impl VerificationMethodResolver for TestResolver {
    type Method = AnyMethod;

    async fn resolve_verification_method_with(
        &self,
        issuer: Option<&Iri>,
        method: Option<ReferenceOrOwnedRef<'_, AnyMethod>>,
        options: ResolutionOptions,
    ) -> Result<Cow<'_, AnyMethod>, VerificationMethodResolutionError> {
        self.methods
            .resolve_verification_method_with(issuer, method, options)
            .await
    }
}

impl ControllerProvider for TestResolver {
    type Controller<'a> = &'a TestController;

    async fn get_controller<'a>(
        &'a self,
        id: &'a Iri,
    ) -> Result<Option<&'a TestController>, ControllerError> {
        Ok(self.controllers.get(id))
    }
}
