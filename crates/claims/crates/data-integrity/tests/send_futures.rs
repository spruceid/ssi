use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::AnyDataIntegrity;
use ssi_dids::{AnyDidMethod, VerificationMethodDIDResolver};
use ssi_verification_methods::AnyMethod;

fn assert_send<T: Send>(_: T) {}

#[test]
fn any_suite_verification_future_is_send() {
    #[allow(dead_code)]
    fn check(vc: AnyDataIntegrity) {
        let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());
        let params = VerificationParameters::from_resolver(resolver);
        assert_send(vc.verify(&params));
    }
}
