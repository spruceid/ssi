//! A status-list credential's `validFrom` and `validUntil` are checked against
//! the verifier's date and time, allowing its clock skew.
use serde::de::DeserializeOwned;
use ssi_claims_core::{
    chrono::Duration, ClaimsValidity, InvalidClaims, ValidateClaims, VerificationParameters,
};
use ssi_status::{bitstring_status_list, bitstring_status_list_20240406};

fn credential<C: DeserializeOwned>(valid_from: &str, valid_until: &str) -> C {
    serde_json::from_value(serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "validFrom": valid_from,
        "validUntil": valid_until,
        "credentialSubject": {
            "id": "https://example.com/status/3#list",
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
        }
    }))
    .unwrap()
}

/// Validates `credential` at 2025-01-01T00:00:00Z.
fn validate<C>(credential: &C, skew_seconds: i64) -> ClaimsValidity
where
    C: ValidateClaims<VerificationParameters<()>, ()>,
{
    let params = VerificationParameters::from_resolver(())
        .with_date_time("2025-01-01T00:00:00Z".parse().unwrap())
        .with_clock_skew(Duration::seconds(skew_seconds));
    credential.validate_claims(&params, &())
}

fn check_validity_period<C>()
where
    C: DeserializeOwned + ValidateClaims<VerificationParameters<()>, ()>,
{
    let expired: C = credential("2024-01-01T00:00:00Z", "2024-12-31T23:59:30Z");
    assert!(matches!(
        validate(&expired, 0),
        Err(InvalidClaims::Expired { .. })
    ));
    assert_eq!(validate(&expired, 60), Ok(()));

    let premature: C = credential("2025-01-01T00:00:30Z", "2026-01-01T00:00:00Z");
    assert!(matches!(
        validate(&premature, 0),
        Err(InvalidClaims::Premature { .. })
    ));
    assert_eq!(validate(&premature, 60), Ok(()));

    // The end of the validity period is exclusive.
    let ends_now: C = credential("2024-01-01T00:00:00Z", "2025-01-01T00:00:00Z");
    assert!(matches!(
        validate(&ends_now, 0),
        Err(InvalidClaims::Expired { .. })
    ));
}

#[test]
fn bitstring_status_list_validity_period() {
    check_validity_period::<bitstring_status_list::BitstringStatusListCredential>();
}

#[test]
fn bitstring_status_list_20240406_validity_period() {
    check_validity_period::<bitstring_status_list_20240406::BitstringStatusListCredential>();
}
