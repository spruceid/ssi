//! The validity period of status-list and entry-set credentials (`validFrom`,
//! `validUntil`, and the JWT claims `exp`, `nbf` and `iat`) is checked against
//! the verifier's date and time, allowing its clock skew.
use serde::de::DeserializeOwned;
use ssi_claims_core::chrono;
use ssi_claims_core::{
    chrono::Duration, ClaimsValidity, InvalidClaims, ValidateClaims, VerificationParameters,
};
use ssi_dids::{VerificationMethodDIDResolver, DIDJWK};
use ssi_jwk::JWK;
use ssi_status::{bitstring_status_list, bitstring_status_list_20240406};
use ssi_verification_methods::AnyMethod;
use xsd_types::DateTimeStamp;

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

const NOW: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

fn status_list_json() -> serde_json::Value {
    serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "credentialSubject": {
            "id": "https://example.com/status/3#list",
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
        }
    })
}

fn entry_set_json() -> serde_json::Value {
    serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "credentialSubject": { "id": "did:example:subject" },
        "credentialStatus": {
            "id": "https://example.com/status/3#94567",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": "94567",
            "statusListCredential": "https://example.com/status/3"
        }
    })
}

/// Signs `payload` as a JWT, decodes it as `C` through [`FromBytes`] at
/// [`NOW`] with the given clock skew, and returns the error, if any.
async fn from_jwt<C>(
    payload: serde_json::Value,
    media_type: &str,
    skew_seconds: i64,
) -> Result<(), String>
where
    C: ssi_status::FromBytes<
        VerificationParameters<VerificationMethodDIDResolver<DIDJWK, AnyMethod>>,
    >,
{
    let mut key = JWK::generate_p256();
    let did_url = DIDJWK::generate_url(&key.to_public());
    key.key_id = Some(did_url.into_string());
    let jwt = ssi_jws::encode_sign(
        ssi_jwk::Algorithm::ES256,
        &serde_json::to_string(&payload).unwrap(),
        &key,
    )
    .unwrap();

    let params = VerificationParameters::from_resolver(VerificationMethodDIDResolver::new(DIDJWK))
        .with_date_time(chrono::DateTime::from_timestamp(NOW, 0).unwrap())
        .with_clock_skew(Duration::seconds(skew_seconds));
    C::from_bytes(jwt.as_bytes(), media_type, &params)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn with(mut json: serde_json::Value, key: &str, value: serde_json::Value) -> serde_json::Value {
    json[key] = value;
    json
}

/// The `exp`, `nbf` and `iat` claims of a JWT-secured credential are checked.
async fn check_jwt_claims<C>(json: serde_json::Value, media_type: &str)
where
    C: ssi_status::FromBytes<
        VerificationParameters<VerificationMethodDIDResolver<DIDJWK, AnyMethod>>,
    >,
{
    assert_eq!(from_jwt::<C>(json.clone(), media_type, 0).await, Ok(()));

    for (claim, value) in [("exp", NOW - 10), ("nbf", NOW + 10), ("iat", NOW + 10)] {
        let payload = with(json.clone(), claim, value.into());
        let refused = from_jwt::<C>(payload.clone(), media_type, 0).await;
        assert!(
            refused.is_err(),
            "{} accepted with {claim} {value}",
            std::any::type_name::<C>()
        );
        assert_eq!(
            from_jwt::<C>(payload, media_type, 60).await,
            Ok(()),
            "{claim} {value}"
        );
    }
}

#[tokio::test]
async fn bitstring_status_list_jwt_claims() {
    check_jwt_claims::<bitstring_status_list::BitstringStatusListCredential>(
        status_list_json(),
        "application/vc+jwt",
    )
    .await;
}

#[tokio::test]
async fn bitstring_status_list_20240406_jwt_claims() {
    check_jwt_claims::<bitstring_status_list_20240406::BitstringStatusListCredential>(
        status_list_json(),
        "application/vc+ld+json+jwt",
    )
    .await;
}

#[tokio::test]
async fn bitstring_status_list_entry_set_jwt_claims() {
    check_jwt_claims::<bitstring_status_list::BitstringStatusListEntrySetCredential>(
        entry_set_json(),
        "application/vc+jwt",
    )
    .await;
}

#[tokio::test]
async fn bitstring_status_list_20240406_entry_set_jwt_claims() {
    check_jwt_claims::<bitstring_status_list_20240406::BitstringStatusListEntrySetCredential>(
        entry_set_json(),
        "application/vc+ld+json+jwt",
    )
    .await;
}

fn entry_set<C: DeserializeOwned>(valid_from: &str, valid_until: &str) -> C {
    let json = with(entry_set_json(), "validFrom", valid_from.into());
    serde_json::from_value(with(json, "validUntil", valid_until.into())).unwrap()
}

fn check_entry_set_validity_period<C>()
where
    C: DeserializeOwned + ValidateClaims<VerificationParameters<()>, ()>,
{
    let valid: C = entry_set("2024-01-01T00:00:00Z", "2026-01-01T00:00:00Z");
    assert_eq!(validate(&valid, 0), Ok(()));

    let expired: C = entry_set("2024-01-01T00:00:00Z", "2024-12-31T23:59:30Z");
    assert!(matches!(
        validate(&expired, 0),
        Err(InvalidClaims::Expired { .. })
    ));
    assert_eq!(validate(&expired, 60), Ok(()));

    let premature: C = entry_set("2025-01-01T00:00:30Z", "2026-01-01T00:00:00Z");
    assert!(matches!(
        validate(&premature, 0),
        Err(InvalidClaims::Premature { .. })
    ));
    assert_eq!(validate(&premature, 60), Ok(()));
}

#[test]
fn bitstring_status_list_entry_set_validity_period() {
    check_entry_set_validity_period::<bitstring_status_list::BitstringStatusListEntrySetCredential>(
    );
}

#[test]
fn bitstring_status_list_20240406_entry_set_validity_period() {
    check_entry_set_validity_period::<
        bitstring_status_list_20240406::BitstringStatusListEntrySetCredential,
    >();
}

/// Status-list dates that the offset moves out of the range of
/// `DateTime<Utc>` are refused. Built from their fields, not parsed.
fn check_dates_out_of_range<C>(set: impl Fn(&mut C, Option<DateTimeStamp>, Option<DateTimeStamp>))
where
    C: DeserializeOwned + ValidateClaims<VerificationParameters<()>, ()>,
{
    let max = chrono::NaiveDate::MAX.and_hms_opt(23, 59, 59).unwrap();
    let min = chrono::NaiveDate::MIN.and_hms_opt(0, 0, 0).unwrap();
    let minus_14h = chrono::FixedOffset::west_opt(14 * 3600).unwrap();
    let plus_14h = chrono::FixedOffset::east_opt(14 * 3600).unwrap();

    for (valid_from, valid_until) in [
        (Some(DateTimeStamp::new(max, minus_14h)), None),
        (None, Some(DateTimeStamp::new(min, plus_14h))),
    ] {
        let mut c: C = credential("2024-01-01T00:00:00Z", "2026-01-01T00:00:00Z");
        set(&mut c, valid_from, valid_until);
        assert!(matches!(validate(&c, 0), Err(InvalidClaims::Other(_))));
    }
}

#[test]
fn bitstring_status_list_dates_out_of_range() {
    check_dates_out_of_range(
        |c: &mut bitstring_status_list::BitstringStatusListCredential, from, until| {
            c.valid_from = from;
            c.valid_until = until;
        },
    );
}

#[test]
fn bitstring_status_list_20240406_dates_out_of_range() {
    check_dates_out_of_range(
        |c: &mut bitstring_status_list_20240406::BitstringStatusListCredential, from, until| {
            c.valid_from = from;
            c.valid_until = until;
        },
    );
}
