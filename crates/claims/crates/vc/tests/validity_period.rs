//! The validity period of VC 1.1 (`issuanceDate`, `expirationDate`) and
//! VC 2.0 (`validFrom`, `validUntil`) credentials is checked against the
//! verifier's date and time, allowing its clock skew. Dates that the offset
//! moves out of the range of `DateTime<Utc>` are refused.
//!
//! Dates are built from their fields, not parsed, so the tests do not depend
//! on which years the date parser accepts.
use chrono::{Duration, FixedOffset, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde_json::json;
use ssi_claims_core::{ClaimsValidity, InvalidClaims, ValidateClaims, VerificationParameters};
use ssi_core::Lexical;
use ssi_vc::{v1, v2};

/// 2025-01-01T00:00:00Z.
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap()
}

/// `now() + seconds`, without offset.
fn naive(seconds: i64) -> NaiveDateTime {
    (now() + Duration::seconds(seconds)).naive_utc()
}

fn utc() -> FixedOffset {
    FixedOffset::east_opt(0).unwrap()
}

fn plus_14h() -> FixedOffset {
    FixedOffset::east_opt(14 * 3600).unwrap()
}

fn minus_14h() -> FixedOffset {
    FixedOffset::west_opt(14 * 3600).unwrap()
}

/// Latest date and time that `NaiveDateTime` can hold.
fn max() -> NaiveDateTime {
    NaiveDate::MAX.and_hms_opt(23, 59, 59).unwrap()
}

/// Earliest date and time that `NaiveDateTime` can hold.
fn min() -> NaiveDateTime {
    NaiveDate::MIN.and_hms_opt(0, 0, 0).unwrap()
}

fn validate<C: ValidateClaims<VerificationParameters<()>, ()>>(
    credential: &C,
    skew_seconds: i64,
) -> ClaimsValidity {
    let params = VerificationParameters::from_resolver(())
        .with_date_time(now())
        .with_clock_skew(Duration::seconds(skew_seconds));
    credential.validate_claims(&params, &())
}

fn v1_credential(
    issuance: (NaiveDateTime, Option<FixedOffset>),
    expiration: Option<(NaiveDateTime, Option<FixedOffset>)>,
) -> v1::JsonCredential {
    let mut credential: v1::JsonCredential = serde_json::from_value(json!({
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "issuanceDate": "2024-01-01T00:00:00Z",
        "credentialSubject": { "id": "did:example:subject" }
    }))
    .unwrap();
    let date = |(date_time, offset)| Lexical::new(xsd_types::DateTime::new(date_time, offset));
    credential.issuance_date = Some(date(issuance));
    credential.expiration_date = expiration.map(date);
    credential
}

fn v2_credential(
    valid_from: Option<(NaiveDateTime, FixedOffset)>,
    valid_until: Option<(NaiveDateTime, FixedOffset)>,
) -> v2::JsonCredential {
    let mut credential: v2::JsonCredential = serde_json::from_value(json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "credentialSubject": { "id": "did:example:subject" }
    }))
    .unwrap();
    let date = |(date_time, offset)| Lexical::new(xsd_types::DateTimeStamp::new(date_time, offset));
    credential.valid_from = valid_from.map(date);
    credential.valid_until = valid_until.map(date);
    credential
}

#[test]
fn v1_clock_skew() {
    let premature = v1_credential((naive(30), Some(utc())), None);
    assert!(matches!(
        validate(&premature, 0),
        Err(InvalidClaims::Premature { .. })
    ));
    assert_eq!(validate(&premature, 60), Ok(()));

    let expired = v1_credential((naive(-3600), Some(utc())), Some((naive(-30), Some(utc()))));
    assert!(matches!(
        validate(&expired, 0),
        Err(InvalidClaims::Expired { .. })
    ));
    assert_eq!(validate(&expired, 60), Ok(()));
}

#[test]
fn v2_clock_skew() {
    let premature = v2_credential(Some((naive(30), utc())), None);
    assert!(matches!(
        validate(&premature, 0),
        Err(InvalidClaims::Premature { .. })
    ));
    assert_eq!(validate(&premature, 60), Ok(()));

    let expired = v2_credential(None, Some((naive(-30), utc())));
    assert!(matches!(
        validate(&expired, 0),
        Err(InvalidClaims::Expired { .. })
    ));
    assert_eq!(validate(&expired, 60), Ok(()));
}

#[test]
fn v1_dates_out_of_range() {
    let in_range = (naive(-3600), Some(utc()));
    for credential in [
        v1_credential((max(), Some(minus_14h())), None),
        // A date without an offset is read at -14:00, its latest instant.
        v1_credential((max(), None), None),
        v1_credential(in_range, Some((min(), Some(plus_14h())))),
        // A date without an offset is read at +14:00, its earliest instant.
        v1_credential(in_range, Some((min(), None))),
    ] {
        assert!(matches!(
            validate(&credential, 0),
            Err(InvalidClaims::Other(_))
        ));
    }
}

#[test]
fn v2_dates_out_of_range() {
    for credential in [
        v2_credential(Some((max(), minus_14h())), None),
        v2_credential(None, Some((min(), plus_14h()))),
    ] {
        assert!(matches!(
            validate(&credential, 0),
            Err(InvalidClaims::Other(_))
        ));
    }
}
