pub mod any;
pub mod bitstring_status_list;
pub mod bitstring_status_list_20240406;
pub mod token_status_list;

pub use flate2::Compression;

use serde::Deserialize;
use ssi_claims_core::{
    check_valid_from, check_valid_until, local_date_time_to_utc, ClaimsValidity, DateTimeProvider,
    InvalidClaims,
};
use xsd_types::DateTimeStamp;

/// Checks the VC 2.0 validity period of a credential (`validFrom` and
/// `validUntil`), refusing a date that the offset moves out of the range of
/// `DateTime<Utc>`.
pub(crate) fn check_validity_period(
    env: &impl DateTimeProvider,
    valid_from: Option<DateTimeStamp>,
    valid_until: Option<DateTimeStamp>,
) -> ClaimsValidity {
    let to_utc = |name: &str, date: DateTimeStamp| {
        local_date_time_to_utc(date.date_time, date.offset)
            .ok_or_else(|| InvalidClaims::other(format!("`{name}` date out of range")))
    };

    if let Some(valid_from) = valid_from {
        check_valid_from(env, to_utc("validFrom", valid_from)?)?;
    }

    if let Some(valid_until) = valid_until {
        check_valid_until(env, to_utc("validUntil", valid_until)?)?;
    }

    Ok(())
}

/// Like [`check_validity_period`], for a credential that keeps `validFrom` and
/// `validUntil` among its untyped properties.
pub(crate) fn check_untyped_validity_period(
    env: &impl DateTimeProvider,
    properties: &std::collections::HashMap<String, serde_json::Value>,
) -> ClaimsValidity {
    let date = |name: &str| {
        properties
            .get(name)
            .map(|value| {
                DateTimeStamp::deserialize(value)
                    .map_err(|e| InvalidClaims::other(format!("invalid `{name}`: {e}")))
            })
            .transpose()
    };

    check_validity_period(env, date("validFrom")?, date("validUntil")?)
}

/// Status list overflow.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum Overflow {
    /// Value is too large.
    #[error("value `{0}` is too large")]
    Value(u8),

    /// Index is out of bounds.
    #[error("index `{0}` is out of bounds")]
    Index(usize),
}
