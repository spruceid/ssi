mod registered;
use std::borrow::Cow;

pub use registered::*;
mod mixed;
pub use mixed::*;
mod matching;
pub use matching::*;
mod any;
pub use any::*;
use serde::{de::DeserializeOwned, Serialize};
use ssi_claims_core::{
    check_valid_from, check_valid_until, ClaimsValidity, DateTimeProvider, InvalidClaims,
};

#[derive(Debug, thiserror::Error)]
#[error("invalid claim value")]
pub struct InvalidClaimValue(String);

impl InvalidClaimValue {
    pub fn new(e: impl ToString) -> Self {
        Self(e.to_string())
    }
}

impl From<serde_json::Error> for InvalidClaimValue {
    fn from(value: serde_json::Error) -> Self {
        Self::new(value)
    }
}

/// JWT claim.
pub trait Claim: 'static + Clone + Serialize + DeserializeOwned {
    /// Claim name, used as key in the JSON representation.
    const JWT_CLAIM_NAME: &'static str;
}

pub trait ClaimSet {
    fn contains<C: Claim>(&self) -> bool {
        false
    }

    fn try_get<C: Claim>(&'_ self) -> Result<Option<Cow<'_, C>>, InvalidClaimValue> {
        Ok(None)
    }

    fn try_set<C: Claim>(&mut self, claim: C) -> Result<Result<(), C>, InvalidClaimValue> {
        Ok(Err(claim))
    }

    fn try_remove<C: Claim>(&mut self) -> Result<Option<C>, InvalidClaimValue> {
        Ok(None)
    }

    fn validate_registered_claims<E>(&self, env: &E) -> ClaimsValidity
    where
        E: DateTimeProvider,
    {
        if let Some(iat) = self.try_get::<IssuedAt>().map_err(InvalidClaims::other)? {
            check_valid_from(env, iat.0.to_date_time())?;
        }

        if let Some(nbf) = self.try_get::<NotBefore>().map_err(InvalidClaims::other)? {
            check_valid_from(env, nbf.0.to_date_time())?;
        }

        if let Some(exp) = self
            .try_get::<ExpirationTime>()
            .map_err(InvalidClaims::other)?
        {
            check_valid_until(env, exp.0.to_date_time())?;
        }

        Ok(())
    }
}

/// Set of JWT claims.
pub trait InfallibleClaimSet: ClaimSet {
    fn get<C: Claim>(&'_ self) -> Option<Cow<'_, C>> {
        Self::try_get(self).unwrap()
    }

    fn set<C: Claim>(&mut self, claim: C) -> Result<(), C> {
        Self::try_set(self, claim).unwrap()
    }

    fn remove<C: Claim>(&mut self) -> Option<C> {
        Self::try_remove(self).unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimKind<U = String> {
    Registered(RegisteredClaimKind),
    Unregistered(U),
}

impl ClaimKind {
    pub fn as_ref(&self) -> ClaimKind<&str> {
        match self {
            Self::Registered(r) => ClaimKind::Registered(*r),
            Self::Unregistered(u) => ClaimKind::Unregistered(u),
        }
    }
}

impl<'de> serde::Deserialize<'de> for ClaimKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        match RegisteredClaimKind::new(&name) {
            Some(r) => Ok(Self::Registered(r)),
            None => Ok(Self::Unregistered(name)),
        }
    }
}

impl ClaimKind<&str> {
    pub fn into_owned(self) -> ClaimKind {
        match self {
            Self::Registered(r) => ClaimKind::Registered(r),
            Self::Unregistered(u) => ClaimKind::Unregistered(u.to_owned()),
        }
    }
}

impl hashbrown::Equivalent<ClaimKind<String>> for ClaimKind<&str> {
    fn equivalent(&self, key: &ClaimKind<String>) -> bool {
        *self == key.as_ref()
    }
}

/// Validates the registered claims `iat`, `nbf` and `exp` of the JWT payload
/// held in JWS signing bytes (`<header>.<payload>`).
///
/// The claims are read from the signed bytes, so they are checked even if the
/// payload type drops them when decoded. Meant for implementations of
/// [`ssi_jws::ValidateJwsHeader::validate_jws_signing_bytes`].
pub fn validate_jws_registered_claims<E: DateTimeProvider>(
    env: &E,
    header: &ssi_jws::Header,
    signing_bytes: &[u8],
) -> ClaimsValidity {
    let payload =
        ssi_jws::signing_bytes_payload(header, signing_bytes).map_err(InvalidClaims::other)?;
    let claims: AnyClaims = serde_json::from_slice(&payload).map_err(InvalidClaims::other)?;
    claims.validate_registered_claims(env)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone, Utc};
    use ssi_claims_core::{ValidateClaims, VerificationParameters};

    const NOW: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

    fn params(skew_seconds: i64) -> VerificationParameters<()> {
        VerificationParameters::from_resolver(())
            .with_date_time(Utc.timestamp_opt(NOW, 0).unwrap())
            .with_clock_skew(Duration::seconds(skew_seconds))
    }

    fn validate(claims: serde_json::Value, skew_seconds: i64) -> ClaimsValidity {
        let claims: AnyClaims = serde_json::from_value(claims).unwrap();
        claims.validate_claims(&params(skew_seconds), &())
    }

    #[test]
    fn registered_claims_respect_clock_skew() {
        assert!(matches!(
            validate(serde_json::json!({ "exp": NOW - 30 }), 0),
            Err(InvalidClaims::Expired { .. })
        ));
        assert_eq!(validate(serde_json::json!({ "exp": NOW - 30 }), 60), Ok(()));

        for claim in ["nbf", "iat"] {
            assert!(matches!(
                validate(serde_json::json!({ claim: NOW + 30 }), 0),
                Err(InvalidClaims::Premature { .. })
            ));
            assert_eq!(validate(serde_json::json!({ claim: NOW + 30 }), 60), Ok(()));
        }
    }

    #[test]
    fn out_of_range_registered_claims_are_invalid() {
        for claim in ["exp", "nbf", "iat"] {
            for value in [serde_json::json!(1e300), serde_json::json!(i64::MAX)] {
                assert!(matches!(
                    validate(serde_json::json!({ claim: value }), 0),
                    Err(InvalidClaims::Other(_))
                ));
            }
        }
    }
}
