//! Claims verification traits.
//!
//! This modules defines all the trait taking part in the verification pipeline.
//!
//! # Verification pipeline
//!
//! The "verification pipeline" is the sequence of steps executed by this
//! library to go from a set of verifiable claims ([`VerifiableClaims`]) to a
//! [`ProofValidity`] result.
//! It is defined as follows:
//!   - Proof extraction: the claims are separated from the proof using the
//!     [`ExtractProof`] trait.
//!   - Proof preparation: the proof is *prepared* to verify the input claims
//!     using the [`PrepareWith`] trait. This steps computes any information
//!     derived from the claims and/or proof required for the verification.
//!     At this point, the claims and prepared proof are stored together in a
//!     [`Verifiable`](crate::Verifiable) instance, ready for verification.
//!   - Claims validation: the claims are validated using the [`Validate`]
//!     trait.
//!   - Proof validation: the claims verified against the proof using the
//!     [`ValidateProof`] trait.
mod claims;

use chrono::{DateTime, Duration, FixedOffset, NaiveDateTime, Utc};
pub use claims::*;
mod proof;
pub use proof::*;
mod parameters;
pub use parameters::*;

/// Verifiable Claims.
///
/// Set of claims bundled with a proof.
pub trait VerifiableClaims {
    /// Claims type.
    type Claims;

    /// Proof type.
    type Proof;

    /// The claims.
    fn claims(&self) -> &Self::Claims;

    /// The proof.
    fn proof(&self) -> &Self::Proof;

    /// Validates the claims and proof.
    ///
    /// The `params` argument provides all the verification parameters required
    /// to validate the claims and proof.
    ///
    /// # What verification parameters should I use?
    ///
    /// It really depends on the claims type `Self::Claims` and proof type
    /// `Self::Proof`, but the [`VerificationParameters`] type is a good
    /// starting point that should work most of the time.
    ///
    /// # Passing the parameters by reference
    ///
    /// If the validation traits are implemented for `P`, they will be
    /// implemented for `&P` as well. This means the parameters can be passed
    /// by move *or* by reference.
    #[allow(async_fn_in_trait)]
    async fn verify<P>(&self, params: P) -> Result<Verification, ProofValidationError>
    where
        Self::Claims: ValidateClaims<P, Self::Proof>,
        Self::Proof: ValidateProof<P, Self::Claims>,
    {
        match self.claims().validate_claims(&params, self.proof()) {
            Ok(_) => self
                .proof()
                .validate_proof(&params, self.claims())
                .await
                .map(|r| r.map_err(Invalid::Proof)),
            Err(e) => {
                // Claims are not valid on their own.
                Ok(Err(Invalid::Claims(e)))
            }
        }
    }
}

/// Proof bundling trait.
///
/// Provides a method to bundle the set of claims with a proof.
pub trait AttachProof<T> {
    /// Set of claims with a proof.
    type Attached;

    /// Bundles the given claims with this proof.
    fn attach_to(self, claims: T) -> Self::Attached;
}

/// Verification outcome.
pub type Verification = Result<(), Invalid>;

/// Invalid verifiable claims.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum Invalid {
    #[error("invalid claims: {0}")]
    Claims(#[from] InvalidClaims),

    #[error("invalid proof: {0}")]
    Proof(#[from] InvalidProof),
}

/// Arbitrary resource provider.
pub trait ResourceProvider<T> {
    /// Returns a reference to the resource of type `T`.
    fn get_resource(&self) -> &T;
}

/// Anything can return the unit resource.
impl<T> ResourceProvider<()> for T {
    fn get_resource(&self) -> &() {
        &()
    }
}

/// Type that provides a public key resolver.
pub trait ResolverProvider {
    /// Public key resolver.
    type Resolver;

    /// Returns a reference to the environment's public key resolver.
    fn resolver(&self) -> &Self::Resolver;
}

impl<E: ResolverProvider> ResolverProvider for &E {
    type Resolver = E::Resolver;

    fn resolver(&self) -> &Self::Resolver {
        E::resolver(*self)
    }
}

/// Type that provides date and time.
///
/// Used to check the validity period of given claims and proofs, with
/// [`check_valid_from`] and [`check_valid_until`].
pub trait DateTimeProvider {
    /// Returns the current date and time.
    fn date_time(&self) -> DateTime<Utc>;

    /// Returns the clock skew tolerated when checking validity periods.
    ///
    /// A validity period is accepted if it covers any instant within
    /// `date_time() ± clock_skew()`. The sign of the returned duration is
    /// ignored. Defaults to zero.
    fn clock_skew(&self) -> Duration {
        Duration::zero()
    }
}

impl<E: DateTimeProvider> DateTimeProvider for &E {
    fn date_time(&self) -> DateTime<Utc> {
        E::date_time(*self)
    }

    fn clock_skew(&self) -> Duration {
        E::clock_skew(*self)
    }
}

/// Returns the magnitude of the provider's clock skew.
///
/// A negative skew whose magnitude does not fit in a [`Duration`] (possible
/// for [`Duration::MIN`] in some `chrono` versions) gives [`Duration::MAX`].
fn clock_skew_magnitude(env: &impl DateTimeProvider) -> Duration {
    let skew = env.clock_skew();
    if skew < Duration::zero() {
        Duration::zero().checked_sub(&skew).unwrap_or(Duration::MAX)
    } else {
        skew
    }
}

/// Converts `date_time`, a local date and time at the UTC offset `offset`, to
/// UTC.
///
/// Returns `None` if the offset moves the date out of the range of
/// `DateTime<Utc>`. Use it for dates that come from claims or proofs, which
/// can hold any year that `NaiveDateTime` can.
pub fn local_date_time_to_utc(
    date_time: NaiveDateTime,
    offset: FixedOffset,
) -> Option<DateTime<Utc>> {
    date_time
        .and_local_timezone(offset)
        .single()
        .map(|date_time| date_time.with_timezone(&Utc))
}

/// Checks that a validity period starting at `valid_from` has started.
///
/// Fails with [`InvalidClaims::Premature`] if `valid_from` is later than the
/// provider's date and time plus its clock skew.
pub fn check_valid_from(env: &impl DateTimeProvider, valid_from: DateTime<Utc>) -> ClaimsValidity {
    let now = env.date_time();
    match now.checked_add_signed(clock_skew_magnitude(env)) {
        Some(latest_now) if valid_from > latest_now => {
            Err(InvalidClaims::Premature { now, valid_from })
        }
        _ => Ok(()),
    }
}

/// Checks that a validity period ending at `valid_until` has not ended.
///
/// The end is exclusive: fails with [`InvalidClaims::Expired`] if
/// `valid_until` is not later than the provider's date and time minus its
/// clock skew.
pub fn check_valid_until(
    env: &impl DateTimeProvider,
    valid_until: DateTime<Utc>,
) -> ClaimsValidity {
    let now = env.date_time();
    match now.checked_sub_signed(clock_skew_magnitude(env)) {
        Some(earliest_now) if valid_until <= earliest_now => {
            Err(InvalidClaims::Expired { now, valid_until })
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn params(skew_seconds: i64) -> VerificationParameters<()> {
        VerificationParameters::from_resolver(())
            .with_date_time(Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap())
            .with_clock_skew(Duration::seconds(skew_seconds))
    }

    fn at(seconds_from_now: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap() + Duration::seconds(seconds_from_now)
    }

    #[test]
    fn valid_from_without_skew() {
        assert_eq!(check_valid_from(&params(0), at(0)), Ok(()));
        assert_eq!(check_valid_from(&params(0), at(-1)), Ok(()));
        assert!(matches!(
            check_valid_from(&params(0), at(1)),
            Err(InvalidClaims::Premature { .. })
        ));
    }

    #[test]
    fn valid_until_without_skew() {
        assert_eq!(check_valid_until(&params(0), at(1)), Ok(()));
        assert!(matches!(
            check_valid_until(&params(0), at(0)),
            Err(InvalidClaims::Expired { .. })
        ));
        assert!(matches!(
            check_valid_until(&params(0), at(-1)),
            Err(InvalidClaims::Expired { .. })
        ));
    }

    #[test]
    fn clock_skew_widens_the_window() {
        assert_eq!(check_valid_from(&params(60), at(60)), Ok(()));
        assert!(check_valid_from(&params(60), at(61)).is_err());
        assert_eq!(check_valid_until(&params(60), at(-59)), Ok(()));
        assert!(check_valid_until(&params(60), at(-60)).is_err());

        // The sign of the skew is ignored.
        assert_eq!(check_valid_from(&params(-60), at(60)), Ok(()));
        assert_eq!(check_valid_until(&params(-60), at(-59)), Ok(()));
    }

    #[test]
    fn maximum_clock_skew_accepts_any_date() {
        let p = VerificationParameters::from_resolver(()).with_clock_skew(Duration::MAX);
        assert_eq!(check_valid_from(&p, DateTime::<Utc>::MAX_UTC), Ok(()));
        assert_eq!(check_valid_until(&p, DateTime::<Utc>::MIN_UTC), Ok(()));
    }

    #[test]
    fn minimum_clock_skew_accepts_any_date() {
        let p = VerificationParameters::from_resolver(()).with_clock_skew(Duration::MIN);
        assert_eq!(check_valid_from(&p, DateTime::<Utc>::MAX_UTC), Ok(()));
        assert_eq!(check_valid_until(&p, DateTime::<Utc>::MIN_UTC), Ok(()));
    }

    #[test]
    fn local_date_time_out_of_range() {
        let max = chrono::NaiveDate::MAX.and_hms_opt(23, 59, 59).unwrap();
        let min = chrono::NaiveDate::MIN.and_hms_opt(0, 0, 0).unwrap();
        let plus_14h = FixedOffset::east_opt(14 * 3600).unwrap();
        let minus_14h = FixedOffset::west_opt(14 * 3600).unwrap();
        assert_eq!(local_date_time_to_utc(max, minus_14h), None);
        assert_eq!(local_date_time_to_utc(min, plus_14h), None);
        assert_eq!(
            local_date_time_to_utc(at(0).naive_utc(), plus_14h),
            Some(at(-14 * 3600))
        );
    }

    #[test]
    fn errors_report_the_unskewed_time() {
        assert_eq!(
            check_valid_until(&params(60), at(-120)),
            Err(InvalidClaims::Expired {
                now: at(0),
                valid_until: at(-120)
            })
        );
    }
}
