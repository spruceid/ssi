use std::str::FromStr;

use chrono::{prelude::*, Duration, LocalResult};
use ordered_float::NotNan;
use serde::{Deserialize, Serialize, Serializer};

/// JSON numeric value representing the number of seconds from
/// 1970-01-01T00:00:00Z UTC until the specified UTC date/time, ignoring leap
/// seconds.
///
/// A `NumericDate` always lies in the range of [`DateTime<Utc>`]: every
/// constructor (including deserialization and parsing) refuses values outside
/// of it with [`NumericDateConversionError::OutOfRange`], so converting a
/// `NumericDate` into a [`DateTime<Utc>`] never fails.
///
/// See: <https://datatracker.ietf.org/doc/html/rfc7519#section-2>
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NumericDate(#[serde(serialize_with = "interop_serialize")] NotNan<f64>);

/// As many JWT libraries only accept integers, this serializer aims for a
/// middle ground by serializing a date as an integer if it does not have
/// fractional seconds. Otherwise a trailing `.0` is always present.
fn interop_serialize<S>(x: &f64, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if x.fract() != 0.0 {
        s.serialize_f64(*x)
    } else {
        s.serialize_i64(*x as i64)
    }
}

#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum NumericDateConversionError {
    #[error("Not a number")]
    Nan,

    #[error("Invalid float literal")]
    InvalidFloatLiteral,

    /// The value is infinite or outside of the range of [`DateTime<Utc>`].
    #[error("Date out of range")]
    OutOfRange,
}

impl From<ordered_float::FloatIsNan> for NumericDateConversionError {
    fn from(_: ordered_float::FloatIsNan) -> Self {
        Self::Nan
    }
}

impl NumericDate {
    /// Return the f64-valued number of seconds represented by this NumericDate.
    pub fn as_seconds(self) -> f64 {
        *self.0
    }

    /// Try to create NumericDate from a f64 value.
    ///
    /// Fails with [`NumericDateConversionError::Nan`] on NaN and with
    /// [`NumericDateConversionError::OutOfRange`] when the value is infinite
    /// or does not fit in a [`DateTime<Utc>`].
    pub fn try_from_seconds(seconds: f64) -> Result<Self, NumericDateConversionError> {
        let seconds = NotNan::new(seconds)?;
        match seconds_to_date_time(*seconds) {
            Some(_) => Ok(NumericDate(seconds)),
            None => Err(NumericDateConversionError::OutOfRange),
        }
    }

    /// Returns this date as a [`DateTime<Utc>`].
    pub fn to_date_time(self) -> DateTime<Utc> {
        // UNWRAP SAFETY: every constructor checks that the value is in range.
        seconds_to_date_time(*self.0).unwrap()
    }
}

/// Converts a number of seconds since the Unix epoch into a date-time, or
/// `None` if it is not finite or out of the range of [`DateTime<Utc>`].
fn seconds_to_date_time(seconds: f64) -> Option<DateTime<Utc>> {
    if !seconds.is_finite() {
        return None;
    }

    let whole_seconds = seconds.floor();
    // `as` saturates, so check the range before casting.
    if whole_seconds < i64::MIN as f64 || whole_seconds >= i64::MAX as f64 {
        return None;
    }

    let fractional_nanoseconds =
        (((seconds - whole_seconds) * 1_000_000_000.0).floor() as u32).min(999_999_999);
    Utc.timestamp_opt(whole_seconds as i64, fractional_nanoseconds)
        .single()
}

impl<'de> Deserialize<'de> for NumericDate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let seconds = f64::deserialize(deserializer)?;
        Self::try_from_seconds(seconds).map_err(serde::de::Error::custom)
    }
}

/// Note that this will panic if the addition goes out-of-range.
impl std::ops::Add<Duration> for NumericDate {
    type Output = NumericDate;
    fn add(self, rhs: Duration) -> Self::Output {
        let self_dtu: DateTime<Utc> = self.into();
        Self::Output::from(self_dtu + rhs)
    }
}

/// Note that this will panic if the addition goes out-of-range.
impl std::ops::Sub<NumericDate> for NumericDate {
    type Output = Duration;
    fn sub(self, rhs: NumericDate) -> Self::Output {
        let self_dtu: DateTime<Utc> = self.into();
        let rhs_dtu: DateTime<Utc> = rhs.into();
        self_dtu - rhs_dtu
    }
}

/// Note that this will panic if the addition goes out-of-range.
impl std::ops::Sub<Duration> for NumericDate {
    type Output = NumericDate;
    fn sub(self, rhs: Duration) -> Self::Output {
        let self_dtu: DateTime<Utc> = self.into();
        Self::Output::from(self_dtu - rhs)
    }
}

impl From<i32> for NumericDate {
    fn from(value: i32) -> Self {
        Self(NotNan::new(value as f64).unwrap())
    }
}

impl TryFrom<i64> for NumericDate {
    type Error = NumericDateConversionError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::try_from_seconds(value as f64)
    }
}

impl TryFrom<f64> for NumericDate {
    type Error = NumericDateConversionError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::try_from_seconds(value)
    }
}

impl From<DateTime<Utc>> for NumericDate {
    fn from(dtu: DateTime<Utc>) -> Self {
        // Have to take seconds and nanoseconds separately in order to get the full allowable
        // range of microsecond-precision values as described above.
        let whole_seconds = dtu.timestamp() as f64;
        let fractional_seconds = match dtu.timestamp_nanos_opt() {
            Some(nanos) => nanos.rem_euclid(1_000_000_000) as f64 * 1.0e-9,
            None => dtu.timestamp_micros().rem_euclid(1_000_000) as f64 * 1.0e-6,
        };

        // Near the end of the `DateTime<Utc>` range, adding the fraction can
        // round up past the last representable second: keep the whole
        // seconds in that case.
        Self::try_from_seconds(whole_seconds + fractional_seconds)
            .or_else(|_| Self::try_from_seconds(whole_seconds))
            // UNWRAP SAFETY: the whole seconds of a `DateTime<Utc>` are in range.
            .unwrap()
    }
}

impl From<DateTime<FixedOffset>> for NumericDate {
    fn from(dtfo: DateTime<FixedOffset>) -> Self {
        DateTime::<Utc>::from(dtfo).into()
    }
}

impl From<NumericDate> for DateTime<Utc> {
    fn from(nd: NumericDate) -> Self {
        nd.to_date_time()
    }
}

impl From<NumericDate> for LocalResult<DateTime<Utc>> {
    fn from(nd: NumericDate) -> Self {
        LocalResult::Single(nd.to_date_time())
    }
}

impl FromStr for NumericDate {
    type Err = NumericDateConversionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let f: f64 = s
            .parse()
            .map_err(|_| NumericDateConversionError::InvalidFloatLiteral)?;
        Self::try_from_seconds(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_range_values_are_refused() {
        for seconds in [
            1e300,
            -1e300,
            f64::INFINITY,
            f64::NEG_INFINITY,
            i64::MAX as f64,
            i64::MIN as f64,
            -1e15,
            1e15,
        ] {
            assert!(
                matches!(
                    NumericDate::try_from_seconds(seconds),
                    Err(NumericDateConversionError::OutOfRange)
                ),
                "{seconds} accepted"
            );
        }

        assert!(matches!(
            NumericDate::try_from_seconds(f64::NAN),
            Err(NumericDateConversionError::Nan)
        ));
    }

    #[test]
    fn out_of_range_json_is_refused() {
        for json in [
            "1e300",
            "-1e300",
            "9223372036854775807",
            "-1000000000000000",
        ] {
            assert!(
                serde_json::from_str::<NumericDate>(json).is_err(),
                "{json} accepted"
            );
        }

        for s in ["1e300", "inf", "-inf", "NaN"] {
            assert!(s.parse::<NumericDate>().is_err(), "{s} accepted");
        }
    }

    #[test]
    fn in_range_values_convert() {
        let date: NumericDate = serde_json::from_str("946684800").unwrap();
        assert_eq!(
            DateTime::<Utc>::from(date),
            Utc.with_ymd_and_hms(2000, 1, 1, 0, 0, 0).unwrap()
        );

        let date: NumericDate = serde_json::from_str("946684800.5").unwrap();
        assert_eq!(date.to_date_time().timestamp_subsec_millis(), 500);

        // The ends of the `DateTime<Utc>` range survive a round trip.
        for dt in [DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC] {
            let date = NumericDate::from(dt);
            assert_eq!(date.to_date_time().timestamp(), dt.timestamp());
            let json = serde_json::to_string(&date).unwrap();
            let parsed: NumericDate = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, date);
        }
    }
}
