//! Selective Disclosure for JWTs ([SD-JWT]).
//!
//! [SD-JWT]: <https://datatracker.ietf.org/doc/draft-ietf-oauth-selective-disclosure-jwt/>
//!
//! # Usage
//!
//! Contrarily to regular JWTs or JWSs that can be verified directly after
//! being decoded, SD-JWTs claims need to be revealed before being validated.
//! The standard path looks like this:
//! ```text
//! ┌───────┐                     ┌──────────────┐                            ┌───────────────┐
//! │       │                     │              │                            │               │
//! │ SdJwt │ ─► SdJwt::decode ─► │ DecodedSdJwt │ ─► DecodedSdJwt::reveal ─► │ RevealedSdJwt │
//! │       │                     │              │                            │               │
//! └───────┘                     └──────────────┘                            └───────────────┘
//! ```
//!
//! The base SD-JWT type is [`SdJwt`] (or [`SdJwtBuf`] if you want to own the
//! SD-JWT). The [`SdJwt::decode`] function decodes the SD-JWT header, payload
//! and disclosures into a [`DecodedSdJwt`]. At this point the payload claims
//! are still concealed and cannot be validated. The [`DecodedSdJwt::reveal`]
//! function uses the disclosures to reveal the disclosed claims and discard
//! the non-disclosed claims. The result is a [`RevealedSdJwt`] containing the
//! revealed JWT, and a set of JSON pointers ([`JsonPointerBuf`]) mapping each
//! revealed claim to its disclosure. The [`RevealedSdJwt::verify`] function
//! can then be used to verify the JWT as usual.
//!
//! Alternatively, if you don't care about the byproducts of decoding and
//! revealing the claims, a [`SdJwt::decode_reveal_verify`] function is provided
//! to decode, reveal and verify the claims directly.
#![warn(missing_docs)]
use std::{
    borrow::{Borrow, Cow},
    collections::BTreeMap,
    fmt::{self, Write},
    ops::Deref,
    str::FromStr,
};

use rand::{CryptoRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use ssi_claims_core::{
    ClaimsValidity, DateTimeProvider, Invalid, InvalidClaims, ProofValidationError,
    ResolverProvider, SignatureError, ValidateClaims, Verification,
};
use ssi_core::BytesBuf;
pub use ssi_core::{json_pointer, JsonPointer, JsonPointerBuf};
use ssi_jwk::{JWKResolver, JWK};
use ssi_jws::{DecodedJws, Jws, JwsPayload, JwsSignature, JwsSigner, ValidateJwsHeader};
use ssi_jwt::{AnyClaims, Claim, ClaimSet, DecodedJwt, InvalidClaimValue, JWTClaims};

mod conceal;
mod decode;
mod digest;
mod disclosure;
mod kb;
mod reveal;
pub(crate) mod utils;

pub use conceal::*;
pub use decode::*;
pub use digest::*;
pub use disclosure::*;
pub use kb::*;
pub use reveal::*;
use utils::is_url_safe_base64_char;

const SD_CLAIM_NAME: &str = "_sd";
const SD_ALG_CLAIM_NAME: &str = "_sd_alg";
const CNF_CLAIM_NAME: &str = "cnf";
const ARRAY_CLAIM_ITEM_PROPERTY_NAME: &str = "...";

/// Invalid SD-JWT error.
#[derive(Debug, thiserror::Error)]
#[error("invalid SD-JWT")]
pub struct InvalidSdJwt<T = String>(pub T);

impl<T: ?Sized + ToOwned> InvalidSdJwt<&T> {
    /// Takes ownership of the inner value.
    pub fn into_owned(self) -> InvalidSdJwt<T::Owned> {
        InvalidSdJwt(self.0.to_owned())
    }
}

/// Creates a new static SD-JWT reference from a string literal.
#[macro_export]
#[collapse_debuginfo(no)]
macro_rules! sd_jwt {
    ($value:literal) => {
        match $crate::SdJwt::from_str_const($value) {
            Ok(value) => value,
            Err(_) => panic!("invalid SD-JWT"),
        }
    };
}

/// SD-JWT, with an optional KB-JWT.
///
/// # Grammar
///
/// ```abnf
/// ALPHA = %x41-5A / %x61-7A ; A-Z / a-z
/// DIGIT = %x30-39 ; 0-9
/// BASE64URL = 1*(ALPHA / DIGIT / "-" / "_")
/// JWT = BASE64URL "." BASE64URL "." BASE64URL
/// DISCLOSURE = BASE64URL
/// SD-JWT = JWT "~" *[DISCLOSURE "~"]
/// ```
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SdJwt([u8]);

impl SdJwt {
    /// Parses the given `input` as an SD-JWT.
    ///
    /// Returns an error if it is not a valid SD-JWT.
    pub fn new<T: ?Sized + AsRef<[u8]>>(input: &T) -> Result<&Self, InvalidSdJwt<&T>> {
        let bytes = input.as_ref();
        if Self::validate(bytes) {
            Ok(unsafe { Self::new_unchecked(bytes) })
        } else {
            Err(InvalidSdJwt(input))
        }
    }

    /// Parses the given `input` string as an SD-JWT.
    ///
    /// Returns an error if it is not a valid SD-JWT.
    pub const fn from_str_const(input: &str) -> Result<&Self, InvalidSdJwt<&str>> {
        let bytes = input.as_bytes();
        if Self::validate(bytes) {
            Ok(unsafe { Self::new_unchecked(bytes) })
        } else {
            Err(InvalidSdJwt(input))
        }
    }

    /// Checks that the given input is a SD-JWT, with an optional KB-JWT.
    pub const fn validate(bytes: &[u8]) -> bool {
        let mut d_start = 0;

        // Find the first `~` (start of disclosures).
        loop {
            if d_start >= bytes.len() {
                return false;
            }

            if bytes[d_start] == b'~' {
                break;
            }

            d_start += 1
        }

        // Validate the JWT.
        if !Jws::validate_range(bytes, 0, d_start) {
            return false;
        }

        // Find the last `~` (end of disclosures).
        let mut d_end = bytes.len() - 1;
        while bytes[d_end] != b'~' {
            d_end -= 1
        }

        // Validate the KB-JWT.
        let kb_start = d_end + 1;
        if kb_start != bytes.len() && !Jws::validate_range(bytes, kb_start, bytes.len()) {
            return false;
        }

        // Parse disclosures.
        let mut i = d_start;
        while i < d_end {
            // Skip the `~`
            i += 1;

            loop {
                if i >= bytes.len() {
                    // Missing terminating `~`.
                    return false;
                }

                // End of disclosure.
                if bytes[i] == b'~' {
                    break;
                }

                // Not a disclosure.
                if !is_url_safe_base64_char(bytes[i]) {
                    return false;
                }

                i += 1
            }
        }

        true
    }

    /// Creates a new SD-JWT from the given `input` without validation.
    ///
    /// # Safety
    ///
    /// The input value **must** be a valid SD-JWT.
    pub const unsafe fn new_unchecked(input: &[u8]) -> &Self {
        std::mem::transmute(input)
    }

    /// Returns the underlying bytes of the SD-JWT.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns this SD-JWT as a string.
    pub fn as_str(&self) -> &str {
        unsafe {
            // SAFETY: SD-JWT are valid UTF-8 strings by definition.
            std::str::from_utf8_unchecked(&self.0)
        }
    }

    /// Returns the byte-position just after the issuer-signed JWT.
    ///
    /// This corresponds to the first `~` character.
    fn jwt_end(&self) -> usize {
        self.0.iter().copied().position(|c| c == b'~').unwrap()
    }

    /// Returns the byte-position ending the disclosure list.
    ///
    /// This corresponds to the last `~` character.
    fn disclosures_end(&self) -> usize {
        let mut i = self.0.len() - 1;
        while self.0[i] != b'~' {
            i -= 1;
        }
        i
    }

    /// Returns the byte-position of the start of the KB-JWT, if any.
    fn kb_start(&self) -> Option<usize> {
        let i = self.disclosures_end() + 1;
        if i < self.0.len() {
            Some(i)
        } else {
            None
        }
    }

    /// Returns the issuer-signed JWT.
    pub fn jwt(&self) -> &Jws {
        unsafe {
            // SAFETY: we already validated the SD-JWT and know it
            // starts with a valid JWT.
            Jws::new_unchecked(&self.0[..self.jwt_end()])
        }
    }

    /// Returns an iterator over the disclosures of the SD-JWT.
    pub fn disclosures(&'_ self) -> Disclosures<'_> {
        Disclosures {
            bytes: &self.0,
            offset: self.jwt_end(),
            end: self.disclosures_end(),
        }
    }

    /// Checks whether or not this SD-JWT has an associated KB-JWT.
    pub fn has_kb(&self) -> bool {
        self.kb_start().is_some()
    }

    /// Returns the KB-JWT, if any.
    pub fn kb(&self) -> Option<&Jws> {
        self.kb_start()
            .map(|i| unsafe { Jws::new_unchecked(&self.0[i..]) })
    }

    /// Decodes the KB-JWT, if any.
    pub fn decode_kb(&self) -> Result<Option<DecodedJws<'_, KbJwtPayload>>, DecodeError> {
        match self.kb() {
            Some(kb_jwt) => Ok(Some(
                kb_jwt
                    .decode()?
                    .try_map(|data| serde_json::from_slice(&data))?,
            )),
            None => Ok(None),
        }
    }

    /// Returns this SD-JWT, without the eventual KB-JWT.
    pub fn trim_kb(&self) -> &Self {
        unsafe { Self::new_unchecked(&self.0[..self.kb_start().unwrap_or(self.0.len())]) }
    }

    /// Returns references to each part of this SD-JWT.
    pub fn parts(&'_ self) -> PartsRef<'_> {
        PartsRef {
            jwt: self.jwt(),
            disclosures: self.disclosures().collect(),
            kb: self.kb(),
        }
    }

    /// Decode a compact SD-JWT.
    pub fn decode(&'_ self) -> Result<DecodedSdJwt<'_>, DecodeError> {
        self.parts().decode()
    }

    /// Decodes and reveals the SD-JWT.
    pub fn decode_reveal<T: DeserializeOwned>(
        &'_ self,
    ) -> Result<RevealedSdJwt<'_, T>, RevealError> {
        self.parts().decode_reveal()
    }

    /// Decodes and reveals the SD-JWT.
    pub fn decode_reveal_any(&'_ self) -> Result<RevealedSdJwt<'_>, RevealError> {
        self.parts().decode_reveal_any()
    }

    /// Decodes and verifies a compact SD-JWT without revealing the concealed
    /// claims.
    ///
    /// Checks the signature and the visible registered claims `exp`, `nbf` and
    /// `iat` of the issuer-signed JWT, with the clock skew of `params`. A
    /// registered claim that the issuer made selectively disclosable is not
    /// checked, even when its disclosure is present: use
    /// [`Self::decode_reveal_verify`] to check it.
    pub async fn decode_verify_concealed<P>(
        &'_ self,
        params: P,
    ) -> Result<(DecodedSdJwt<'_>, Verification), ProofValidationError>
    where
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        self.parts().decode_verify_concealed(params).await
    }

    /// Decodes, reveals and verify a compact SD-JWT.
    ///
    /// Only the registered JWT claims will be validated.
    /// If you need to validate custom claims, use the
    /// [`Self::decode_reveal_verify`] method with `T` defining the custom
    /// claims.
    ///
    /// Returns the decoded JWT with the verification status.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn decode_reveal_verify_any<P>(
        &'_ self,
        params: P,
    ) -> Result<(RevealedSdJwt<'_>, Verification), ProofValidationError>
    where
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        self.parts().decode_reveal_verify_any(params).await
    }

    /// Decodes, reveals and verify a compact SD-JWT.
    ///
    /// The type parameter `T` corresponds to the set of private JWT claims
    /// contained in the encoded SD-JWT. If you don't know what value to use
    /// for this parameter, you can use the [`Self::decode_reveal_verify_any`]
    /// function instead.
    ///
    /// Returns the decoded JWT with the verification status.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn decode_reveal_verify<T, P>(
        &'_ self,
        params: P,
    ) -> Result<(RevealedSdJwt<'_, T>, Verification), ProofValidationError>
    where
        T: ClaimSet + DeserializeOwned + ValidateClaims<P, JwsSignature>,
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        self.parts().decode_reveal_verify(params).await
    }

    /// Decodes, reveals and verify a compact SD-JWT, and requires a valid
    /// KB-JWT.
    ///
    /// In addition to the checks of [`Self::decode_reveal_verify`], this
    /// verifies the KB-JWT signature with the holder key found in the `cnf.jwk`
    /// claim of the issuer-signed JWT, and validates the `typ` header and the
    /// `iat`, `aud`, `nonce` and `sd_hash` claims, as defined in
    /// [RFC 9901, Section 7.3].
    ///
    /// The verification fails if the KB-JWT or the `cnf.jwk` claim is missing.
    /// Other confirmation methods are not supported.
    ///
    /// This does not check the `typ` header or the `aud` claim of the
    /// issuer-signed JWT, and does not report an `exp` or `nbf` claim that the
    /// holder did not disclose. It keeps no state, so the caller must accept
    /// each nonce only once to prevent replay.
    ///
    /// The clock skew of `params` applies to the `iat`, `nbf` and `exp` claims
    /// of both JWTs, but does not extend [`ExpectedKeyBinding::max_age`].
    ///
    /// Returns the revealed SD-JWT only if the presentation is valid. The inner
    /// error means that a check failed. The outer error means that the
    /// verification could not complete, or that a signature is wrong.
    ///
    /// [RFC 9901, Section 7.3]: <https://www.rfc-editor.org/rfc/rfc9901.html#section-7.3>
    pub async fn decode_reveal_verify_kb<T, P>(
        &'_ self,
        params: P,
        expected: ExpectedKeyBinding<'_>,
    ) -> Result<Result<RevealedSdJwt<'_, T>, Invalid>, ProofValidationError>
    where
        T: ClaimSet + DeserializeOwned + ValidateClaims<P, JwsSignature>,
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        let now = params.date_time();
        let clock_skew = params.clock_skew();
        let decoded = self.decode().map_err(ProofValidationError::input_data)?;
        let holder_jwk = decoded.jwt.signing_bytes.payload.holder_jwk()?;

        let (revealed, verification) = decoded.reveal_verify(params).await?;
        if let Err(e) = verification {
            return Ok(Err(e));
        }

        let Some(holder_jwk) = holder_jwk else {
            return Ok(Err(InvalidClaims::other("missing `cnf.jwk` claim").into()));
        };

        let verification = self
            .verify_kb(&holder_jwk, revealed.sd_alg, &expected, now, clock_skew)
            .await?;

        Ok(verification.map(|()| revealed))
    }
}

impl AsRef<str> for SdJwt {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for SdJwt {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Display for SdJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Debug for SdJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl serde::Serialize for SdJwt {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.as_str().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for &'de SdJwt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        SdJwt::new(<&'de str>::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Owned SD-JWT.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SdJwtBuf(Vec<u8>);

impl SdJwtBuf {
    /// Creates a new owned SD-JWT.
    pub fn new<B: BytesBuf>(bytes: B) -> Result<Self, InvalidSdJwt<B>> {
        if SdJwt::validate(bytes.as_ref()) {
            Ok(Self(bytes.into()))
        } else {
            Err(InvalidSdJwt(bytes))
        }
    }

    /// Creates a new owned SD-JWT without validating the input bytes.
    ///
    /// # Safety
    ///
    /// The input `bytes` **must** represent an SD-JWT.
    pub unsafe fn new_unchecked(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Conceals and sign the given claims.
    pub async fn conceal_and_sign(
        claims: &JWTClaims<impl Serialize>,
        sd_alg: SdAlg,
        pointers: &[impl Borrow<JsonPointer>],
        signer: impl JwsSigner,
    ) -> Result<Self, SignatureError> {
        DecodedSdJwt::conceal_and_sign(claims, sd_alg, pointers, signer)
            .await
            .map(DecodedSdJwt::into_encoded)
    }

    /// Conceals and sign the given claims.
    pub async fn conceal_and_sign_with(
        claims: &JWTClaims<impl Serialize>,
        sd_alg: SdAlg,
        pointers: &[impl Borrow<JsonPointer>],
        signer: impl JwsSigner,
        rng: impl CryptoRng + RngCore,
    ) -> Result<Self, SignatureError> {
        DecodedSdJwt::conceal_and_sign_with(claims, sd_alg, pointers, signer, rng)
            .await
            .map(DecodedSdJwt::into_encoded)
    }

    /// Borrows the SD-JWT.
    pub fn as_sd_jwt(&self) -> &SdJwt {
        unsafe { SdJwt::new_unchecked(&self.0) }
    }

    /// Turns this SD-JWT into a byte string.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Turns this SD-JWT into a string.
    pub fn into_string(self) -> String {
        unsafe {
            // SAFETY: SD-JWTs are valid UTF-8 strings.
            String::from_utf8_unchecked(self.0)
        }
    }

    /// Removes any eventual KB-JWT.
    pub fn remove_kb(&mut self) {
        if let Some(i) = self.kb_start() {
            self.0.truncate(i);
        }
    }

    /// Sets the KB-JWT part of this SD-JWT.
    ///
    /// This will replace any eventual KB-JWT.
    pub fn set_kb(&mut self, jwt: &Jws) {
        self.remove_kb();
        self.0.extend_from_slice(jwt.as_bytes());
    }
}

impl Deref for SdJwtBuf {
    type Target = SdJwt;

    fn deref(&self) -> &Self::Target {
        self.as_sd_jwt()
    }
}

impl Borrow<SdJwt> for SdJwtBuf {
    fn borrow(&self) -> &SdJwt {
        self.as_sd_jwt()
    }
}

impl AsRef<SdJwt> for SdJwtBuf {
    fn as_ref(&self) -> &SdJwt {
        self.as_sd_jwt()
    }
}

impl AsRef<str> for SdJwtBuf {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for SdJwtBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Display for SdJwtBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl fmt::Debug for SdJwtBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_str().fmt(f)
    }
}

impl FromStr for SdJwtBuf {
    type Err = InvalidSdJwt;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s.to_owned())
    }
}

impl serde::Serialize for SdJwtBuf {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.as_str().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for SdJwtBuf {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Iterator over the disclosures of an SD-JWT.
pub struct Disclosures<'a> {
    /// SD-JWT bytes.
    bytes: &'a [u8],

    /// Offset of the beginning of the next disclosure (if any), including the
    /// starting `~`.
    offset: usize,

    /// Offset of the end of the disclosure list.
    end: usize,
}

impl<'a> Iterator for Disclosures<'a> {
    type Item = &'a Disclosure;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset < self.end {
            self.offset += 1;
            let start = self.offset;

            while self.bytes[self.offset] != b'~' {
                self.offset += 1;
            }

            let disclosure = unsafe {
                // SAFETY: we already validated the SD-JWT and know
                // it is composed of valid disclosures.
                Disclosure::new_unchecked(&self.bytes[start..self.offset])
            };

            Some(disclosure)
        } else {
            None
        }
    }
}

/// SD-JWT components to be presented for decoding and validation whether coming
/// from a compact representation, enveloping JWT, etc.
#[derive(Debug, PartialEq)]
pub struct PartsRef<'a> {
    /// JWT who's claims can be selectively disclosed.
    pub jwt: &'a Jws,

    /// Disclosures for associated JWT
    pub disclosures: Vec<&'a Disclosure>,

    /// Optional KB-JWT.
    pub kb: Option<&'a Jws>,
}

impl<'a> PartsRef<'a> {
    /// Creates a new `PartsRef`.
    pub fn new(jwt: &'a Jws, disclosures: Vec<&'a Disclosure>, kb: Option<&'a Jws>) -> Self {
        Self {
            jwt,
            disclosures,
            kb,
        }
    }

    /// Decodes and reveals the SD-JWT.
    pub fn decode_reveal<T: DeserializeOwned>(self) -> Result<RevealedSdJwt<'a, T>, RevealError> {
        let decoded = self.decode()?;
        decoded.reveal()
    }

    /// Decodes and reveals the SD-JWT.
    pub fn decode_reveal_any(self) -> Result<RevealedSdJwt<'a>, RevealError> {
        let decoded = self.decode()?;
        decoded.reveal_any()
    }

    /// Decodes and verifies a compact SD-JWT without revealing the concealed
    /// claims.
    ///
    /// Checks the signature and the visible registered claims `exp`, `nbf` and
    /// `iat` of the issuer-signed JWT, with the clock skew of `params`. A
    /// registered claim that the issuer made selectively disclosable is not
    /// checked, even when its disclosure is present: use
    /// [`Self::decode_reveal_verify`] to check it.
    pub async fn decode_verify_concealed<P>(
        self,
        params: P,
    ) -> Result<(DecodedSdJwt<'a>, Verification), ProofValidationError>
    where
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        let decoded = self.decode().map_err(ProofValidationError::input_data)?;
        let verification = decoded.verify_concealed(params).await?;
        Ok((decoded, verification))
    }

    /// Decodes, reveals and verify a compact SD-JWT.
    ///
    /// Only the registered JWT claims will be validated.
    /// If you need to validate custom claims, use the
    /// [`Self::decode_reveal_verify`] method with `T` defining the custom
    /// claims.
    ///
    /// Returns the decoded JWT with the verification status.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn decode_reveal_verify_any<P>(
        self,
        params: P,
    ) -> Result<(RevealedSdJwt<'a>, Verification), ProofValidationError>
    where
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        let decoded = self.decode().map_err(ProofValidationError::input_data)?;
        decoded.reveal_verify_any(params).await
    }

    /// Decodes, reveals and verify a compact SD-JWT.
    ///
    /// The type parameter `T` corresponds to the set of private JWT claims
    /// contained in the encoded SD-JWT. If you don't know what value to use
    /// for this parameter, you can use the [`Self::decode_reveal_verify_any`]
    /// function instead.
    ///
    /// Returns the decoded JWT with the verification status.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn decode_reveal_verify<T, P>(
        self,
        params: P,
    ) -> Result<(RevealedSdJwt<'a, T>, Verification), ProofValidationError>
    where
        T: ClaimSet + DeserializeOwned + ValidateClaims<P, JwsSignature>,
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        let decoded = self.decode().map_err(ProofValidationError::input_data)?;
        decoded.reveal_verify(params).await
    }
}

impl fmt::Display for PartsRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.jwt.fmt(f)?;
        f.write_char('~')?;

        for d in &self.disclosures {
            d.fmt(f)?;
            f.write_char('~')?;
        }

        Ok(())
    }
}

/// Undisclosed SD-JWT payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdJwtPayload {
    /// Hash algorithm used by the Issuer to generate the digests.
    #[serde(rename = "_sd_alg")]
    pub sd_alg: SdAlg,

    /// Other claims.
    #[serde(flatten)]
    pub claims: serde_json::Map<String, Value>,
}

impl SdJwtPayload {
    fn holder_jwk(&self) -> Result<Option<JWK>, ProofValidationError> {
        self.claims
            .get(CNF_CLAIM_NAME)
            .and_then(|cnf| cnf.get("jwk"))
            .map(JWK::deserialize)
            .transpose()
            .map_err(ProofValidationError::input_data)
    }
}

impl JwsPayload for SdJwtPayload {
    fn payload_bytes(&'_ self) -> Cow<'_, [u8]> {
        Cow::Owned(serde_json::to_vec(self).unwrap())
    }
}

impl<E> ValidateJwsHeader<E> for SdJwtPayload {}

/// Gives access to the claims of the payload that are not concealed.
impl ClaimSet for SdJwtPayload {
    fn contains<C: Claim>(&self) -> bool {
        self.claims.contains_key(C::JWT_CLAIM_NAME)
    }

    fn try_get<C: Claim>(&self) -> Result<Option<Cow<'_, C>>, InvalidClaimValue> {
        self.claims
            .get(C::JWT_CLAIM_NAME)
            .map(|value| C::deserialize(value).map(Cow::Owned))
            .transpose()
            .map_err(Into::into)
    }
}

/// Validates the registered JWT claims that are not concealed (`iat`, `nbf`
/// and `exp`) against the verifier's date and time.
impl<E, P> ValidateClaims<E, P> for SdJwtPayload
where
    E: DateTimeProvider,
{
    fn validate_claims(&self, env: &E, _proof: &P) -> ClaimsValidity {
        self.validate_registered_claims(env)
    }
}

/// Decoded SD-JWT.
pub struct DecodedSdJwt<'a> {
    /// JWT who's claims can be selectively disclosed.
    pub jwt: DecodedJws<'a, SdJwtPayload>,

    /// Disclosures for associated JWT.
    pub disclosures: Vec<DecodedDisclosure<'a>>,
}

impl<'a> DecodedSdJwt<'a> {
    /// Verifies the decoded SD-JWT without revealing the concealed claims.
    ///
    /// Checks the signature and the visible registered claims `exp`, `nbf` and
    /// `iat` of the issuer-signed JWT, with the clock skew of `params`. A
    /// registered claim that the issuer made selectively disclosable is not
    /// checked, even when its disclosure is present: reveal the claims and
    /// verify the [`RevealedSdJwt`] to check it.
    pub async fn verify_concealed<P>(&self, params: P) -> Result<Verification, ProofValidationError>
    where
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        self.jwt.verify(params).await
    }

    /// Verifies the decoded SD-JWT after revealing the claims.
    ///
    /// Only the registered JWT claims will be validated.
    /// If you need to validate custom claims, use the [`Self::reveal_verify`]
    /// method with `T` defining the custom claims.
    ///
    /// Returns the decoded JWT with the verification status.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn reveal_verify_any<P>(
        self,
        params: P,
    ) -> Result<(RevealedSdJwt<'a>, Verification), ProofValidationError>
    where
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        let revealed = self
            .reveal_any()
            .map_err(ProofValidationError::input_data)?;
        let verification = revealed.verify(params).await?;
        Ok((revealed, verification))
    }

    /// Verifies the decoded SD-JWT after revealing the claims.
    ///
    /// The type parameter `T` corresponds to the set of private JWT claims.
    /// If you don't know what value to use for this parameter, you can use the
    /// [`Self::reveal_verify_any`] function instead.
    ///
    /// The `T` type parameter is the type of private claims.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn reveal_verify<T, P>(
        self,
        params: P,
    ) -> Result<(RevealedSdJwt<'a, T>, Verification), ProofValidationError>
    where
        T: ClaimSet + DeserializeOwned + ValidateClaims<P, JwsSignature>,
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        let revealed = self
            .reveal::<T>()
            .map_err(ProofValidationError::input_data)?;
        let verification = revealed.verify(params).await?;
        Ok((revealed, verification))
    }
}

impl DecodedSdJwt<'static> {
    /// Conceal and sign the given claims.
    pub async fn conceal_and_sign(
        claims: &JWTClaims<impl Serialize>,
        sd_alg: SdAlg,
        pointers: &[impl Borrow<JsonPointer>],
        signer: impl JwsSigner,
    ) -> Result<Self, SignatureError> {
        let (payload, disclosures) =
            SdJwtPayload::conceal(claims, sd_alg, pointers).map_err(SignatureError::other)?;

        Ok(Self {
            jwt: signer.sign_into_decoded(payload).await?,
            disclosures,
        })
    }

    /// Conceal and sign the given claims with a custom rng.
    pub async fn conceal_and_sign_with(
        claims: &JWTClaims<impl Serialize>,
        sd_alg: SdAlg,
        pointers: &[impl Borrow<JsonPointer>],
        signer: impl JwsSigner,
        rng: impl CryptoRng + RngCore,
    ) -> Result<Self, SignatureError> {
        let (payload, disclosures) = SdJwtPayload::conceal_with(claims, sd_alg, pointers, rng)
            .map_err(SignatureError::other)?;

        Ok(Self {
            jwt: signer.sign_into_decoded(payload).await?,
            disclosures,
        })
    }

    /// Encodes the SD-JWT.
    pub fn into_encoded(self) -> SdJwtBuf {
        let mut bytes = self.jwt.into_encoded().into_bytes();
        bytes.push(b'~');

        for d in self.disclosures {
            bytes.extend_from_slice(d.encoded.as_bytes());
            bytes.push(b'~');
        }

        unsafe {
            // SAFETY: we just constructed those bytes following the SD-JWT
            // syntax.
            SdJwtBuf::new_unchecked(bytes)
        }
    }
}

/// Revealed SD-JWT.
///
/// This is similar to a [`DecodedSdJwt`] but with the JWT claims revealed.
/// You can use this type to access the revealed claims, and filter the
/// disclosures.
#[derive(Debug, Clone)]
pub struct RevealedSdJwt<'a, T = AnyClaims> {
    /// Decoded JWT.
    ///
    /// The JWT bytes still contain the concealed SD-JWT claims, but the
    /// decoded payload is revealed.
    pub jwt: DecodedJwt<'a, T>,

    /// Hashing algorithm.
    pub sd_alg: SdAlg,

    /// Disclosures bound to their JSON pointers.
    pub disclosures: BTreeMap<JsonPointerBuf, DecodedDisclosure<'a>>,
}

impl<'a, T> RevealedSdJwt<'a, T> {
    /// Returns a reference to the revealed JWT claims.
    pub fn claims(&self) -> &JWTClaims<T> {
        &self.jwt.signing_bytes.payload
    }

    /// Turns this SD-JWT into its revealed JWT claims.
    pub fn into_claims(self) -> JWTClaims<T> {
        self.jwt.signing_bytes.payload
    }

    /// Verifies the SD-JWT, validating the revealed claims.
    ///
    /// This does not check the KB-JWT, so a valid result does not prove that the
    /// presenter is the holder. Use [`SdJwt::decode_reveal_verify_kb`] to require
    /// key binding.
    pub async fn verify<P>(&self, params: P) -> Result<Verification, ProofValidationError>
    where
        T: ClaimSet + ValidateClaims<P, JwsSignature>,
        P: ResolverProvider<Resolver: JWKResolver> + DateTimeProvider,
    {
        self.jwt.verify(params).await
    }

    /// Removes all the disclosures.
    pub fn clear(&mut self) {
        self.disclosures.clear()
    }

    /// Removes all the disclosures.
    pub fn cleared(mut self) -> Self {
        self.clear();
        self
    }

    /// Filter the disclosures, leaving only the ones targeting the given
    /// JSON pointers.
    ///
    /// Returns a map containing the filtered-out disclosures and their
    /// pointers.
    pub fn retain(
        &mut self,
        pointers: &[impl Borrow<JsonPointer>],
    ) -> BTreeMap<JsonPointerBuf, DecodedDisclosure<'a>> {
        let mut disclosures = BTreeMap::new();

        for p in pointers {
            if let Some((p, d)) = self.disclosures.remove_entry(p.borrow()) {
                disclosures.insert(p, d);
            }
        }

        std::mem::swap(&mut disclosures, &mut self.disclosures);
        disclosures
    }

    /// Filter the disclosures, leaving only the ones targeting the given
    /// JSON pointers.
    ///
    /// Returns a map containing the filtered-out disclosures and their
    /// pointers.
    pub fn retaining(mut self, pointers: &[impl Borrow<JsonPointer>]) -> Self {
        self.retain(pointers);
        self
    }

    /// Filter the disclosures, removing the ones targeting the given JSON
    /// pointers.
    ///
    /// Returns a map containing the filtered-out disclosures and their
    /// pointers.
    pub fn reject(
        &mut self,
        pointers: &[impl Borrow<JsonPointer>],
    ) -> BTreeMap<JsonPointerBuf, DecodedDisclosure<'a>> {
        let mut disclosures = BTreeMap::new();

        for p in pointers {
            if let Some((p, d)) = self.disclosures.remove_entry(p.borrow()) {
                disclosures.insert(p, d);
            }
        }

        disclosures
    }

    /// Filter the disclosures, removing the ones targeting the given JSON
    /// pointers.
    pub fn rejecting(mut self, pointers: &[impl Borrow<JsonPointer>]) -> Self {
        self.reject(pointers);
        self
    }

    /// Encodes the SD-JWT, re-concealing the claims.
    pub fn into_encoded(self) -> SdJwtBuf {
        let mut bytes = self.jwt.into_encoded().into_bytes();
        bytes.push(b'~');

        for d in self.disclosures.into_values() {
            bytes.extend_from_slice(d.encoded.as_bytes());
            bytes.push(b'~');
        }

        unsafe {
            // SAFETY: we just constructed those bytes following the SD-JWT
            // syntax.
            SdJwtBuf::new_unchecked(bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENCODED: &str = concat!(
        "eyJhbGciOiAiRVMyNTYifQ.eyJfc2QiOiBbIkM5aW5wNllvUmFFWFI0Mjd6WUpQN1Fya",
        "zFXSF84YmR3T0FfWVVyVW5HUVUiLCAiS3VldDF5QWEwSElRdlluT1ZkNTloY1ZpTzlVZ",
        "zZKMmtTZnFZUkJlb3d2RSIsICJNTWxkT0ZGekIyZDB1bWxtcFRJYUdlcmhXZFVfUHBZZ",
        "kx2S2hoX2ZfOWFZIiwgIlg2WkFZT0lJMnZQTjQwVjd4RXhad1Z3ejd5Um1MTmNWd3Q1R",
        "Ew4Ukx2NGciLCAiWTM0em1JbzBRTExPdGRNcFhHd2pCZ0x2cjE3eUVoaFlUMEZHb2ZSL",
        "WFJRSIsICJmeUdwMFdUd3dQdjJKRFFsbjFsU2lhZW9iWnNNV0ExMGJRNTk4OS05RFRzI",
        "iwgIm9tbUZBaWNWVDhMR0hDQjB1eXd4N2ZZdW8zTUhZS08xNWN6LVJaRVlNNVEiLCAic",
        "zBCS1lzTFd4UVFlVTh0VmxsdE03TUtzSVJUckVJYTFQa0ptcXhCQmY1VSJdLCAiaXNzI",
        "jogImh0dHBzOi8vZXhhbXBsZS5jb20vaXNzdWVyIiwgImlhdCI6IDE2ODMwMDAwMDAsI",
        "CJleHAiOiAxODgzMDAwMDAwLCAiYWRkcmVzcyI6IHsiX3NkIjogWyI2YVVoelloWjdTS",
        "jFrVm1hZ1FBTzN1MkVUTjJDQzFhSGhlWnBLbmFGMF9FIiwgIkF6TGxGb2JrSjJ4aWF1c",
        "FJFUHlvSnotOS1OU2xkQjZDZ2pyN2ZVeW9IemciLCAiUHp6Y1Z1MHFiTXVCR1NqdWxmZ",
        "Xd6a2VzRDl6dXRPRXhuNUVXTndrclEtayIsICJiMkRrdzBqY0lGOXJHZzhfUEY4WmN2b",
        "mNXN3p3Wmo1cnlCV3ZYZnJwemVrIiwgImNQWUpISVo4VnUtZjlDQ3lWdWIyVWZnRWs4a",
        "nZ2WGV6d0sxcF9KbmVlWFEiLCAiZ2xUM2hyU1U3ZlNXZ3dGNVVEWm1Xd0JUdzMyZ25Vb",
        "GRJaGk4aEdWQ2FWNCIsICJydkpkNmlxNlQ1ZWptc0JNb0d3dU5YaDlxQUFGQVRBY2k0M",
        "G9pZEVlVnNBIiwgInVOSG9XWWhYc1poVkpDTkUyRHF5LXpxdDd0NjlnSkt5NVFhRnY3R",
        "3JNWDQiXX0sICJfc2RfYWxnIjogInNoYS0yNTYifQ.rFsowW-KSZe7EITlWsGajR9nnG",
        "BLlQ78qgtdGIZg3FZuZnxtapP0H8CUMnffJAwPQJmGnpFpulTkLWHiI1kMmw~WyJHMDJ",
        "OU3JRZmpGWFE3SW8wOXN5YWpBIiwgInJlZ2lvbiIsICJcdTZlMmZcdTUzM2EiXQ~WyJs",
        "a2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgImNvdW50cnkiLCAiSlAiXQ~"
    );

    const JWT: &str = concat!(
        "eyJhbGciOiAiRVMyNTYifQ.eyJfc2QiOiBbIkM5aW5wNllvUmFFWFI0Mjd6WUpQN1Fya",
        "zFXSF84YmR3T0FfWVVyVW5HUVUiLCAiS3VldDF5QWEwSElRdlluT1ZkNTloY1ZpTzlVZ",
        "zZKMmtTZnFZUkJlb3d2RSIsICJNTWxkT0ZGekIyZDB1bWxtcFRJYUdlcmhXZFVfUHBZZ",
        "kx2S2hoX2ZfOWFZIiwgIlg2WkFZT0lJMnZQTjQwVjd4RXhad1Z3ejd5Um1MTmNWd3Q1R",
        "Ew4Ukx2NGciLCAiWTM0em1JbzBRTExPdGRNcFhHd2pCZ0x2cjE3eUVoaFlUMEZHb2ZSL",
        "WFJRSIsICJmeUdwMFdUd3dQdjJKRFFsbjFsU2lhZW9iWnNNV0ExMGJRNTk4OS05RFRzI",
        "iwgIm9tbUZBaWNWVDhMR0hDQjB1eXd4N2ZZdW8zTUhZS08xNWN6LVJaRVlNNVEiLCAic",
        "zBCS1lzTFd4UVFlVTh0VmxsdE03TUtzSVJUckVJYTFQa0ptcXhCQmY1VSJdLCAiaXNzI",
        "jogImh0dHBzOi8vZXhhbXBsZS5jb20vaXNzdWVyIiwgImlhdCI6IDE2ODMwMDAwMDAsI",
        "CJleHAiOiAxODgzMDAwMDAwLCAiYWRkcmVzcyI6IHsiX3NkIjogWyI2YVVoelloWjdTS",
        "jFrVm1hZ1FBTzN1MkVUTjJDQzFhSGhlWnBLbmFGMF9FIiwgIkF6TGxGb2JrSjJ4aWF1c",
        "FJFUHlvSnotOS1OU2xkQjZDZ2pyN2ZVeW9IemciLCAiUHp6Y1Z1MHFiTXVCR1NqdWxmZ",
        "Xd6a2VzRDl6dXRPRXhuNUVXTndrclEtayIsICJiMkRrdzBqY0lGOXJHZzhfUEY4WmN2b",
        "mNXN3p3Wmo1cnlCV3ZYZnJwemVrIiwgImNQWUpISVo4VnUtZjlDQ3lWdWIyVWZnRWs4a",
        "nZ2WGV6d0sxcF9KbmVlWFEiLCAiZ2xUM2hyU1U3ZlNXZ3dGNVVEWm1Xd0JUdzMyZ25Vb",
        "GRJaGk4aEdWQ2FWNCIsICJydkpkNmlxNlQ1ZWptc0JNb0d3dU5YaDlxQUFGQVRBY2k0M",
        "G9pZEVlVnNBIiwgInVOSG9XWWhYc1poVkpDTkUyRHF5LXpxdDd0NjlnSkt5NVFhRnY3R",
        "3JNWDQiXX0sICJfc2RfYWxnIjogInNoYS0yNTYifQ.rFsowW-KSZe7EITlWsGajR9nnG",
        "BLlQ78qgtdGIZg3FZuZnxtapP0H8CUMnffJAwPQJmGnpFpulTkLWHiI1kMmw"
    );

    const DISCLOSURE_0: &str =
        "WyJHMDJOU3JRZmpGWFE3SW8wOXN5YWpBIiwgInJlZ2lvbiIsICJcdTZlMmZcdTUzM2EiXQ";
    const DISCLOSURE_1: &str = "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgImNvdW50cnkiLCAiSlAiXQ";

    #[test]
    fn deserialize() {
        assert_eq!(
            SdJwt::new(ENCODED).unwrap().parts(),
            PartsRef::new(
                Jws::new(JWT).unwrap(),
                vec![
                    Disclosure::new(DISCLOSURE_0).unwrap(),
                    Disclosure::new(DISCLOSURE_1).unwrap()
                ],
                None
            )
        )
    }

    #[test]
    fn deserialize_fails_with_emtpy() {
        assert!(SdJwt::new("").is_err())
    }

    #[test]
    fn serialize_parts() {
        assert_eq!(
            PartsRef::new(
                Jws::new(JWT).unwrap(),
                vec![
                    Disclosure::new(DISCLOSURE_0).unwrap(),
                    Disclosure::new(DISCLOSURE_1).unwrap()
                ],
                None
            )
            .to_string(),
            ENCODED,
        )
    }
}
