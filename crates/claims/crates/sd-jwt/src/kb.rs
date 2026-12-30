use std::{borrow::Cow, time::Duration};

use serde::{Deserialize, Serialize};
use ssi_claims_core::{
    check_valid_from, check_valid_until,
    chrono::{self, DateTime, Utc},
    ClaimsValidity, DateTimeProvider, InvalidClaims, InvalidProof, ProofValidationError,
    ValidateClaims, Verification, VerificationParameters,
};
use ssi_jwk::{Algorithm, JWK};
use ssi_jws::{JwsPayload, ValidateJwsHeader};
use ssi_jwt::{Claim, ExpirationTime, IssuedAt, Nonce, NotBefore, NumericDate};

use crate::{SdAlg, SdJwt};

/// Value of the `typ` JOSE header of a KB-JWT.
pub const KB_JWT_TYP: &str = "kb+jwt";

/// KB-JWT payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KbJwtPayload<T = serde_json::Map<String, serde_json::Value>> {
    /// Issuance date.
    pub iat: IssuedAt,

    /// Audience.
    pub aud: String,

    /// Nonce.
    pub nonce: Nonce,

    /// Hashing algorithm.
    pub sd_hash: SdHash,

    /// Expiration date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<ExpirationTime>,

    /// Validity start date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<NotBefore>,

    /// Other claims.
    #[serde(flatten)]
    pub claims: T,
}

impl KbJwtPayload {
    /// Creates a new KB-JWT payload.
    pub fn new(aud: String, nonce: String, sd_alg: SdAlg, sd_jwt: &SdJwt) -> Self {
        Self {
            iat: IssuedAt::now(),
            aud,
            nonce: Nonce(nonce),
            sd_hash: SdHash::new(sd_alg, sd_jwt),
            exp: None,
            nbf: None,
            claims: Default::default(),
        }
    }
}

/// Values that the verifier expects in the KB-JWT of a presentation.
#[derive(Debug, Clone, Copy)]
pub struct ExpectedKeyBinding<'a> {
    /// Identifier of this verifier, as defined by the presentation protocol.
    ///
    /// In OID4VP this is the Client Identifier, or the Origin prefixed with
    /// `origin:` over the Digital Credentials API.
    pub aud: &'a str,

    /// Nonce that the verifier sent in its request for this presentation.
    pub nonce: &'a str,

    /// Maximum time between the `iat` claim of the KB-JWT and now.
    ///
    /// The verifier's clock skew does not extend it. A KB-JWT with an `iat`
    /// further in the future than that clock skew is always rejected.
    pub max_age: Duration,
}

impl KbJwtPayload {
    fn check_binding(
        &self,
        expected: &ExpectedKeyBinding,
        sd_alg: SdAlg,
        sd_jwt: &SdJwt,
        env: &impl DateTimeProvider,
    ) -> ClaimsValidity {
        if self.aud != expected.aud {
            return Err(InvalidClaims::other("KB-JWT `aud` mismatch"));
        }

        if self.nonce.0 != expected.nonce {
            return Err(InvalidClaims::other("KB-JWT `nonce` mismatch"));
        }

        if check_valid_from(env, self.iat.0.to_date_time()).is_err() {
            return Err(InvalidClaims::other("KB-JWT `iat` is in the future"));
        }

        let age = NumericDate::from(env.date_time()).as_seconds() - self.iat.0.as_seconds();
        if age > expected.max_age.as_secs_f64() {
            return Err(InvalidClaims::other("KB-JWT `iat` is too old"));
        }

        if !self.sd_hash.verify(sd_alg, sd_jwt) {
            return Err(InvalidClaims::other("KB-JWT `sd_hash` mismatch"));
        }

        Ok(())
    }
}

impl SdJwt {
    pub(crate) async fn verify_kb(
        &self,
        holder_jwk: &JWK,
        sd_alg: SdAlg,
        expected: &ExpectedKeyBinding<'_>,
        now: DateTime<Utc>,
        clock_skew: chrono::Duration,
    ) -> Result<Verification, ProofValidationError> {
        let Some(kb_jwt) = self.decode_kb().map_err(ProofValidationError::input_data)? else {
            return Ok(Err(InvalidProof::Missing.into()));
        };

        let params = VerificationParameters::from_resolver(holder_jwk)
            .with_date_time(now)
            .with_clock_skew(clock_skew);

        let payload = &kb_jwt.signing_bytes.payload;
        if let Err(e) = payload.check_binding(expected, sd_alg, self, &params) {
            return Ok(Err(e.into()));
        }

        kb_jwt.verify(params).await
    }
}

impl JwsPayload for KbJwtPayload {
    fn typ(&self) -> Option<&str> {
        Some(KB_JWT_TYP)
    }

    fn payload_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(serde_json::to_vec(self).unwrap())
    }
}

impl<E> ValidateJwsHeader<E> for KbJwtPayload {
    fn validate_jws_header(&self, _params: &E, header: &ssi_jws::Header) -> ClaimsValidity {
        if header.type_.as_deref() != Some(KB_JWT_TYP) {
            return Err(InvalidClaims::other("invalid JWT type"));
        }

        if header.algorithm == Algorithm::None {
            return Err(InvalidClaims::other("algorithm can't be `none`"));
        }

        Ok(())
    }
}

impl<E, P> ValidateClaims<E, P> for KbJwtPayload
where
    E: DateTimeProvider,
{
    fn validate_claims(&self, params: &E, _proof: &P) -> ClaimsValidity {
        check_valid_from(params, self.iat.0.to_date_time())?;

        if let Some(nbf) = &self.nbf {
            check_valid_from(params, nbf.0.to_date_time())?;
        }

        if let Some(exp) = &self.exp {
            check_valid_until(params, exp.0.to_date_time())?;
        }

        Ok(())
    }
}

/// KB-JWT `sd_hash` claim.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SdHash(pub String);

impl SdHash {
    /// Creates a new hash.
    pub fn new(sd_alg: SdAlg, sd_jwt: &SdJwt) -> Self {
        Self(sd_alg.hash(sd_jwt.trim_kb().as_bytes()))
    }

    /// Verifies the hash.
    pub fn verify(&self, alg: SdAlg, sd_jwt: &SdJwt) -> bool {
        alg.verify(sd_jwt.trim_kb().as_bytes(), &self.0)
    }
}

impl Claim for SdHash {
    const JWT_CLAIM_NAME: &str = "sd_hash";
}

#[cfg(test)]
mod tests {
    use std::{sync::LazyLock, time::Duration};

    use serde::Deserialize;
    use serde_json::json;
    use ssi_claims_core::{chrono::DateTime, ValidateClaims, VerificationParameters};
    use ssi_core::JsonPointerBuf;
    use ssi_jwk::JWK;
    use ssi_jws::JwsPayload;
    use ssi_jwt::{ClaimSet, JWTClaims};

    use crate::{sd_jwt, ConcealJwtClaims, ExpectedKeyBinding, KbJwtPayload, SdAlg, SdJwt};

    #[async_std::test]
    async fn decode_reveal_verify_kb_rfc_example() {
        let now = DateTime::from_timestamp(1748537244 + 10, 0).unwrap();
        let params = VerificationParameters::from_resolver(&*JWK).with_date_time(now);
        let expected = ExpectedKeyBinding {
            aud: "https://verifier.example.org",
            nonce: "1234567890",
            max_age: Duration::from_secs(300),
        };

        let result = SD_JWT_KB
            .decode_reveal_verify_kb::<ExampleClaims, _>(params, expected)
            .await
            .unwrap();

        assert_eq!(result.map(|_| ()), Ok(()));
    }

    #[async_std::test]
    async fn kb_sign() {
        let claims = JWTClaims::builder()
            .iss("https://example.com/issuer")
            .iat(1683000000)
            .exp(1883000000)
            .sub("user_42")
            .build()
            .unwrap();

        let jwk = JWK::generate_p256();
        let cnf_jwk = JWK::generate_p256();

        let pointers: &[JsonPointerBuf] = &[];
        let mut sd_jwt = claims
            .conceal_and_sign(SdAlg::Sha256, pointers, &jwk)
            .await
            .unwrap();

        let kb_jwt = KbJwtPayload::new(
            "issuer".to_owned(),
            "123nonce".to_owned(),
            SdAlg::Sha256,
            &sd_jwt,
        )
        .sign(&cnf_jwk)
        .await
        .unwrap();

        sd_jwt.set_kb(&kb_jwt);

        // SD-JWT+KB is ready. Now we verify it.

        let params = VerificationParameters::from_resolver(&jwk);
        let (revealed, verification_result) =
            sd_jwt.decode_reveal_verify_any(&params).await.unwrap();

        verification_result.expect("SD-JWT verification failed");

        // Decode the KB-JWT part.
        let kb_jwt = sd_jwt
            .decode_kb()
            .expect("invalid KB-JWT")
            .expect("missing KB-JWT");

        // Verify the KB-JWT claims.
        let kb_jwt_claims = &kb_jwt.signing_bytes.payload;
        assert_eq!(kb_jwt_claims.aud, "issuer");
        assert_eq!(kb_jwt_claims.nonce.0, "123nonce");
        assert!(kb_jwt_claims.sd_hash.verify(revealed.sd_alg, &sd_jwt));

        // Verify the KB-JWT signature (and expiration status).
        let params = VerificationParameters::from_resolver(cnf_jwk);
        kb_jwt
            .verify(&params)
            .await
            .expect("KB-JWT verification failed")
            .expect("invalid KB-JWT signature");
    }

    #[async_std::test]
    async fn kb_verify() {
        let params = VerificationParameters::from_resolver(&*JWK);

        // Decode and verify the SD-JWT.
        let (revealed, verification_result) = SD_JWT_KB
            .decode_reveal_verify::<ExampleClaims, _>(&params)
            .await
            .unwrap();

        let cnf_jwk = &revealed.jwt.signing_bytes.payload.private.cnf.jwk;

        verification_result.expect("SD-JWT verification failed");

        // Decode the KB-JWT part.
        let kb_jwt = SD_JWT_KB
            .decode_kb()
            .expect("invalid KB-JWT")
            .expect("missing KB-JWT");

        // Verify the KB-JWT claims.
        let kb_jwt_claims = &kb_jwt.signing_bytes.payload;
        assert_eq!(kb_jwt_claims.aud, "https://verifier.example.org");
        assert_eq!(kb_jwt_claims.nonce.0, "1234567890");
        assert!(kb_jwt_claims.sd_hash.verify(revealed.sd_alg, SD_JWT_KB));

        // Verify the KB-JWT signature (and expiration status).
        let params = VerificationParameters::from_resolver(cnf_jwk);
        kb_jwt
            .verify(&params)
            .await
            .expect("KB-JWT verification failed")
            .expect("invalid KB-JWT signature");
    }

    #[test]
    fn kb_payload_omits_absent_exp_and_nbf() {
        let payload = KbJwtPayload::new(
            "https://verifier.example.org".to_owned(),
            "1234567890".to_owned(),
            SdAlg::Sha256,
            SD_JWT_KB,
        );

        let json = serde_json::to_value(&payload).unwrap();
        let object = json.as_object().unwrap();
        assert!(!object.contains_key("exp"), "{json}");
        assert!(!object.contains_key("nbf"), "{json}");

        let mut keys: Vec<_> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["aud", "iat", "nonce", "sd_hash"]);

        // An absent `exp`/`nbf` still parses.
        let parsed: KbJwtPayload = serde_json::from_value(json).unwrap();
        assert!(parsed.exp.is_none());
        assert!(parsed.nbf.is_none());
    }

    #[test]
    fn kb_payload_keeps_present_exp_and_nbf() {
        let mut payload = KbJwtPayload::new(
            "https://verifier.example.org".to_owned(),
            "1234567890".to_owned(),
            SdAlg::Sha256,
            SD_JWT_KB,
        );
        payload.exp = Some(ssi_jwt::ExpirationTime("1746881356".parse().unwrap()));
        payload.nbf = Some(ssi_jwt::NotBefore("1746877756".parse().unwrap()));

        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(json["exp"], json!(1746881356), "{json}");
        assert_eq!(json["nbf"], json!(1746877756), "{json}");

        let parsed: KbJwtPayload = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.exp, payload.exp);
        assert_eq!(parsed.nbf, payload.nbf);
    }

    static JWK: LazyLock<JWK> = LazyLock::new(|| {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
            "y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"
        })
        .try_into()
        .unwrap()
    });

    const SD_JWT_KB: &SdJwt = sd_jwt!("eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBbIkNyUWU3UzVrcUJBSHQtbk1ZWGdjNmJkdDJTSDVhVFkxc1VfTS1QZ2tqUEkiLCAiSnpZakg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JGYnBLdVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1SlFhSHlLVlFaVTlVZEdFMHc1cnREc3JaemZVYW9tTG8iLCAiWFFfM2tQS3QxWHlYN0tBTmtxVlI2eVoyVmE1TnJQSXZQWWJ5TXZSS0JNTSIsICJYekZyendzY002R242Q0pEYzZ2Vks4QmtNbmZHOHZPU0tmcFBJWmRBZmRFIiwgImdiT3NJNEVkcTJ4Mkt3LXc1d1BFemFrb2I5aFYxY1JEMEFUTjNvUUw5Sk0iLCAianN1OXlWdWx3UVFsaEZsTV8zSmx6TWFTRnpnbGhRRzBEcGZheVF3TFVLNCJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVyLmV4YW1wbGUuY29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAic3ViIjogInVzZXJfNDIiLCAibmF0aW9uYWxpdGllcyI6IFt7Ii4uLiI6ICJwRm5kamtaX1ZDem15VGE2VWpsWm8zZGgta284YUlLUWM5RGxHemhhVllvIn0sIHsiLi4uIjogIjdDZjZKa1B1ZHJ5M2xjYndIZ2VaOGtoQXYxVTFPU2xlclAwVmtCSnJXWjAifV0sICJfc2RfYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U2dDRqVDlGMkhaUSJ9fX0.MczwjBFGtzf-6WMT-hIvYbkb11NrV1WMO-jTijpMPNbswNzZ87wY2uHz-CXo6R04b7jYrpj9mNRAvVssXou1iw~WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImZhbWlseV9uYW1lIiwgIkRvZSJd~WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgImFkZHJlc3MiLCB7InN0cmVldF9hZGRyZXNzIjogIjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFueXN0YXRlIiwgImNvdW50cnkiOiAiVVMifV0~WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgImdpdmVuX25hbWUiLCAiSm9obiJd~WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIlVTIl0~eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg1MzcyNDQsICJzZF9oYXNoIjogIjBfQWYtMkItRWhMV1g1eWRoX3cyeHp3bU82aU02NkJfMlFDRWFuSTRmVVkifQ.T3SIus2OidNl41nmVkTZVCKKhOAX97aOldMyHFiYjHm261eLiJ1YiuONFiMN8QlCmYzDlBLAdPvrXh52KaLgUQ");

    #[derive(Debug, PartialEq, Deserialize)]
    struct ExampleAddress {
        street_address: Option<String>,
        locality: Option<String>,
        region: Option<String>,
        country: Option<String>,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct ExampleClaims {
        cnf: Cnf,
        given_name: Option<String>,
        family_name: Option<String>,
        email: Option<String>,
        phone_number: Option<String>,
        address: ExampleAddress,
        birthdate: Option<String>,
    }

    #[derive(Debug, PartialEq, Deserialize)]
    struct Cnf {
        jwk: JWK,
    }

    impl ClaimSet for ExampleClaims {}
    impl<E, P> ValidateClaims<E, P> for ExampleClaims {}
}
