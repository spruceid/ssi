use std::time::Duration;

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use ssi_claims_core::{
    chrono::{self, DateTime, Utc},
    Invalid, InvalidClaims, InvalidProof, ProofValidationError, Verification,
    VerificationParameters,
};
use ssi_core::{json_pointer, JsonPointer};
use ssi_jwk::{Algorithm, JWK};
use ssi_jws::{sign_bytes, JwsPayload};
use ssi_jwt::{AnyClaims, ExpirationTime, IssuedAt, JWTClaims, NotBefore};
use ssi_sd_jwt::{ConcealJwtClaims, ExpectedKeyBinding, KbJwtPayload, SdAlg, SdJwt, SdJwtBuf};

const AUD: &str = "https://verifier.example.org";
const NONCE: &str = "n-0S6_WzA2Mj";
const NOW: i32 = 2_000_000_000;
const MAX_AGE: i32 = 300;
const DISCLOSED: &[&JsonPointer] = &[json_pointer!("/given_name")];

struct Presentation {
    issuer: JWK,
    holder: JWK,
    sd_jwt: SdJwtBuf,
}

impl Presentation {
    async fn new() -> Self {
        let holder = JWK::generate_p256();
        let cnf = json!({ "jwk": holder.to_public() });
        Self::with_cnf(holder, Some(cnf)).await
    }

    async fn with_cnf(holder: JWK, cnf: Option<Value>) -> Self {
        let mut claims = json!({
            "iss": "https://issuer.example.com",
            "iat": 1_683_000_000,
            "given_name": "John",
        });
        if let Some(cnf) = cnf {
            claims["cnf"] = cnf;
        }
        Self::with_claims(holder, claims).await
    }

    async fn with_claims(holder: JWK, claims: Value) -> Self {
        let issuer = JWK::generate_p256();
        let claims: JWTClaims = serde_json::from_value(claims).unwrap();
        let sd_jwt = claims
            .conceal_and_sign(SdAlg::Sha256, DISCLOSED, &issuer)
            .await
            .unwrap();

        Self {
            issuer,
            holder,
            sd_jwt,
        }
    }

    fn payload(&self) -> KbJwtPayload {
        let mut payload = KbJwtPayload::new(
            AUD.to_owned(),
            NONCE.to_owned(),
            SdAlg::Sha256,
            &self.sd_jwt,
        );
        payload.iat = IssuedAt((NOW - 10).into());
        payload
    }

    async fn present(&self, payload: impl JwsPayload, key: &JWK) -> SdJwtBuf {
        let mut sd_jwt = self.sd_jwt.clone();
        sd_jwt.set_kb(&payload.sign(key).await.unwrap());
        sd_jwt
    }

    async fn verify(&self, sd_jwt: &SdJwt) -> Result<Verification, ProofValidationError> {
        self.verify_at(sd_jwt, DateTime::from_timestamp(NOW.into(), 0).unwrap())
            .await
    }

    async fn verify_at(
        &self,
        sd_jwt: &SdJwt,
        now: DateTime<Utc>,
    ) -> Result<Verification, ProofValidationError> {
        self.verify_with_skew(sd_jwt, now, chrono::Duration::zero())
            .await
    }

    async fn verify_with_skew(
        &self,
        sd_jwt: &SdJwt,
        now: DateTime<Utc>,
        clock_skew: chrono::Duration,
    ) -> Result<Verification, ProofValidationError> {
        let params = VerificationParameters::from_resolver(&self.issuer)
            .with_date_time(now)
            .with_clock_skew(clock_skew);
        let expected = ExpectedKeyBinding {
            aud: AUD,
            nonce: NONCE,
            max_age: Duration::from_secs(MAX_AGE as u64),
        };

        sd_jwt
            .decode_reveal_verify_kb::<AnyClaims, _>(params, expected)
            .await
            .map(|result| result.map(|_| ()))
    }

    async fn verify_payload(&self, payload: KbJwtPayload) -> Verification {
        let sd_jwt = self.present(payload, &self.holder).await;
        self.verify(&sd_jwt).await.unwrap()
    }
}

fn raw_jws(header: &Value, payload: &Value, key: &JWK) -> String {
    let encode = |value: &Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
    let signing_input = format!("{}.{}", encode(header), encode(payload));
    let signature = sign_bytes(Algorithm::ES256, signing_input.as_bytes(), key).unwrap();
    format!(
        "{signing_input}.{}",
        BASE64_URL_SAFE_NO_PAD.encode(signature)
    )
}

fn raw_header() -> Value {
    json!({ "alg": "ES256", "typ": "kb+jwt" })
}

fn raw_payload(sd_jwt: &SdJwt) -> Value {
    json!({
        "aud": AUD,
        "nonce": NONCE,
        "iat": NOW - 10,
        "sd_hash": BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(sd_jwt.as_bytes())),
    })
}

async fn raw_outcome(p: &Presentation, header: &Value, payload: &Value, key: &JWK) -> String {
    let kb_jwt = raw_jws(header, payload, key);
    let sd_jwt = SdJwtBuf::new(format!("{}{kb_jwt}", p.sd_jwt)).unwrap();
    match p.verify(&sd_jwt).await {
        Ok(Ok(())) => "valid".to_owned(),
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    }
}

#[async_std::test]
async fn accepts_hand_built_kb_jwt() {
    let p = Presentation::new().await;
    let payload = raw_payload(&p.sd_jwt);
    let outcome = raw_outcome(&p, &raw_header(), &payload, &p.holder).await;
    assert_eq!(outcome, "valid");
}

#[async_std::test]
async fn rejects_invalid_kb_header() {
    let p = Presentation::new().await;
    let payload = raw_payload(&p.sd_jwt);
    for (header, reason) in [
        (json!({ "alg": "ES256" }), "invalid JWT type"),
        (json!({ "alg": "ES256", "typ": "JWT" }), "invalid JWT type"),
        (json!({ "alg": "none", "typ": "kb+jwt" }), "`none`"),
    ] {
        let outcome = raw_outcome(&p, &header, &payload, &p.holder).await;
        assert!(outcome.contains(reason), "{header}: {outcome}");
    }
}

#[async_std::test]
async fn rejects_invalid_kb_claims() {
    let p = Presentation::new().await;
    let other = Presentation::new().await;
    for (claim, value, reason) in [
        ("aud", json!("https://other.example.org"), "`aud`"),
        ("aud", json!("https://verifier.example.org.evil"), "`aud`"),
        ("aud", json!("https://verifier"), "`aud`"),
        ("aud", json!("HTTPS://VERIFIER.EXAMPLE.ORG"), "`aud`"),
        ("aud", json!(""), "`aud`"),
        ("aud", json!([AUD]), "invalid type: sequence"),
        ("nonce", json!("another-nonce"), "`nonce`"),
        ("nonce", json!("N-0s6_wZa2mJ"), "`nonce`"),
        ("nonce", json!("n-0S6_WzA2Mj1"), "`nonce`"),
        ("nonce", json!("n-0S6_WzA2M"), "`nonce`"),
        ("nonce", json!(""), "`nonce`"),
        (
            "sd_hash",
            raw_payload(&other.sd_jwt)["sd_hash"].clone(),
            "`sd_hash`",
        ),
        ("exp", json!(NOW - 1), "expired"),
        ("nbf", json!(NOW + 1), "premature"),
    ] {
        let mut payload = raw_payload(&p.sd_jwt);
        payload[claim] = value;
        let outcome = raw_outcome(&p, &raw_header(), &payload, &p.holder).await;
        assert!(outcome.contains(reason), "{payload}: {outcome}");
    }
}

#[async_std::test]
async fn rejects_missing_kb_claims() {
    let p = Presentation::new().await;
    for claim in ["aud", "nonce", "iat", "sd_hash"] {
        let mut payload = raw_payload(&p.sd_jwt);
        payload.as_object_mut().unwrap().remove(claim);
        let outcome = raw_outcome(&p, &raw_header(), &payload, &p.holder).await;
        assert!(outcome.contains("missing field"), "{claim}: {outcome}");
    }
}

#[async_std::test]
async fn rejects_kb_jwt_signed_by_issuer_key() {
    let p = Presentation::new().await;
    let payload = raw_payload(&p.sd_jwt);
    let outcome = raw_outcome(&p, &raw_header(), &payload, &p.issuer).await;
    assert_eq!(outcome, "invalid signature");
}

#[async_std::test]
async fn ignores_key_in_kb_header() {
    for cnf in [None, Some(json!({ "kid": "holder" }))] {
        let p = Presentation::with_cnf(JWK::generate_p256(), cnf).await;
        let mut header = raw_header();
        header["jwk"] = json!(p.holder.to_public());
        let outcome = raw_outcome(&p, &header, &raw_payload(&p.sd_jwt), &p.holder).await;
        assert!(outcome.contains("`cnf.jwk`"), "{outcome}");
    }
}

#[async_std::test]
async fn rejects_kb_jwt_signed_by_key_in_kb_header() {
    let p = Presentation::new().await;
    let attacker = JWK::generate_p256();
    let mut header = raw_header();
    header["jwk"] = json!(attacker.to_public());
    let outcome = raw_outcome(&p, &header, &raw_payload(&p.sd_jwt), &attacker).await;
    assert_eq!(outcome, "invalid signature");
}

#[async_std::test]
async fn accepts_valid_key_binding() {
    let p = Presentation::new().await;
    assert_eq!(p.verify_payload(p.payload()).await, Ok(()));
}

#[async_std::test]
async fn rejects_missing_kb_jwt() {
    let p = Presentation::new().await;
    assert_eq!(
        p.verify(&p.sd_jwt).await.unwrap(),
        Err(Invalid::Proof(InvalidProof::Missing))
    );
}

#[async_std::test]
async fn rejects_missing_cnf() {
    let p = Presentation::with_cnf(JWK::generate_p256(), None).await;
    let result = p.verify_payload(p.payload()).await;
    assert!(matches!(result, Err(Invalid::Claims(_))), "{result:?}");
}

#[async_std::test]
async fn rejects_malformed_cnf_jwk() {
    let cnf = json!({ "jwk": "not a key" });
    let p = Presentation::with_cnf(JWK::generate_p256(), Some(cnf)).await;
    let sd_jwt = p.present(p.payload(), &p.holder).await;
    assert!(p.verify(&sd_jwt).await.is_err());
}

#[async_std::test]
async fn rejects_kb_jwt_signed_by_another_key() {
    let p = Presentation::new().await;
    let sd_jwt = p.present(p.payload(), &JWK::generate_p256()).await;
    let result = p.verify(&sd_jwt).await;
    assert!(
        matches!(result, Err(ProofValidationError::InvalidSignature)),
        "{result:?}"
    );
}

#[async_std::test]
async fn rejects_cnf_from_untrusted_issuer() {
    let trusted = Presentation::new().await;
    let forged = Presentation::new().await;
    let sd_jwt = forged.present(forged.payload(), &forged.holder).await;
    let result = trusted.verify(&sd_jwt).await;
    assert!(
        matches!(result, Err(ProofValidationError::InvalidSignature)),
        "{result:?}"
    );
}

#[async_std::test]
async fn rejects_expired_issuer_jwt() {
    let holder = JWK::generate_p256();
    let claims = json!({
        "exp": NOW - 1,
        "given_name": "John",
        "cnf": { "jwk": holder.to_public() },
    });
    let p = Presentation::with_claims(holder, claims).await;
    let result = p.verify_payload(p.payload()).await;
    assert!(
        matches!(result, Err(Invalid::Claims(InvalidClaims::Expired { .. }))),
        "{result:?}"
    );
}

#[async_std::test]
async fn enforces_iat_window() {
    let p = Presentation::new().await;
    for (iat, valid) in [
        (NOW - MAX_AGE - 1, false),
        (NOW - MAX_AGE, true),
        (NOW, true),
        (NOW + 1, false),
    ] {
        let mut payload = p.payload();
        payload.iat = IssuedAt(iat.into());
        let result = p.verify_payload(payload).await;
        assert_eq!(result.is_ok(), valid, "iat {iat}: {result:?}");
    }
}

#[async_std::test]
async fn accepts_iat_with_fractional_seconds() {
    let p = Presentation::new().await;
    let now = DateTime::from_timestamp(NOW.into(), 500_000_000).unwrap();
    let mut payload = p.payload();
    payload.iat = IssuedAt(now.into());
    let sd_jwt = p.present(payload, &p.holder).await;
    assert_eq!(p.verify_at(&sd_jwt, now).await.unwrap(), Ok(()));
}

#[async_std::test]
async fn clock_skew_applies_to_kb_jwt_dates() {
    let p = Presentation::new().await;
    let now = DateTime::from_timestamp(NOW.into(), 0).unwrap();
    let skew = chrono::Duration::seconds(60);

    for (iat, nbf, exp, accepted) in [
        (NOW + 60, None, None, true),
        (NOW + 61, None, None, false),
        (NOW, Some(NOW + 60), None, true),
        (NOW, Some(NOW + 61), None, false),
        (NOW, None, Some(NOW - 59), true),
        (NOW, None, Some(NOW - 60), false),
        // The skew does not extend the maximum age.
        (NOW - MAX_AGE, None, None, true),
        (NOW - MAX_AGE - 1, None, None, false),
    ] {
        let mut payload = p.payload();
        payload.iat = IssuedAt(iat.into());
        payload.nbf = nbf.map(|t| NotBefore(t.into()));
        payload.exp = exp.map(|t| ExpirationTime(t.into()));
        let sd_jwt = p.present(payload, &p.holder).await;
        let result = p.verify_with_skew(&sd_jwt, now, skew).await.unwrap();
        assert_eq!(
            result.is_ok(),
            accepted,
            "iat {iat}, nbf {nbf:?}, exp {exp:?}: {result:?}"
        );
    }
}

#[async_std::test]
async fn rejects_out_of_range_dates() {
    let p = Presentation::new().await;
    for claim in ["iat", "nbf", "exp"] {
        for value in [1e18, -1e18] {
            let mut payload = raw_payload(&p.sd_jwt);
            payload[claim] = json!(value);
            let outcome = raw_outcome(&p, &raw_header(), &payload, &p.holder).await;
            assert!(
                outcome.contains("out of range"),
                "{claim} {value}: {outcome}"
            );
        }
    }
}

#[async_std::test]
async fn rejects_removed_disclosure() {
    let p = Presentation::new().await;
    let kb_jwt = p.payload().sign(&p.holder).await.unwrap();
    let mut sd_jwt = p
        .sd_jwt
        .decode_reveal_any()
        .unwrap()
        .cleared()
        .into_encoded();
    sd_jwt.set_kb(&kb_jwt);
    let result = p.verify(&sd_jwt).await.unwrap();
    assert!(matches!(result, Err(Invalid::Claims(_))), "{result:?}");
}
