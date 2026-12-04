//! ML-DSA (FIPS 204) keys, encoded as `AKP` JWKs following [RFC 9964].
//!
//! [RFC 9964]: <https://www.rfc-editor.org/rfc/rfc9964>
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, SigningKey,
    VerifyingKey,
};
use zeroize::Zeroize;

use crate::{AKPParams, Algorithm, Base64urlUInt, Error, Params, JWK};

/// Byte length of an ML-DSA private key seed.
pub const ML_DSA_SEED_LENGTH: usize = 32;

impl AKPParams {
    /// Builds an ML-DSA key pair from the given private key seed.
    fn from_ml_dsa_seed<P: MlDsaParams>(seed: &Seed) -> Self {
        let signing_key = SigningKey::<P>::from_seed(seed);
        Self {
            public_key: Base64urlUInt(signing_key.verifying_key().encode().to_vec()),
            private_key: Some(Base64urlUInt(seed.to_vec())),
        }
    }

    /// Decodes the public key as an ML-DSA verifying key.
    pub fn to_ml_dsa_verifying_key<P: MlDsaParams>(&self) -> Result<VerifyingKey<P>, Error> {
        let encoded = EncodedVerifyingKey::<P>::try_from(self.public_key.0.as_slice())
            .map_err(|_| Error::InvalidKeyLength(self.public_key.0.len()))?;
        Ok(VerifyingKey::decode(&encoded))
    }

    /// Decodes the private key (a 32-byte seed) as an ML-DSA signing key.
    ///
    /// Fails if the public key parameter does not match the private key.
    pub fn to_ml_dsa_signing_key<P: MlDsaParams>(&self) -> Result<SigningKey<P>, Error> {
        let private_key = self.private_key.as_ref().ok_or(Error::MissingPrivateKey)?;
        let mut seed = Seed::try_from(private_key.0.as_slice())
            .map_err(|_| Error::InvalidKeyLength(private_key.0.len()))?;
        let signing_key = SigningKey::<P>::from_seed(&seed);
        seed.zeroize();
        if signing_key.verifying_key().encode().as_slice() != self.public_key.0.as_slice() {
            return Err(Error::PublicKeyMismatch);
        }
        Ok(signing_key)
    }
}

impl JWK {
    /// Builds an ML-DSA key from the given private key seed.
    ///
    /// `algorithm` must be one of [`Algorithm::MlDsa44`],
    /// [`Algorithm::MlDsa65`] or [`Algorithm::MlDsa87`].
    pub fn ml_dsa_from_seed(
        algorithm: Algorithm,
        seed: &[u8; ML_DSA_SEED_LENGTH],
    ) -> Result<JWK, Error> {
        let mut seed = Seed::from(*seed);
        let params = match algorithm {
            Algorithm::MlDsa44 => Ok(AKPParams::from_ml_dsa_seed::<MlDsa44>(&seed)),
            Algorithm::MlDsa65 => Ok(AKPParams::from_ml_dsa_seed::<MlDsa65>(&seed)),
            Algorithm::MlDsa87 => Ok(AKPParams::from_ml_dsa_seed::<MlDsa87>(&seed)),
            other => Err(Error::UnsupportedKeyAlgorithm(other)),
        };
        seed.zeroize();
        let mut jwk = JWK::from(Params::AKP(params?));
        jwk.algorithm = Some(algorithm);
        Ok(jwk)
    }

    fn generate_ml_dsa_from(
        algorithm: Algorithm,
        rng: &mut (impl rand::CryptoRng + rand::RngCore),
    ) -> JWK {
        let mut seed = [0u8; ML_DSA_SEED_LENGTH];
        rng.fill_bytes(&mut seed);
        let jwk = Self::ml_dsa_from_seed(algorithm, &seed);
        seed.zeroize();
        // Only called with ML-DSA algorithms.
        jwk.unwrap()
    }

    /// Generates a new ML-DSA-44 key.
    pub fn generate_ml_dsa_44() -> JWK {
        Self::generate_ml_dsa_44_from(&mut rand::rngs::OsRng {})
    }

    /// Generates a new ML-DSA-44 key using the given random number generator.
    pub fn generate_ml_dsa_44_from(rng: &mut (impl rand::CryptoRng + rand::RngCore)) -> JWK {
        Self::generate_ml_dsa_from(Algorithm::MlDsa44, rng)
    }

    /// Generates a new ML-DSA-65 key.
    pub fn generate_ml_dsa_65() -> JWK {
        Self::generate_ml_dsa_65_from(&mut rand::rngs::OsRng {})
    }

    /// Generates a new ML-DSA-65 key using the given random number generator.
    pub fn generate_ml_dsa_65_from(rng: &mut (impl rand::CryptoRng + rand::RngCore)) -> JWK {
        Self::generate_ml_dsa_from(Algorithm::MlDsa65, rng)
    }

    /// Generates a new ML-DSA-87 key.
    pub fn generate_ml_dsa_87() -> JWK {
        Self::generate_ml_dsa_87_from(&mut rand::rngs::OsRng {})
    }

    /// Generates a new ML-DSA-87 key using the given random number generator.
    pub fn generate_ml_dsa_87_from(rng: &mut (impl rand::CryptoRng + rand::RngCore)) -> JWK {
        Self::generate_ml_dsa_from(Algorithm::MlDsa87, rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vector from RFC 9964, Appendix A.1: the all-zero seed.
    #[test]
    fn rfc9964_ml_dsa_44_key() {
        let jwk = JWK::ml_dsa_from_seed(Algorithm::MlDsa44, &[0; 32]).unwrap();
        let json = serde_json::to_value(&jwk).unwrap();
        assert_eq!(json["kty"], "AKP");
        assert_eq!(json["alg"], "ML-DSA-44");
        assert_eq!(json["priv"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(json["pub"]
            .as_str()
            .unwrap()
            .starts_with("unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi"));
        assert_eq!(
            jwk.thumbprint().unwrap(),
            "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"
        );
    }

    #[test]
    fn serde_round_trip() {
        for jwk in [
            JWK::generate_ml_dsa_44(),
            JWK::generate_ml_dsa_65(),
            JWK::generate_ml_dsa_87(),
        ] {
            let json = serde_json::to_string(&jwk).unwrap();
            let parsed: JWK = json.parse().unwrap();
            assert_eq!(parsed, jwk);
            assert!(!parsed.is_public());

            let public = parsed.to_public();
            assert!(public.is_public());
            assert!(!serde_json::to_string(&public).unwrap().contains("priv"));
            assert!(public.equals_public(&jwk));
            assert_eq!(public.thumbprint().unwrap(), jwk.thumbprint().unwrap());
        }
    }

    #[test]
    fn key_sizes() {
        for (jwk, len) in [
            (JWK::generate_ml_dsa_44(), 1312),
            (JWK::generate_ml_dsa_65(), 1952),
            (JWK::generate_ml_dsa_87(), 2592),
        ] {
            let Params::AKP(params) = &jwk.params else {
                panic!("expected AKP key")
            };
            assert_eq!(params.public_key.0.len(), len);
            assert_eq!(params.private_key.as_ref().unwrap().0.len(), 32);
        }
    }

    #[test]
    fn different_algorithms_are_different_keys() {
        let a = JWK::ml_dsa_from_seed(Algorithm::MlDsa44, &[1; 32]).unwrap();
        let mut b = a.clone();
        b.algorithm = Some(Algorithm::MlDsa65);
        assert!(!a.equals_public(&b));
        assert_ne!(a.thumbprint().unwrap(), b.thumbprint().unwrap());
    }

    #[test]
    fn rejects_inconsistent_keys() {
        let jwk = JWK::ml_dsa_from_seed(Algorithm::MlDsa44, &[1; 32]).unwrap();
        let Params::AKP(params) = &jwk.params else {
            panic!("expected AKP key")
        };

        // Wrong parameter set.
        assert!(params.to_ml_dsa_verifying_key::<MlDsa65>().is_err());
        assert!(params.to_ml_dsa_signing_key::<MlDsa65>().is_err());

        // Public key from another seed.
        let other = JWK::ml_dsa_from_seed(Algorithm::MlDsa44, &[2; 32]).unwrap();
        let Params::AKP(other_params) = &other.params else {
            panic!("expected AKP key")
        };
        let mut mixed = params.clone();
        mixed.public_key = other_params.public_key.clone();
        assert!(matches!(
            mixed.to_ml_dsa_signing_key::<MlDsa44>(),
            Err(Error::PublicKeyMismatch)
        ));

        // Bad seed length.
        let mut short = params.clone();
        short.private_key = Some(Base64urlUInt(vec![0; 31]));
        assert!(matches!(
            short.to_ml_dsa_signing_key::<MlDsa44>(),
            Err(Error::InvalidKeyLength(31))
        ));

        assert!(JWK::ml_dsa_from_seed(Algorithm::ES256, &[0; 32]).is_err());
    }
}
