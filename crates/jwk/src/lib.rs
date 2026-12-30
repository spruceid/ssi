#![cfg_attr(docsrs, feature(doc_auto_cfg))]

use base64::Engine;
use core::fmt;
use num_bigint::{BigInt, Sign};
use simple_asn1::{ASN1Block, ASN1Class, ToASN1};
use std::result::Result;
use std::{convert::TryFrom, str::FromStr};
use zeroize::Zeroize;

pub mod error;
pub use error::Error;

pub mod algorithm;
pub use algorithm::Algorithm;

mod resolver;
pub use resolver::*;

mod set;
pub use set::*;

#[cfg(feature = "ripemd-160")]
pub mod ripemd160;

#[cfg(feature = "eip")]
pub mod eip155;

#[cfg(feature = "tezos")]
pub mod blakesig;

#[cfg(feature = "bbs")]
mod bbs;
#[cfg(feature = "bbs")]
pub use bbs::*;

mod multicodec;
pub use multicodec::*;

pub mod der;

use der::{
    BitString, Ed25519PrivateKey, Ed25519PublicKey, Integer, OctetString, RSAPrivateKey,
    RSAPublicKey, RSAPublicKeyFromASN1Error,
};

use serde::{Deserialize, Serialize};

// RFC 7516 - JSON Web Encryption (JWE)
// RFC 7517 - JSON Web Key (JWK)
// RFC 7518 - JSON Web Algorithms (JWA)
// RFC 7638 - JSON Web Key (JWK) Thumbprint
// RFC 8037 - CFRG ECDH and Signatures in JOSE
// RFC 8812 - CBOR Object Signing and Encryption (COSE) and JSON Object Signing and Encryption
//  (JOSE) Registrations for Web Authentication (WebAuthn) Algorithms

/// Deprecated
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct JWTKeys {
    #[serde(rename = "es256kPrivateKeyJwk")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub es256k_private_key: Option<JWK>,
    #[serde(rename = "rs256PrivateKeyJwk")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rs256_private_key: Option<JWK>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq)]
pub struct JWK {
    #[serde(rename = "use")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_use: Option<String>,
    #[serde(rename = "key_ops")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_operations: Option<Vec<String>>,
    #[serde(rename = "alg")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<Algorithm>,
    #[serde(rename = "kid")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(rename = "x5u")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_url: Option<String>,
    #[serde(rename = "x5c")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_certificate_chain: Option<Vec<String>>,
    #[serde(rename = "x5t")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_thumbprint_sha1: Option<Base64urlUInt>,
    #[serde(rename = "x5t#S256")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_thumbprint_sha256: Option<Base64urlUInt>,
    #[serde(flatten)]
    pub params: Params,
}

impl FromStr for JWK {
    type Err = serde_json::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        serde_json::from_str(s)
    }
}

impl TryFrom<&[u8]> for JWK {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

impl TryFrom<serde_json::Value> for JWK {
    type Error = serde_json::Error;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        serde_json::from_value(value)
    }
}

impl fmt::Display for JWK {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        serde_jcs::to_string(self).unwrap().fmt(f)
    }
}

linked_data::json_literal!(JWK);

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
#[serde(tag = "kty")]
pub enum Params {
    EC(ECParams),
    RSA(RSAParams),
    #[serde(rename = "oct")]
    Symmetric(SymmetricParams),
    OKP(OctetParams),
}

impl Drop for ECParams {
    fn drop(&mut self) {
        // Zeroize private key
        if let Some(ref mut d) = self.ecc_private_key {
            d.zeroize();
        }
    }
}

impl Drop for RSAParams {
    fn drop(&mut self) {
        // Zeroize private key fields
        if let Some(ref mut d) = self.private_exponent {
            d.zeroize();
        }
        if let Some(ref mut p) = self.first_prime_factor {
            p.zeroize();
        }
        if let Some(ref mut q) = self.second_prime_factor {
            q.zeroize();
        }
        if let Some(ref mut dp) = self.first_prime_factor_crt_exponent {
            dp.zeroize();
        }
        if let Some(ref mut dq) = self.second_prime_factor_crt_exponent {
            dq.zeroize();
        }
        if let Some(ref mut qi) = self.first_crt_coefficient {
            qi.zeroize();
        }
        if let Some(ref mut primes) = self.other_primes_info {
            for prime in primes {
                prime.zeroize();
            }
        }
    }
}

impl Drop for SymmetricParams {
    fn drop(&mut self) {
        // Zeroize private/symmetric key
        if let Some(ref mut k) = self.key_value {
            k.zeroize();
        }
    }
}

impl Drop for OctetParams {
    fn drop(&mut self) {
        // Zeroize private key
        if let Some(ref mut d) = self.private_key {
            d.zeroize();
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
pub struct ECParams {
    // Parameters for Elliptic Curve Public Keys
    #[serde(rename = "crv")]
    pub curve: Option<String>,
    #[serde(rename = "x")]
    pub x_coordinate: Option<Base64urlUInt>,
    #[serde(rename = "y")]
    pub y_coordinate: Option<Base64urlUInt>,

    // Parameters for Elliptic Curve Private Keys
    #[serde(rename = "d")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecc_private_key: Option<Base64urlUInt>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default, Hash, Eq, Zeroize)]
pub struct RSAParams {
    // Parameters for RSA Public Keys
    #[serde(rename = "n")]
    pub modulus: Option<Base64urlUInt>,
    #[serde(rename = "e")]
    pub exponent: Option<Base64urlUInt>,

    // Parameters for RSA Private Keys
    #[serde(rename = "d")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_exponent: Option<Base64urlUInt>,
    #[serde(rename = "p")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_prime_factor: Option<Base64urlUInt>,
    #[serde(rename = "q")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_prime_factor: Option<Base64urlUInt>,
    #[serde(rename = "dp")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_prime_factor_crt_exponent: Option<Base64urlUInt>,
    #[serde(rename = "dq")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_prime_factor_crt_exponent: Option<Base64urlUInt>,
    #[serde(rename = "qi")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_crt_coefficient: Option<Base64urlUInt>,
    #[serde(rename = "oth")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_primes_info: Option<Vec<Prime>>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
pub struct SymmetricParams {
    // Parameters for Symmetric Keys
    #[serde(rename = "k")]
    pub key_value: Option<Base64urlUInt>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
pub struct OctetParams {
    // Parameters for Octet Key Pair Public Keys
    #[serde(rename = "crv")]
    pub curve: String,
    #[serde(rename = "x")]
    pub public_key: Base64urlUInt,

    // Parameters for Octet Key Pair Private Keys
    #[serde(rename = "d")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<Base64urlUInt>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
pub struct Prime {
    #[serde(rename = "r")]
    pub prime_factor: Base64urlUInt,
    #[serde(rename = "d")]
    pub factor_crt_exponent: Base64urlUInt,
    #[serde(rename = "t")]
    pub factor_crt_coefficient: Base64urlUInt,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
#[serde(try_from = "String")]
#[serde(into = "Base64urlUIntString")]
pub struct Base64urlUInt(pub Vec<u8>);
type Base64urlUIntString = String;

impl JWK {
    #[cfg(feature = "ed25519")]
    pub fn generate_ed25519() -> Result<JWK, Error> {
        #[cfg(feature = "ring")]
        {
            let rng = ring::rand::SystemRandom::new();
            let mut key_pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)?
                .as_ref()
                .to_vec();
            // reference: ring/src/ec/curve25519/ed25519/signing.rs
            let private_key = key_pkcs8[0x10..0x30].to_vec();
            let public_key = key_pkcs8[0x35..0x55].to_vec();
            key_pkcs8.zeroize();
            Ok(JWK::from(Params::OKP(OctetParams {
                curve: "Ed25519".to_string(),
                public_key: Base64urlUInt(public_key),
                private_key: Some(Base64urlUInt(private_key)),
            })))
        }
        #[cfg(not(feature = "ring"))]
        {
            let mut csprng = rand::rngs::OsRng {};
            let secret = ed25519_dalek::SigningKey::generate(&mut csprng);
            let public = secret.verifying_key();
            Ok(JWK::from(Params::OKP(OctetParams {
                curve: "Ed25519".to_string(),
                public_key: Base64urlUInt(public.as_ref().to_vec()),
                private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
            })))
        }
    }

    #[cfg(feature = "ed25519")]
    pub fn generate_ed25519_from(
        rng: &mut (impl rand::CryptoRng + rand::RngCore),
    ) -> Result<JWK, Error> {
        let secret = ed25519_dalek::SigningKey::generate(rng);
        let public = secret.verifying_key();
        Ok(JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_string(),
            public_key: Base64urlUInt(public.as_ref().to_vec()),
            private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
        })))
    }

    #[cfg(feature = "secp256k1")]
    pub fn generate_secp256k1() -> JWK {
        let mut rng = rand::rngs::OsRng {};
        Self::generate_secp256k1_from(&mut rng)
    }

    #[cfg(feature = "secp256k1")]
    pub fn generate_secp256k1_from(rng: &mut (impl rand::CryptoRng + rand::RngCore)) -> JWK {
        let secret_key = k256::SecretKey::random(rng);
        let sk_bytes = zeroize::Zeroizing::new(secret_key.to_bytes().to_vec());
        let public_key = secret_key.public_key();
        let mut ec_params = ECParams::from(&public_key);
        ec_params.ecc_private_key = Some(Base64urlUInt(sk_bytes.to_vec()));
        JWK::from(Params::EC(ec_params))
    }

    #[cfg(feature = "secp256r1")]
    pub fn generate_p256() -> JWK {
        let mut rng = rand::rngs::OsRng {};
        Self::generate_p256_from(&mut rng)
    }

    #[cfg(feature = "secp256r1")]
    pub fn generate_p256_from(rng: &mut (impl rand::CryptoRng + rand::RngCore)) -> JWK {
        let secret_key = p256::SecretKey::random(rng);
        let sk_bytes = zeroize::Zeroizing::new(secret_key.to_bytes().to_vec());
        let public_key: p256::PublicKey = secret_key.public_key();
        let mut ec_params = ECParams::from(&public_key);
        ec_params.ecc_private_key = Some(Base64urlUInt(sk_bytes.to_vec()));
        JWK::from(Params::EC(ec_params))
    }

    #[cfg(feature = "secp384r1")]
    pub fn generate_p384() -> JWK {
        let mut rng = rand::rngs::OsRng {};
        let secret_key = p384::SecretKey::random(&mut rng);
        let sk_bytes = zeroize::Zeroizing::new(secret_key.to_bytes().to_vec());
        let public_key: p384::PublicKey = secret_key.public_key();
        let mut ec_params = ECParams::from(&public_key);
        ec_params.ecc_private_key = Some(Base64urlUInt(sk_bytes.to_vec()));
        JWK::from(Params::EC(ec_params))
    }

    pub fn get_algorithm(&self) -> Option<Algorithm> {
        if let Some(algorithm) = self.algorithm {
            return Some(algorithm);
        }
        match &self.params {
            Params::RSA(_) => {
                return Some(Algorithm::PS256);
            }
            Params::OKP(okp_params) if okp_params.curve == "Ed25519" => {
                return Some(Algorithm::EdDSA);
            }
            Params::EC(ec_params) => {
                let curve = match &ec_params.curve {
                    Some(curve) => curve,
                    None => return None,
                };
                match &curve[..] {
                    "secp256k1" => {
                        return Some(Algorithm::ES256K);
                    }
                    "P-256" => {
                        return Some(Algorithm::ES256);
                    }
                    "P-384" => {
                        return Some(Algorithm::ES384);
                    }
                    _ => {}
                }
            }
            _ => {}
        };
        None
    }

    /// Strip private key material
    // TODO: use separate type
    pub fn to_public(&self) -> Self {
        let mut key = self.clone();
        key.params = key.params.to_public();
        key
    }

    pub fn is_public(&self) -> bool {
        self.params.is_public()
    }

    /// Compare JWK equality by public key properties.
    /// Equivalent to comparing by [JWK Thumbprint][Self::thumbprint].
    pub fn equals_public(&self, other: &JWK) -> bool {
        match (&self.params, &other.params) {
            (
                Params::RSA(RSAParams {
                    modulus: Some(n1),
                    exponent: Some(e1),
                    ..
                }),
                Params::RSA(RSAParams {
                    modulus: Some(n2),
                    exponent: Some(e2),
                    ..
                }),
            ) => n1 == n2 && e1 == e2,
            (Params::OKP(okp1), Params::OKP(okp2)) => {
                okp1.curve == okp2.curve && okp1.public_key == okp2.public_key
            }
            (
                Params::EC(ECParams {
                    curve: Some(crv1),
                    x_coordinate: Some(x1),
                    y_coordinate: Some(y1),
                    ..
                }),
                Params::EC(ECParams {
                    curve: Some(crv2),
                    x_coordinate: Some(x2),
                    y_coordinate: Some(y2),
                    ..
                }),
            ) => crv1 == crv2 && x1 == x2 && y1 == y2,
            (
                Params::Symmetric(SymmetricParams {
                    key_value: Some(kv1),
                }),
                Params::Symmetric(SymmetricParams {
                    key_value: Some(kv2),
                }),
            ) => kv1 == kv2,
            _ => false,
        }
    }

    pub fn thumbprint(&self) -> Result<String, Error> {
        // JWK parameters for thumbprint hashing must be in lexicographical order, and without
        // string escaping.
        // https://datatracker.ietf.org/doc/html/rfc7638#section-3.1
        let json_string = match &self.params {
            Params::RSA(rsa_params) => {
                let n = rsa_params.modulus.as_ref().ok_or(Error::MissingModulus)?;
                let e = rsa_params.exponent.as_ref().ok_or(Error::MissingExponent)?;
                format!(
                    r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
                    String::from(e),
                    String::from(n)
                )
            }
            Params::OKP(okp_params) => {
                format!(
                    r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#,
                    okp_params.curve.clone(),
                    String::from(okp_params.public_key.clone())
                )
            }
            Params::EC(ec_params) => {
                let curve = ec_params.curve.as_ref().ok_or(Error::MissingCurve)?;
                let x = ec_params.x_coordinate.as_ref().ok_or(Error::MissingPoint)?;
                let y = ec_params.y_coordinate.as_ref().ok_or(Error::MissingPoint)?;
                format!(
                    r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
                    curve.clone(),
                    String::from(x),
                    String::from(y)
                )
            }
            Params::Symmetric(sym_params) => {
                let k = sym_params
                    .key_value
                    .as_ref()
                    .ok_or(Error::MissingKeyValue)?;
                format!(r#"{{"k":"{}","kty":"oct"}}"#, String::from(k))
            }
        };
        let hash = ssi_crypto::hashes::sha256::sha256(json_string.as_bytes());
        let thumbprint = String::from(Base64urlUInt(hash.to_vec()));
        Ok(thumbprint)
    }
}

impl From<Params> for JWK {
    fn from(params: Params) -> Self {
        Self {
            params,
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: None,
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        }
    }
}

impl ToASN1 for JWK {
    type Error = Error;
    fn to_asn1_class(&self, class: ASN1Class) -> Result<Vec<ASN1Block>, Self::Error> {
        match &self.params {
            // EC(params) => params.to_asn1_class(class),
            Params::RSA(params) => params.to_asn1_class(class),
            // Symmetric(params) => params.to_asn1_class(class),
            Params::OKP(params) => params.to_asn1_class(class),
            _ => Err(Error::KeyTypeNotImplemented(Box::new(self.to_public()))),
        }
    }
}

impl Params {
    pub fn is_public(&self) -> bool {
        match self {
            Self::EC(params) => params.is_public(),
            Self::RSA(params) => params.is_public(),
            Self::Symmetric(params) => params.is_public(),
            Self::OKP(params) => params.is_public(),
        }
    }

    /// Strip private key material
    pub fn to_public(&self) -> Self {
        match self {
            Self::EC(params) => Self::EC(params.to_public()),
            Self::RSA(params) => Self::RSA(params.to_public()),
            Self::Symmetric(params) => Self::Symmetric(params.to_public()),
            Self::OKP(params) => Self::OKP(params.to_public()),
        }
    }
}

impl ECParams {
    pub fn is_public(&self) -> bool {
        self.ecc_private_key.is_none()
    }

    /// Strip private key material
    pub fn to_public(&self) -> Self {
        Self {
            curve: self.curve.clone(),
            x_coordinate: self.x_coordinate.clone(),
            y_coordinate: self.y_coordinate.clone(),
            ecc_private_key: None,
        }
    }
}

impl RSAParams {
    pub fn is_public(&self) -> bool {
        self.private_exponent.is_none()
            && self.first_prime_factor.is_none()
            && self.second_prime_factor.is_none()
            && self.first_prime_factor_crt_exponent.is_none()
            && self.second_prime_factor_crt_exponent.is_none()
            && self.first_crt_coefficient.is_none()
            && self.other_primes_info.is_none()
    }

    /// Strip private key material
    pub fn to_public(&self) -> Self {
        Self {
            modulus: self.modulus.clone(),
            exponent: self.exponent.clone(),
            private_exponent: None,
            first_prime_factor: None,
            second_prime_factor: None,
            first_prime_factor_crt_exponent: None,
            second_prime_factor_crt_exponent: None,
            first_crt_coefficient: None,
            other_primes_info: None,
        }
    }

    /// Construct a RSA public key
    pub fn new_public(exponent: &[u8], modulus: &[u8]) -> Self {
        Self {
            modulus: Some(Base64urlUInt(modulus.to_vec())),
            exponent: Some(Base64urlUInt(exponent.to_vec())),
            private_exponent: None,
            first_prime_factor: None,
            second_prime_factor: None,
            first_prime_factor_crt_exponent: None,
            second_prime_factor_crt_exponent: None,
            first_crt_coefficient: None,
            other_primes_info: None,
        }
    }

    /// Minimum RSA modulus size, in bits, accepted by [`Self::validate_key_size`], per
    /// [RFC 7518 section 3.3](https://www.rfc-editor.org/rfc/rfc7518#section-3.3).
    ///
    /// The check compares the length of the modulus as encoded (leading zero bytes included)
    /// with `MIN_MODULUS_BITS / 8` bytes.
    pub const MIN_MODULUS_BITS: usize = 2048;

    /// Maximum RSA modulus size, in bits.
    ///
    /// The cost of an RSA operation grows with the square of the modulus size, so larger keys
    /// are refused before any arithmetic. Leading zero bytes of the encoded modulus are not
    /// counted. This is the same limit `ring` applies when verifying RSA signatures.
    pub const MAX_MODULUS_BITS: usize = 8192;

    /// Validate the modulus size: at least [`Self::MIN_MODULUS_BITS`] bits, per
    /// [RFC 7518 section 3.3](https://www.rfc-editor.org/rfc/rfc7518#section-3.3), and at most
    /// [`Self::MAX_MODULUS_BITS`] bits.
    ///
    /// # Errors
    ///
    /// - [`Error::MissingModulus`] if the modulus is absent.
    /// - [`Error::InvalidKeyLength`] with the encoded modulus length in bytes if the modulus is
    ///   too short or too long.
    pub fn validate_key_size(&self) -> Result<(), Error> {
        let n = &self.modulus.as_ref().ok_or(Error::MissingModulus)?.0;
        if n.len() < Self::MIN_MODULUS_BITS / 8 {
            return Err(Error::InvalidKeyLength(n.len()));
        }
        check_max_modulus_size(n)
    }
}

/// Refuses an RSA modulus (big-endian bytes) longer than [`RSAParams::MAX_MODULUS_BITS`] bits,
/// not counting leading zero bits. The error carries the encoded length in bytes.
fn check_max_modulus_size(n: &[u8]) -> Result<(), Error> {
    let bits = match n.iter().position(|&b| b != 0) {
        Some(i) => (n.len() - i) * 8 - n[i].leading_zeros() as usize,
        None => 0,
    };
    if bits > RSAParams::MAX_MODULUS_BITS {
        return Err(Error::InvalidKeyLength(n.len()));
    }
    Ok(())
}

impl ToASN1 for RSAParams {
    type Error = Error;
    fn to_asn1_class(&self, class: ASN1Class) -> Result<Vec<ASN1Block>, Self::Error> {
        let modulus = match &self.modulus {
            Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
            None => return Err(Error::MissingModulus),
        };
        let public_exponent = match &self.exponent {
            Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
            None => return Err(Error::MissingExponent),
        };
        if let Some(ref private_exponent) = self.private_exponent {
            let key = RSAPrivateKey {
                modulus,
                public_exponent,
                private_exponent: Integer(BigInt::from_bytes_be(Sign::Plus, &private_exponent.0)),
                prime1: match &self.first_prime_factor {
                    Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
                    None => Integer(BigInt::new(Sign::NoSign, vec![])),
                },
                prime2: match &self.second_prime_factor {
                    Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
                    None => Integer(BigInt::new(Sign::NoSign, vec![])),
                },
                exponent1: match &self.first_prime_factor_crt_exponent {
                    Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
                    None => Integer(BigInt::new(Sign::NoSign, vec![])),
                },
                exponent2: match &self.second_prime_factor_crt_exponent {
                    Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
                    None => Integer(BigInt::new(Sign::NoSign, vec![])),
                },
                coefficient: match &self.first_crt_coefficient {
                    Some(integer) => Integer(BigInt::from_bytes_be(Sign::Plus, &integer.0)),
                    None => Integer(BigInt::new(Sign::NoSign, vec![0])),
                },
                other_prime_infos: None,
            };
            Ok(key.to_asn1_class(class)?)
        } else {
            let key = RSAPublicKey {
                modulus,
                public_exponent,
            };
            Ok(key.to_asn1_class(class)?)
        }
    }
}

impl SymmetricParams {
    pub fn is_public(&self) -> bool {
        self.key_value.is_none()
    }

    /// Strip private key material
    pub fn to_public(&self) -> Self {
        Self { key_value: None }
    }
}

impl OctetParams {
    pub fn is_public(&self) -> bool {
        self.private_key.is_none()
    }

    /// Strip private key material
    pub fn to_public(&self) -> Self {
        Self {
            curve: self.curve.clone(),
            public_key: self.public_key.clone(),
            private_key: None,
        }
    }
}

impl ToASN1 for OctetParams {
    type Error = Error;
    fn to_asn1_class(&self, class: ASN1Class) -> Result<Vec<ASN1Block>, Self::Error> {
        if self.curve != *"Ed25519" {
            return Err(Error::CurveNotImplemented(self.curve.to_string()));
        }
        let public_key = BitString(self.public_key.0.clone());
        if let Some(private_key) = self
            .private_key
            .as_ref()
            .map(|private_key| OctetString(private_key.0.clone()))
        {
            let key = Ed25519PrivateKey {
                public_key,
                private_key,
            };
            Ok(key.to_asn1_class(class)?)
        } else {
            let key = Ed25519PublicKey { public_key };
            Ok(key.to_asn1_class(class)?)
        }
    }
}

#[cfg(feature = "rsa")]
impl From<&Base64urlUInt> for rsa::BigUint {
    fn from(uint: &Base64urlUInt) -> Self {
        Self::from_bytes_be(&uint.0)
    }
}

/// Fails with [`Error::InvalidKeyLength`] if the modulus is longer than
/// [`RSAParams::MAX_MODULUS_BITS`] bits. The minimum size is not checked here; use
/// [`RSAParams::validate_key_size`] for that.
#[cfg(feature = "rsa")]
impl TryFrom<&RSAParams> for rsa::RsaPublicKey {
    type Error = Error;
    fn try_from(params: &RSAParams) -> Result<Self, Self::Error> {
        let n = params.modulus.as_ref().ok_or(Error::MissingModulus)?;
        let e = params.exponent.as_ref().ok_or(Error::MissingExponent)?;
        check_max_modulus_size(&n.0)?;
        // `RsaPublicKey::new` stops at 4096 bits.
        Ok(Self::new_with_max_size(
            n.into(),
            e.into(),
            RSAParams::MAX_MODULUS_BITS,
        )?)
    }
}

/// Fails with [`Error::InvalidKeyLength`] if the modulus is longer than
/// [`RSAParams::MAX_MODULUS_BITS`] bits. The minimum size is not checked here; use
/// [`RSAParams::validate_key_size`] for that.
#[cfg(feature = "rsa")]
impl TryFrom<&RSAParams> for rsa::RsaPrivateKey {
    type Error = Error;
    #[allow(clippy::many_single_char_names)]
    fn try_from(params: &RSAParams) -> Result<Self, Self::Error> {
        let n = params.modulus.as_ref().ok_or(Error::MissingModulus)?;
        let e = params.exponent.as_ref().ok_or(Error::MissingExponent)?;
        check_max_modulus_size(&n.0)?;
        let d = params
            .private_exponent
            .as_ref()
            .ok_or(Error::MissingExponent)?;
        let p = params
            .first_prime_factor
            .as_ref()
            .ok_or(Error::MissingPrime)?;
        let q = params
            .second_prime_factor
            .as_ref()
            .ok_or(Error::MissingPrime)?;
        let mut primes = vec![p.into(), q.into()];
        for prime in params.other_primes_info.iter().flatten() {
            primes.push((&prime.prime_factor).into());
        }
        Ok(Self::from_components(n.into(), e.into(), d.into(), primes)?)
    }
}

/// Fails with [`Error::InvalidKeyLength`] if the modulus is longer than
/// [`RSAParams::MAX_MODULUS_BITS`] bits. The minimum size is not checked here; use
/// [`RSAParams::validate_key_size`] for that.
#[cfg(feature = "ring")]
impl<'a> TryFrom<&'a RSAParams> for ring::signature::RsaPublicKeyComponents<&'a [u8]> {
    type Error = Error;
    fn try_from(params: &'a RSAParams) -> Result<Self, Self::Error> {
        check_max_modulus_size(&params.modulus.as_ref().ok_or(Error::MissingModulus)?.0)?;
        fn trim_bytes(bytes: &[u8]) -> &[u8] {
            const ZERO: [u8; 1] = [0];
            // Remove leading zeros
            match bytes.iter().position(|&x| x != 0) {
                Some(n) => &bytes[n..],
                None => &ZERO,
            }
        }
        let n = trim_bytes(&params.modulus.as_ref().ok_or(Error::MissingModulus)?.0);
        let e = trim_bytes(&params.exponent.as_ref().ok_or(Error::MissingExponent)?.0);
        Ok(Self { n, e })
    }
}

#[cfg(feature = "ring")]
impl TryFrom<&RSAParams> for ring::signature::RsaKeyPair {
    type Error = Error;
    fn try_from(params: &RSAParams) -> Result<Self, Self::Error> {
        let der = simple_asn1::der_encode(params)?;
        let keypair = Self::from_der(&der)?;
        Ok(keypair)
    }
}

#[cfg(feature = "ed25519")]
impl TryFrom<&OctetParams> for ed25519_dalek::VerifyingKey {
    type Error = Error;
    fn try_from(params: &OctetParams) -> Result<Self, Self::Error> {
        if params.curve != *"Ed25519" {
            return Err(Error::CurveNotImplemented(params.curve.to_string()));
        }
        Ok(params.public_key.0.as_slice().as_ref().try_into()?)
    }
}

#[cfg(feature = "ed25519")]
impl TryFrom<&OctetParams> for ed25519_dalek::SigningKey {
    type Error = Error;
    fn try_from(params: &OctetParams) -> Result<Self, Self::Error> {
        if params.curve != *"Ed25519" {
            return Err(Error::CurveNotImplemented(params.curve.to_string()));
        }
        let private_key = params
            .private_key
            .as_ref()
            .ok_or(Error::MissingPrivateKey)?;
        Ok(private_key.0.as_slice().as_ref().try_into()?)
    }
}

#[cfg(feature = "ring")]
impl TryFrom<&OctetParams> for &ring::signature::EdDSAParameters {
    type Error = Error;
    fn try_from(params: &OctetParams) -> Result<Self, Self::Error> {
        if params.curve != *"Ed25519" {
            return Err(Error::CurveNotImplemented(params.curve.to_string()));
        }
        Ok(&ring::signature::ED25519)
    }
}

#[cfg(feature = "ring")]
impl TryFrom<&OctetParams> for ring::signature::Ed25519KeyPair {
    type Error = Error;
    fn try_from(params: &OctetParams) -> Result<Self, Self::Error> {
        if params.curve != *"Ed25519" {
            return Err(Error::CurveNotImplemented(params.curve.to_string()));
        }
        params
            .private_key
            .as_ref()
            .ok_or(Error::MissingPrivateKey)?;
        let der = simple_asn1::der_encode(params)?;
        let keypair = Self::from_pkcs8_maybe_unchecked(&der)?;
        Ok(keypair)
    }
}

#[cfg(feature = "ed25519")]
pub fn ed25519_parse(data: &[u8]) -> Result<JWK, Error> {
    let public_key = ed25519_dalek::VerifyingKey::try_from(data)?;
    Ok(public_key.into())
}

#[cfg(feature = "ed25519")]
impl From<ed25519_dalek::VerifyingKey> for JWK {
    fn from(value: ed25519_dalek::VerifyingKey) -> Self {
        JWK::from(Params::OKP(OctetParams {
            curve: "Ed25519".to_string(),
            public_key: Base64urlUInt(value.to_bytes().to_vec()),
            private_key: None,
        }))
    }
}

#[cfg(feature = "ed25519")]
fn ed25519_parse_private(data: &[u8]) -> Result<JWK, Error> {
    let key: ed25519_dalek::SigningKey = data.try_into()?;
    Ok(JWK::from(Params::OKP(OctetParams {
        curve: "Ed25519".to_string(),
        public_key: Base64urlUInt(ed25519_dalek::VerifyingKey::from(&key).as_bytes().to_vec()),
        private_key: Some(Base64urlUInt(data.to_owned())),
    })))
}

#[cfg(feature = "secp256k1")]
pub fn secp256k1_parse(data: &[u8]) -> Result<JWK, Error> {
    let pk = k256::PublicKey::from_sec1_bytes(data)?;
    Ok(pk.into())
}

#[cfg(feature = "secp256k1")]
impl From<k256::PublicKey> for JWK {
    fn from(value: k256::PublicKey) -> Self {
        JWK {
            params: Params::EC(ECParams::from(&value)),
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: None,
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        }
    }
}

#[cfg(feature = "secp256k1")]
pub fn secp256k1_parse_private(data: &[u8]) -> Result<JWK, Error> {
    let k = k256::SecretKey::from_sec1_der(data)?;
    let jwk = JWK {
        params: Params::EC(ECParams::from(&k)),
        public_key_use: None,
        key_operations: None,
        algorithm: None,
        key_id: None,
        x509_url: None,
        x509_certificate_chain: None,
        x509_thumbprint_sha1: None,
        x509_thumbprint_sha256: None,
    };
    Ok(jwk)
}

#[cfg(feature = "secp256r1")]
pub fn p256_parse(pk_bytes: &[u8]) -> Result<JWK, Error> {
    let pk = p256::PublicKey::from_sec1_bytes(pk_bytes)?;
    Ok(pk.into())
}

#[cfg(feature = "secp256r1")]
impl From<p256::PublicKey> for JWK {
    fn from(value: p256::PublicKey) -> Self {
        JWK {
            params: Params::EC(ECParams::from(&value)),
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: None,
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        }
    }
}

#[cfg(feature = "secp256r1")]
fn p256_parse_private(data: &[u8]) -> Result<JWK, Error> {
    let k = p256::SecretKey::from_bytes(data.into())?;
    let jwk = JWK {
        params: Params::EC(ECParams::from(&k)),
        public_key_use: None,
        key_operations: None,
        algorithm: None,
        key_id: None,
        x509_url: None,
        x509_certificate_chain: None,
        x509_thumbprint_sha1: None,
        x509_thumbprint_sha256: None,
    };
    Ok(jwk)
}

#[cfg(feature = "secp384r1")]
pub fn p384_parse(pk_bytes: &[u8]) -> Result<JWK, Error> {
    let pk = p384::PublicKey::from_sec1_bytes(pk_bytes)?;
    let jwk = JWK {
        params: Params::EC(ECParams::from(&pk)),
        public_key_use: None,
        key_operations: None,
        algorithm: None,
        key_id: None,
        x509_url: None,
        x509_certificate_chain: None,
        x509_thumbprint_sha1: None,
        x509_thumbprint_sha256: None,
    };
    Ok(jwk)
}

#[cfg(feature = "secp384r1")]
impl From<p384::PublicKey> for JWK {
    fn from(value: p384::PublicKey) -> Self {
        JWK {
            params: Params::EC(ECParams::from(&value)),
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: None,
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        }
    }
}

#[cfg(feature = "secp384r1")]
fn p384_parse_private(data: &[u8]) -> Result<JWK, Error> {
    let k = p384::SecretKey::from_bytes(data.into())?;
    let jwk = JWK {
        params: Params::EC(ECParams::from(&k)),
        public_key_use: None,
        key_operations: None,
        algorithm: None,
        key_id: None,
        x509_url: None,
        x509_certificate_chain: None,
        x509_thumbprint_sha1: None,
        x509_thumbprint_sha256: None,
    };
    Ok(jwk)
}

/// Serialize a secp256k1 public key as a 33-byte string with point compression.
#[cfg(feature = "secp256k1")]
pub fn serialize_secp256k1(params: &ECParams) -> Result<Vec<u8>, Error> {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let pk = k256::PublicKey::try_from(params)?;
    let pk_compressed_bytes = pk.to_encoded_point(true);
    Ok(pk_compressed_bytes.as_bytes().to_vec())
}

/// Serialize a P-256 public key as a 33-byte string with point compression.
#[cfg(feature = "secp256r1")]
pub fn serialize_p256(params: &ECParams) -> Result<Vec<u8>, Error> {
    // TODO: check that curve is P-256
    use p256::elliptic_curve::{sec1::EncodedPoint, FieldBytes};

    #[allow(deprecated)] // TODO upgrade `digest` crate when possible.
    let x = FieldBytes::<p256::NistP256>::from_slice(
        &params.x_coordinate.as_ref().ok_or(Error::MissingPoint)?.0,
    );

    #[allow(deprecated)] // TODO upgrade `digest` crate when possible.
    let y = FieldBytes::<p256::NistP256>::from_slice(
        &params.y_coordinate.as_ref().ok_or(Error::MissingPoint)?.0,
    );
    let encoded_point = EncodedPoint::<p256::NistP256>::from_affine_coordinates(x, y, true);
    let pk_compressed_bytes = encoded_point.to_bytes();
    Ok(pk_compressed_bytes.to_vec())
}

/// Serialize a P-384 public key as a 49-byte string with point compression.
#[cfg(feature = "secp384r1")]
pub fn serialize_p384(params: &ECParams) -> Result<Vec<u8>, Error> {
    // TODO: check that curve is P-384
    use p384::elliptic_curve::{sec1::EncodedPoint, FieldBytes};
    #[allow(deprecated)] // TODO upgrade `digest` crate when possible.
    let x = FieldBytes::<p384::NistP384>::from_slice(
        &params.x_coordinate.as_ref().ok_or(Error::MissingPoint)?.0,
    );
    #[allow(deprecated)] // TODO upgrade `digest` crate when possible.
    let y = FieldBytes::<p384::NistP384>::from_slice(
        &params.y_coordinate.as_ref().ok_or(Error::MissingPoint)?.0,
    );
    let encoded_point = EncodedPoint::<p384::NistP384>::from_affine_coordinates(x, y, true);
    let pk_compressed_bytes = encoded_point.to_bytes();
    Ok(pk_compressed_bytes.to_vec())
}

#[derive(thiserror::Error, Debug)]
pub enum RSAParamsFromPublicKeyError {
    #[error("RSA Public Key from ASN1 error: {0:?}")]
    RSAPublicKeyFromASN1(RSAPublicKeyFromASN1Error),
    #[error("Expected positive integer in RSA key")]
    ExpectedPlus,
}

impl TryFrom<&RSAPublicKey> for RSAParams {
    type Error = RSAParamsFromPublicKeyError;
    fn try_from(pk: &RSAPublicKey) -> Result<Self, Self::Error> {
        let (sign, n) = pk.modulus.0.to_bytes_be();
        if sign != Sign::Plus {
            return Err(RSAParamsFromPublicKeyError::ExpectedPlus);
        }
        let (sign, e) = pk.public_exponent.0.to_bytes_be();
        if sign != Sign::Plus {
            return Err(RSAParamsFromPublicKeyError::ExpectedPlus);
        }
        Ok(RSAParams {
            modulus: Some(Base64urlUInt(n)),
            exponent: Some(Base64urlUInt(e)),
            private_exponent: None,
            first_prime_factor: None,
            second_prime_factor: None,
            first_prime_factor_crt_exponent: None,
            second_prime_factor_crt_exponent: None,
            first_crt_coefficient: None,
            other_primes_info: None,
        })
    }
}

#[derive(thiserror::Error, Debug)]
pub enum RsaX509PubParseError {
    #[error("RSAPublicKey from ASN1: {0:?}")]
    RSAPublicKeyFromASN1(#[from] RSAPublicKeyFromASN1Error),
    #[error("RSA JWK params from RSAPublicKey: {0:?}")]
    RSAParamsFromPublicKey(#[from] RSAParamsFromPublicKeyError),
}

/// Maximum length, in bytes, of a DER-encoded RSA public key accepted by [`rsa_x509_pub_parse`].
///
/// An 8192-bit key (see [`RSAParams::MAX_MODULUS_BITS`]) takes about 1,050 bytes.
const MAX_RSA_PUBLIC_KEY_DER_LEN: usize = 2048;

/// Reads a DER definite length at the start of `input`.
///
/// Returns the length and the number of bytes its encoding takes, or `None` for an
/// indefinite length, a truncated encoding, or a length that does not fit in `usize`.
fn read_der_length(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 {
        // Indefinite length, not allowed in DER.
        return None;
    }
    let mut len: usize = 0;
    for &b in input.get(1..1 + count)? {
        len = len.checked_mul(256)?.checked_add(b as usize)?;
    }
    Some((len, 1 + count))
}

/// Checks, without recursion, that `der` has the shape of a PKCS #1 `RSAPublicKey`: one
/// SEQUENCE covering the whole input whose direct children are all primitive values.
///
/// An `RSAPublicKey` contains no nested SEQUENCE ([RFC 8017 appendix A.1.1]). This check runs
/// before `simple_asn1::der_decode`, so the decoder only gets flat input; it then checks that
/// the children are two INTEGERs.
///
/// [RFC 8017 appendix A.1.1]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.1
fn check_rsa_public_key_der_shape(der: &[u8]) -> Result<(), RSAPublicKeyFromASN1Error> {
    use simple_asn1::ASN1DecodeErr;
    const SEQUENCE: u8 = 0x30;
    const CONSTRUCTED: u8 = 0x20;
    const HIGH_TAG_NUMBER: u8 = 0x1f;

    if der.len() > MAX_RSA_PUBLIC_KEY_DER_LEN {
        return Err(ASN1DecodeErr::LengthTooLarge(der.len()).into());
    }

    let (&tag, rest) = der
        .split_first()
        .ok_or(RSAPublicKeyFromASN1Error::ExpectedSingleSequence)?;
    if tag != SEQUENCE {
        return Err(RSAPublicKeyFromASN1Error::ExpectedSingleSequence);
    }
    let (len, len_size) =
        read_der_length(rest).ok_or(RSAPublicKeyFromASN1Error::ExpectedSingleSequence)?;
    let mut body = &rest[len_size..];
    if body.len() != len {
        return Err(RSAPublicKeyFromASN1Error::ExpectedSingleSequence);
    }

    while let Some((&tag, rest)) = body.split_first() {
        if tag & CONSTRUCTED != 0 || tag & HIGH_TAG_NUMBER == HIGH_TAG_NUMBER {
            return Err(RSAPublicKeyFromASN1Error::ExpectedTwoIntegers);
        }
        let (len, len_size) =
            read_der_length(rest).ok_or(RSAPublicKeyFromASN1Error::ExpectedTwoIntegers)?;
        body = len_size
            .checked_add(len)
            .and_then(|end| rest.get(end..))
            .ok_or(RSAPublicKeyFromASN1Error::ExpectedTwoIntegers)?;
    }

    Ok(())
}

/// Parse a "RSA public key (X.509 encoded)" (multicodec) into a JWK.
///
/// The input must be a DER-encoded PKCS #1 `RSAPublicKey` (a SEQUENCE of two INTEGERs) of at
/// most 2048 bytes. Longer input fails with [`simple_asn1::ASN1DecodeErr::LengthTooLarge`];
/// input that is not a single SEQUENCE of primitive values fails with
/// [`RSAPublicKeyFromASN1Error::ExpectedSingleSequence`] or
/// [`RSAPublicKeyFromASN1Error::ExpectedTwoIntegers`].
pub fn rsa_x509_pub_parse(pk_bytes: &[u8]) -> Result<JWK, RsaX509PubParseError> {
    check_rsa_public_key_der_shape(pk_bytes)?;
    let rsa_pk: RSAPublicKey = simple_asn1::der_decode(pk_bytes)?;
    let rsa_params = RSAParams::try_from(&rsa_pk)?;
    Ok(JWK::from(Params::RSA(rsa_params)))
}

#[cfg(feature = "secp256k1")]
impl TryFrom<&ECParams> for k256::SecretKey {
    type Error = Error;
    fn try_from(params: &ECParams) -> Result<Self, Self::Error> {
        let curve = params.curve.as_ref().ok_or(Error::MissingCurve)?;
        if curve != "secp256k1" {
            return Err(Error::CurveNotImplemented(curve.to_string()));
        }
        let private_key = params
            .ecc_private_key
            .as_ref()
            .ok_or(Error::MissingPrivateKey)?;
        let secret_key = k256::SecretKey::from_bytes(private_key.0.as_slice().into())?;
        Ok(secret_key)
    }
}

#[cfg(feature = "secp256r1")]
impl TryFrom<&ECParams> for p256::SecretKey {
    type Error = Error;
    fn try_from(params: &ECParams) -> Result<Self, Self::Error> {
        let curve = params.curve.as_ref().ok_or(Error::MissingCurve)?;
        if curve != "P-256" {
            return Err(Error::CurveNotImplemented(curve.to_string()));
        }
        let private_key = params
            .ecc_private_key
            .as_ref()
            .ok_or(Error::MissingPrivateKey)?;
        let secret_key = p256::SecretKey::from_bytes(private_key.0.as_slice().into())?;
        Ok(secret_key)
    }
}

#[cfg(feature = "secp384r1")]
impl TryFrom<&ECParams> for p384::SecretKey {
    type Error = Error;
    fn try_from(params: &ECParams) -> Result<Self, Self::Error> {
        let curve = params.curve.as_ref().ok_or(Error::MissingCurve)?;
        if curve != "P-384" {
            return Err(Error::CurveNotImplemented(curve.to_string()));
        }
        let private_key = params
            .ecc_private_key
            .as_ref()
            .ok_or(Error::MissingPrivateKey)?;
        let secret_key = p384::SecretKey::from_bytes(private_key.0.as_slice().into())?;
        Ok(secret_key)
    }
}

#[cfg(feature = "secp256k1")]
impl TryFrom<&ECParams> for k256::PublicKey {
    type Error = Error;
    fn try_from(params: &ECParams) -> Result<Self, Self::Error> {
        let curve = params.curve.as_ref().ok_or(Error::MissingCurve)?;
        if curve != "secp256k1" {
            return Err(Error::CurveNotImplemented(curve.to_string()));
        }
        const EC_UNCOMPRESSED_POINT_TAG: &[u8] = &[0x04];
        let x = &params.x_coordinate.as_ref().ok_or(Error::MissingPoint)?.0;
        let y = &params.y_coordinate.as_ref().ok_or(Error::MissingPoint)?.0;
        let pk_data = [EC_UNCOMPRESSED_POINT_TAG, x.as_slice(), y.as_slice()].concat();
        let public_key = k256::PublicKey::from_sec1_bytes(&pk_data)?;
        Ok(public_key)
    }
}

#[cfg(feature = "secp256r1")]
impl TryFrom<&ECParams> for p256::PublicKey {
    type Error = Error;
    fn try_from(params: &ECParams) -> Result<Self, Self::Error> {
        let curve = params.curve.as_ref().ok_or(Error::MissingCurve)?;
        if curve != "P-256" {
            return Err(Error::CurveNotImplemented(curve.to_string()));
        }
        const EC_UNCOMPRESSED_POINT_TAG: &[u8] = &[0x04];
        let x = &params.x_coordinate.as_ref().ok_or(Error::MissingPoint)?.0;
        let y = &params.y_coordinate.as_ref().ok_or(Error::MissingPoint)?.0;
        let pk_data = [EC_UNCOMPRESSED_POINT_TAG, x.as_slice(), y.as_slice()].concat();
        let public_key = p256::PublicKey::from_sec1_bytes(&pk_data)?;
        Ok(public_key)
    }
}

#[cfg(feature = "secp384r1")]
impl TryFrom<&ECParams> for p384::PublicKey {
    type Error = Error;
    fn try_from(params: &ECParams) -> Result<Self, Self::Error> {
        let curve = params.curve.as_ref().ok_or(Error::MissingCurve)?;
        if curve != "P-384" {
            return Err(Error::CurveNotImplemented(curve.to_string()));
        }
        const EC_UNCOMPRESSED_POINT_TAG: &[u8] = &[0x04];
        let x = &params.x_coordinate.as_ref().ok_or(Error::MissingPoint)?.0;
        let y = &params.y_coordinate.as_ref().ok_or(Error::MissingPoint)?.0;
        let pk_data = [EC_UNCOMPRESSED_POINT_TAG, x.as_slice(), y.as_slice()].concat();
        let public_key = p384::PublicKey::from_sec1_bytes(&pk_data)?;
        Ok(public_key)
    }
}

#[cfg(feature = "secp256k1")]
impl From<&k256::PublicKey> for ECParams {
    fn from(pk: &k256::PublicKey) -> Self {
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        let ec_points = pk.to_encoded_point(false);
        ECParams {
            // TODO according to https://tools.ietf.org/id/draft-jones-webauthn-secp256k1-00.html#rfc.section.2 it should be P-256K?
            curve: Some("secp256k1".to_string()),
            x_coordinate: ec_points.x().map(|x| Base64urlUInt(x.to_vec())),
            y_coordinate: ec_points.y().map(|y| Base64urlUInt(y.to_vec())),
            ecc_private_key: None,
        }
    }
}

#[cfg(feature = "secp256k1")]
impl From<&k256::SecretKey> for ECParams {
    fn from(k: &k256::SecretKey) -> Self {
        let pk = k.public_key();
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        let ec_points = pk.to_encoded_point(false);
        ECParams {
            // TODO according to https://tools.ietf.org/id/draft-jones-webauthn-secp256k1-00.html#rfc.section.2 it should be P-256K?
            curve: Some("secp256k1".to_string()),
            x_coordinate: ec_points.x().map(|x| Base64urlUInt(x.to_vec())),
            y_coordinate: ec_points.y().map(|y| Base64urlUInt(y.to_vec())),
            ecc_private_key: Some(Base64urlUInt(k.to_bytes().to_vec())),
        }
    }
}

#[cfg(feature = "secp256r1")]
impl From<&p256::PublicKey> for ECParams {
    fn from(pk: &p256::PublicKey) -> Self {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let encoded_point = pk.to_encoded_point(false);
        ECParams {
            curve: Some("P-256".to_string()),
            x_coordinate: encoded_point.x().map(|x| Base64urlUInt(x.to_vec())),
            y_coordinate: encoded_point.y().map(|y| Base64urlUInt(y.to_vec())),
            ecc_private_key: None,
        }
    }
}

#[cfg(feature = "secp256r1")]
impl From<&p256::SecretKey> for ECParams {
    fn from(k: &p256::SecretKey) -> Self {
        let pk = k.public_key();
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let encoded_point = pk.to_encoded_point(false);
        Self {
            curve: Some("P-256".to_string()),
            x_coordinate: encoded_point.x().map(|x| Base64urlUInt(x.to_vec())),
            y_coordinate: encoded_point.y().map(|y| Base64urlUInt(y.to_vec())),
            ecc_private_key: Some(Base64urlUInt(k.to_bytes().to_vec())),
        }
    }
}

#[cfg(feature = "secp384r1")]
impl From<&p384::PublicKey> for ECParams {
    fn from(pk: &p384::PublicKey) -> Self {
        use p384::elliptic_curve::sec1::ToEncodedPoint;
        let encoded_point = pk.to_encoded_point(false);
        ECParams {
            curve: Some("P-384".to_string()),
            x_coordinate: encoded_point.x().map(|x| Base64urlUInt(x.to_vec())),
            y_coordinate: encoded_point.y().map(|y| Base64urlUInt(y.to_vec())),
            ecc_private_key: None,
        }
    }
}

#[cfg(feature = "secp384r1")]
impl From<&p384::SecretKey> for ECParams {
    fn from(k: &p384::SecretKey) -> Self {
        let pk = k.public_key();
        use p384::elliptic_curve::sec1::ToEncodedPoint;
        let encoded_point = pk.to_encoded_point(false);
        ECParams {
            curve: Some("P-384".to_string()),
            x_coordinate: encoded_point.x().map(|x| Base64urlUInt(x.to_vec())),
            y_coordinate: encoded_point.y().map(|y| Base64urlUInt(y.to_vec())),
            ecc_private_key: Some(Base64urlUInt(k.to_bytes().to_vec())),
        }
    }
}

const BASE64_URL_SAFE_INDIFFERENT_PAD: base64::engine::GeneralPurpose =
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );

impl TryFrom<String> for Base64urlUInt {
    type Error = base64::DecodeError;
    fn try_from(data: String) -> Result<Self, Self::Error> {
        Ok(Base64urlUInt(BASE64_URL_SAFE_INDIFFERENT_PAD.decode(data)?))
    }
}

impl From<&Base64urlUInt> for String {
    fn from(data: &Base64urlUInt) -> String {
        base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(&data.0)
    }
}

impl From<Base64urlUInt> for Base64urlUIntString {
    fn from(data: Base64urlUInt) -> Base64urlUIntString {
        String::from(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA_JSON: &str = include_str!("../../../tests/rsa2048-2020-08-25.json");
    const RSA_DER: &[u8] = include_bytes!("../../../tests/rsa2048-2020-08-25.der");
    const RSA_PK_DER: &[u8] = include_bytes!("../../../tests/rsa2048-2020-08-25-pk.der");
    const ED25519_JSON: &str = include_str!("../../../tests/ed25519-2020-10-18.json");
    const JWK_JCS_JSON: &[u8] = include_bytes!("../../../tests/jwk_jcs-pub.json");

    #[test]
    fn jwk_to_from_der_rsa() {
        let key: JWK = serde_json::from_str(RSA_JSON).unwrap();
        let der = simple_asn1::der_encode(&key).unwrap();
        assert_eq!(der, RSA_DER);
        let rsa_pk: RSAPublicKey = simple_asn1::der_decode(RSA_PK_DER).unwrap();
        let rsa_params = RSAParams::try_from(&rsa_pk).unwrap();
        assert_eq!(key.to_public().params, Params::RSA(rsa_params));
    }

    #[test]
    fn jwk_try_from_bytes() {
        let actual_jwk: JWK = JWK::try_from(JWK_JCS_JSON).unwrap();
        let actual_params: Params = actual_jwk.params;
        if let Params::EC(ref ec_params) = actual_params {
            assert_eq!(ec_params.curve.as_deref(), Some("P-256"));
        } else {
            panic!("actual_params is not of type Params::EC");
        }
    }

    #[test]
    fn rsa_from_str() {
        let _key: JWK = serde_json::from_str(RSA_JSON).unwrap();
    }

    #[test]
    #[cfg(feature = "rsa")]
    fn rsa_key_conversion() {
        let key: JWK = serde_json::from_str(RSA_JSON).unwrap();
        let Params::RSA(params) = &key.params else {
            panic!("not an RSA key")
        };
        let private = rsa::RsaPrivateKey::try_from(params).unwrap();
        let public = rsa::RsaPublicKey::try_from(params).unwrap();
        assert_eq!(private.to_public_key(), public);
    }

    #[test]
    fn ed25519_from_str() {
        let _jwk: JWK = serde_json::from_str(ED25519_JSON).unwrap();
    }

    #[test]
    #[cfg(feature = "ed25519")]
    fn generate_ed25519() {
        let _key = JWK::generate_ed25519().unwrap();
    }

    #[test]
    #[cfg(feature = "secp256k1")]
    fn secp256k1_generate() {
        let _jwk = JWK::generate_secp256k1();
    }

    #[test]
    #[cfg(feature = "secp256r1")]
    fn p256_generate() {
        let _jwk = JWK::generate_p256();
    }

    #[test]
    #[cfg(feature = "secp384r1")]
    fn p384_generate() {
        let _jwk = JWK::generate_p384();
    }

    #[test]
    fn jwk_thumbprint() {
        // https://tools.ietf.org/html/rfc7638#section-3.1
        let key: JWK = serde_json::from_value(serde_json::json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        }))
        .unwrap();
        let thumbprint = key.thumbprint().unwrap();
        assert_eq!(thumbprint, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");

        // https://tools.ietf.org/html/rfc8037#appendix-A.3
        let key: JWK = serde_json::from_value(serde_json::json!({
            "crv": "Ed25519",
            "kty": "OKP",
            "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }))
        .unwrap();
        let thumbprint = key.thumbprint().unwrap();
        assert_eq!(thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");

        // This EC JWK is from RFC 7518, its thumbprint is not.
        // https://datatracker.ietf.org/doc/html/rfc7518#appendix-C
        let key: JWK = serde_json::from_value(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ",
            "y": "e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck",
        }))
        .unwrap();
        let thumbprint = key.thumbprint().unwrap();
        assert_eq!(thumbprint, "Vy57XrArUrW0NbpI12tEzDHABxMwrTh6HHXRenSpnCo");

        // Reuse the octet sequence from the Ed25519 example
        let key: JWK = serde_json::from_value(serde_json::json!({
            "kty": "oct",
            "k": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        }))
        .unwrap();
        let thumbprint = key.thumbprint().unwrap();
        assert_eq!(thumbprint, "kcfv_I8tB4KY_ljAlRa1ip-y7jzbPdH0sUlCGb-1Jx8");
    }

    /// RSA public key parameters with an all-ones modulus of `bits` bits and e = 65537.
    fn rsa_params_with_modulus_bits(bits: usize) -> RSAParams {
        let mut n = vec![0xff; bits.div_ceil(8)];
        n[0] = 0xff >> ((8 - bits % 8) % 8);
        RSAParams::new_public(&[1, 0, 1], &n)
    }

    #[test]
    fn rsa_validate_key_size_bounds() {
        rsa_params_with_modulus_bits(2048)
            .validate_key_size()
            .unwrap();
        rsa_params_with_modulus_bits(RSAParams::MAX_MODULUS_BITS)
            .validate_key_size()
            .unwrap();

        // Leading zero bytes do not count towards the maximum.
        let mut padded = vec![0; 4];
        padded.extend(vec![0xff; RSAParams::MAX_MODULUS_BITS / 8]);
        RSAParams::new_public(&[1, 0, 1], &padded)
            .validate_key_size()
            .unwrap();

        for bits in [8193, 16384, 524288] {
            let params = rsa_params_with_modulus_bits(bits);
            assert!(
                matches!(params.validate_key_size(), Err(Error::InvalidKeyLength(len)) if len == bits.div_ceil(8)),
                "{bits}-bit modulus accepted"
            );
        }

        // Below the 2048-bit minimum.
        let short = RSAParams::new_public(&[1, 0, 1], &[0xff; 255]);
        assert!(matches!(
            short.validate_key_size(),
            Err(Error::InvalidKeyLength(255))
        ));

        let key: JWK = serde_json::from_str(RSA_JSON).unwrap();
        match &key.params {
            Params::RSA(params) => params.validate_key_size().unwrap(),
            _ => panic!("expected an RSA key"),
        }
    }

    #[test]
    #[cfg(feature = "rsa")]
    fn rsa_public_key_conversion_refuses_large_modulus() {
        rsa::RsaPublicKey::try_from(&rsa_params_with_modulus_bits(RSAParams::MAX_MODULUS_BITS))
            .unwrap();
        for bits in [8193, 524288] {
            assert!(matches!(
                rsa::RsaPublicKey::try_from(&rsa_params_with_modulus_bits(bits)),
                Err(Error::InvalidKeyLength(_))
            ));
        }
    }

    #[test]
    #[cfg(feature = "rsa")]
    fn rsa_private_key_conversion_refuses_large_modulus() {
        let key: JWK = serde_json::from_str(RSA_JSON).unwrap();
        let Params::RSA(ref params) = key.params else {
            panic!("expected RSA params")
        };
        rsa::RsaPrivateKey::try_from(params).unwrap();

        let mut params = rsa_params_with_modulus_bits(RSAParams::MAX_MODULUS_BITS + 1);
        params.private_exponent = Some(Base64urlUInt(vec![0xff; 1025]));
        params.first_prime_factor = Some(Base64urlUInt(vec![0xff; 513]));
        params.second_prime_factor = Some(Base64urlUInt(vec![0xff; 513]));
        assert!(matches!(
            rsa::RsaPrivateKey::try_from(&params),
            Err(Error::InvalidKeyLength(_))
        ));
    }

    #[test]
    #[cfg(feature = "ring")]
    fn ring_public_key_conversion_refuses_large_modulus() {
        use ring::signature::RsaPublicKeyComponents;
        let params = rsa_params_with_modulus_bits(RSAParams::MAX_MODULUS_BITS);
        RsaPublicKeyComponents::<&[u8]>::try_from(&params).unwrap();
        let params = rsa_params_with_modulus_bits(8193);
        assert!(matches!(
            RsaPublicKeyComponents::<&[u8]>::try_from(&params),
            Err(Error::InvalidKeyLength(_))
        ));
    }

    /// DER encoding of `depth` nested SEQUENCEs around `INTEGER 1`, built without recursion.
    fn nested_sequences(depth: usize) -> Vec<u8> {
        fn header(tag: u8, len: usize) -> Vec<u8> {
            if len < 0x80 {
                return vec![tag, len as u8];
            }
            let bytes = len.to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count();
            let mut out = vec![tag, 0x80 | (bytes.len() - skip) as u8];
            out.extend_from_slice(&bytes[skip..]);
            out
        }
        let inner = [0x02, 0x01, 0x01];
        let mut len = inner.len();
        let mut headers = Vec::with_capacity(depth);
        for _ in 0..depth {
            let h = header(0x30, len);
            len += h.len();
            headers.push(h);
        }
        let mut out = Vec::with_capacity(len);
        for h in headers.iter().rev() {
            out.extend_from_slice(h);
        }
        out.extend_from_slice(&inner);
        out
    }

    /// Runs `f` on a thread with a 256 KiB stack, to show it does not recurse per nesting level.
    fn on_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn rsa_x509_pub_parse_accepts_valid_keys() {
        let jwk = rsa_x509_pub_parse(RSA_PK_DER).unwrap();
        let key: JWK = serde_json::from_str(RSA_JSON).unwrap();
        assert_eq!(jwk.params, key.to_public().params);

        let params = rsa_params_with_modulus_bits(RSAParams::MAX_MODULUS_BITS);
        let der = simple_asn1::der_encode(&params).unwrap();
        let jwk = rsa_x509_pub_parse(&der).unwrap();
        assert_eq!(jwk.params, Params::RSA(params));
    }

    #[test]
    fn rsa_x509_pub_parse_refuses_long_input() {
        let mut der = vec![0x30, 0x82, 0x0b, 0xb4];
        der.resize(3000, 0x00);
        assert!(matches!(
            rsa_x509_pub_parse(&der),
            Err(RsaX509PubParseError::RSAPublicKeyFromASN1(
                RSAPublicKeyFromASN1Error::ASN1Decode(simple_asn1::ASN1DecodeErr::LengthTooLarge(
                    3000
                ))
            ))
        ));
    }

    #[test]
    fn rsa_x509_pub_parse_refuses_nesting_on_small_stack() {
        on_small_stack(|| {
            for depth in [3, 500, 20000] {
                let der = nested_sequences(depth);
                assert!(
                    matches!(
                        rsa_x509_pub_parse(&der),
                        Err(RsaX509PubParseError::RSAPublicKeyFromASN1(
                            RSAPublicKeyFromASN1Error::ExpectedTwoIntegers
                                | RSAPublicKeyFromASN1Error::ASN1Decode(
                                    simple_asn1::ASN1DecodeErr::LengthTooLarge(_)
                                )
                        ))
                    ),
                    "nesting depth {depth} not refused"
                );
            }
            // Within the size limit, the shape check itself refuses the nesting.
            let der = nested_sequences(500);
            assert!(der.len() <= 2048);
            assert!(matches!(
                rsa_x509_pub_parse(&der),
                Err(RsaX509PubParseError::RSAPublicKeyFromASN1(
                    RSAPublicKeyFromASN1Error::ExpectedTwoIntegers
                ))
            ));
        });
    }

    #[test]
    fn rsa_x509_pub_parse_refuses_malformed_headers() {
        const CASES: &[&[u8]] = &[
            &[],
            &[0x30],
            &[0x02, 0x01, 0x01],
            &[0x31, 0x00],
            &[0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00],
            &[0x30, 0x81],
            &[0x30, 0x82, 0x01],
            &[
                0x30, 0x89, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
            &[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x03, 0x02, 0x05, 0x01],
            &[0x30, 0x03, 0x02, 0x88, 0xff],
            &[0x30, 0x04, 0x02, 0x80, 0x00, 0x00],
            &[0x30, 0x02, 0x1f, 0x00],
            &[0x30, 0x02, 0x02, 0x01, 0x01],
            &[0x30, 0x00, 0x00],
        ];
        on_small_stack(|| {
            for der in CASES {
                assert!(rsa_x509_pub_parse(der).is_err(), "{der:02x?} accepted");
            }
            for end in 0..RSA_PK_DER.len() {
                assert!(rsa_x509_pub_parse(&RSA_PK_DER[..end]).is_err());
            }
            let mut trailing = RSA_PK_DER.to_vec();
            trailing.push(0);
            assert!(rsa_x509_pub_parse(&trailing).is_err());
        });
    }
}
