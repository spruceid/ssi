#![cfg_attr(docsrs, feature(doc_auto_cfg))]

#[cfg(feature = "ed25519")]
pub use ed25519_dalek as ed25519;
#[cfg(feature = "secp256k1")]
pub use k256;
#[cfg(feature = "secp256r1")]
pub use p256;
#[cfg(feature = "secp384r1")]
pub use p384;
pub use rand;

pub mod algorithm;
pub mod hashes;
pub mod key;
mod signature;
pub mod signatures;
mod verification;

pub use algorithm::{Algorithm, AlgorithmError, AlgorithmInstance, UnsupportedAlgorithm};
pub use key::{PublicKey, SecretKey};
pub use signature::*;
pub use verification::*;

/// Maximum length, in bytes, of a base58 string decoded from untrusted input.
///
/// Base58 decoding takes time quadratic in the input length, so the ssi crates refuse longer
/// input before decoding it. For multibase strings the limit includes the base prefix character.
/// The base58 alphabet is ASCII, so for valid input bytes and characters are the same.
///
/// The largest legitimate inputs are far below this limit: a did:key for an 8192-bit RSA key is
/// about 1,460 characters, Ed25519 and ECDSA signatures and keys are under 150.
pub const MAX_BASE58_INPUT_LEN: usize = 4096;
