//! [BBS curves][] and [BBS+][] keypairs
//!
//! This trait exposes signature and keytype primitives based on BBS+ cryptography.
//!
//! [BBS curves]: https://datatracker.ietf.org/doc/html/draft-yonezawa-pairing-friendly-curves#section-4.2.2
//! [BBS+]: https://mattrglobal.github.io/bbs-signatures-spec/
// This shows how the generators are created with nothing up my sleeve values
// ```ignore
// const PREHASH: &'static [u8] = b"To be, or not to be- that is the question:
// Whether 'tis nobler in the mind to suffer
// The slings and arrows of outrageous fortune
// Or to take arms against a sea of troubles,
// And by opposing end them. To die- to sleep-
// No more; and by a sleep to say we end
// The heartache, and the thousand natural shocks
// That flesh is heir to. 'Tis a consummation
// Devoutly to be wish'd. To die- to sleep.
// To sleep- perchance to dream: ay, there's the rub!
// For in that sleep of death what dreams may come
// When we have shuffled off this mortal coil,
// Must give us pause. There's the respect
// That makes calamity of so long life.
// For who would bear the whips and scorns of time,
// Th' oppressor's wrong, the proud man's contumely,
// The pangs of despis'd love, the law's delay,
// The insolence of office, and the spurns
// That patient merit of th' unworthy takes,
// When he himself might his quietus make
// With a bare bodkin? Who would these fardels bear,
// To grunt and sweat under a weary life,
// But that the dread of something after death-
// The undiscover'd country, from whose bourn
// No traveller returns- puzzles the will,
// And makes us rather bear those ills we have
// Than fly to others that we know not of?
// Thus conscience does make cowards of us all,
// And thus the native hue of resolution
// Is sicklied o'er with the pale cast of thought,
// And enterprises of great pith and moment
// With this regard their currents turn awry
// And lose the name of action.- Soft you now!
// The fair Ophelia!- Nymph, in thy orisons
// Be all my sins rememb'red.";
// const DST_G1: &'static [u8] = b"BLS12381G1_XMD:BLAKE2B_SSWU_RO_BLS_SIGNATURES:1_0_0";
// const DST_G2: &'static [u8] = b"BLS12381G2_XMD:BLAKE2B_SSWU_RO_BLS_SIGNATURES:1_0_0";
//
// use pairing_plus::{
//     bls12_381::{G1, G2},
//     hash_to_field::{BaseFromRO, ExpandMsgXmd},
//     hash_to_curve::HashToCurve,
//     serdes::SerDes,
//     CurveProjective,
// };
// fn main() {
//     let g1 = <G1 as HashToCurve<ExpandMsgXmd<blake2_old::Blake2b>>>::hash_to_curve(PREHASH, DST_G1);
//     let g2 = <G2 as HashToCurve<ExpandMsgXmd<blake2_old::Blake2b>>>::hash_to_curve(PREHASH, DST_G2);
//
//     let mut g1_bytes = Vec::new();
//     let mut g2_bytes = Vec::new();
//
//     g1.serialize(&mut g1_bytes, true).unwrap();
//     g2.serialize(&mut g2_bytes, true).unwrap();
//
//     assert_eq!(g1_bytes.as_slice(), ssi::bbs::BLINDING_G1);
//     assert_eq!(g2_bytes.as_slice(), ssi::bbs::BLINDING_G2);
// }
// ```
use bbs::prelude::*;
use pairing_plus::{
    bls12_381::{Bls12, Fr, G1, G2},
    hash_to_field::BaseFromRO,
    serdes::SerDes,
    CurveProjective,
};
use rand::{rngs::OsRng, CryptoRng, RngCore};
use serde::{
    de::{SeqAccess, Visitor},
    ser::SerializeTuple,
    Deserialize, Deserializer, Serialize, Serializer,
};
use std::fmt::Formatter;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const BLINDING_G1: &[u8] = &[
    185, 201, 5, 142, 138, 68, 184, 112, 20, 249, 139, 228, 225, 129, 141, 183, 24, 248, 178, 213,
    16, 31, 200, 158, 105, 131, 98, 95, 50, 31, 20, 184, 77, 124, 246, 225, 85, 0, 73, 135, 162,
    21, 238, 66, 109, 241, 115, 201,
];
/// Minimum length, in bytes, of a key generation seed (the KeyGen input key material).
///
/// The BLS signature draft (draft-irtf-cfrg-bls-signature-05, section 2.3) requires
/// "IKM MUST be at least 32 bytes long", and the BBS draft (draft-irtf-cfrg-bbs-signatures-15,
/// section 3.4.1) sets the same minimum for `key_material`.
pub const MIN_SEED_LEN: usize = 32;

pub const BLINDING_G2: &[u8] = &[
    169, 99, 222, 42, 223, 177, 22, 60, 244, 190, 210, 77, 112, 140, 228, 116, 50, 116, 45, 32,
    128, 178, 87, 62, 190, 46, 25, 168, 105, 143, 96, 197, 65, 206, 192, 0, 252, 177, 151, 131,
    233, 190, 115, 52, 19, 86, 223, 95, 17, 145, 205, 222, 199, 196, 118, 215, 116, 43, 204, 66,
    26, 252, 93, 80, 94, 99, 55, 60, 98, 126, 160, 31, 218, 4, 240, 228, 1, 89, 210, 91, 221, 18,
    244, 90, 1, 13, 133, 128, 167, 143, 106, 125, 38, 34, 114, 243,
];

/// A Bls and BBS+ secret key
#[derive(Clone, Debug)]
pub struct BlsSecretKey(pub Fr);

impl From<SecretKey> for BlsSecretKey {
    fn from(x: SecretKey) -> Self {
        // SAFETY: These two types, bbs::keys::SecretKey and ssi::bbs::BlsSecretKey, both wrap
        // pairing_plus::bls12_381::Fr, so transmute should be okay. The bls and pairing-plus
        // crate versions should be checked to ensure this equivalence continues to hold.
        unsafe { std::mem::transmute(x) }
    }
}

impl Zeroize for BlsSecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for BlsSecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Serialize for BlsSecretKey {
    /// Serialize the secret key.
    ///
    /// This may panic if the internal `serialize` call fails.
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut ss = s.serialize_tuple(32)?;
        let mut bytes = [0u8; 32];
        self.0.serialize(&mut bytes.as_mut(), true).unwrap();
        for b in &bytes {
            ss.serialize_element(b)?;
        }
        ss.end()
    }
}

impl<'de> Deserialize<'de> for BlsSecretKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SecretKeyVisitor;

        impl<'de> Visitor<'de> for SecretKeyVisitor {
            type Value = BlsSecretKey;

            fn expecting(&self, formatter: &mut Formatter) -> std::fmt::Result {
                write!(formatter, "a byte sequence")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut arr = [0u8; 32];
                for (i, item) in arr.iter_mut().enumerate() {
                    *item = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                let mut cursor = std::io::Cursor::new(arr);
                let value = Fr::deserialize(&mut cursor, true).map_err(|_| {
                    serde::de::Error::invalid_value(serde::de::Unexpected::Bytes(&arr), &self)
                })?;
                Ok(BlsSecretKey(value))
            }
        }

        deserializer.deserialize_tuple(32, SecretKeyVisitor)
    }
}

/// Generate a blinded BLS key pair where secret key `x` and blinding factor `r` in Fr
/// and public key `W` = `G2` * `x` * `Blinding_G2` * `r`
pub fn bls_generate_blinded_g2_key() -> Result<BlsKeyPair<G2>, BlsGenerateKeyPairError> {
    bls_generate_keypair(None, Some(BLINDING_G2))
}

/// Generate a blinded BLS key pair where secret key `x` and blinding factor `r` in Fr
/// and public key `W` = `G1` * `x` * `Blinding_G1` * `r`
pub fn bls_generate_blinded_g1_key() -> Result<BlsKeyPair<G1>, BlsGenerateKeyPairError> {
    bls_generate_keypair(None, Some(BLINDING_G1))
}

/// Generate a BLS key pair where secret key `x` in Fr
/// and public key `W` = `G1` * `x`
pub fn bls_generate_g2_key() -> Result<BlsKeyPair<G2>, BlsGenerateKeyPairError> {
    bls_generate_keypair(None, None)
}

/// Generate a BLS key pair where secret key `x` in Fr
/// and public key `W` = `G1` * `x`
pub fn bls_generate_g1_key() -> Result<BlsKeyPair<G1>, BlsGenerateKeyPairError> {
    bls_generate_keypair(None, None)
}

/// A BLS public key where the public key can be either in G1 or G2
#[derive(Copy, Clone, Debug)]
pub struct BlsPublicKey<G: CurveProjective<Engine = Bls12, Scalar = Fr>>(pub G);

impl<G: CurveProjective<Engine = Bls12, Scalar = Fr>> Zeroize for BlsPublicKey<G> {
    fn zeroize(&mut self) {
        let tv = self.0;
        self.0.sub_assign(&tv);
    }
}

/// Error resulting from attempting to convert a [BlsPublicKey] or [BlsSecretKey] to a BBS+ Public Key
///
/// Returned by [BlsPublicKey::to_bbs_public_key], [BlsSecretKey::to_bbs_public_key]
#[derive(Error, Debug)]
pub enum BlsToBbsPublicKeyError {
    /// Unable to convert BLS key to BBS+ key.
    #[error("Unable to convert BLS key to BBS+ key")]
    Convert(BBSError),
}

impl BlsPublicKey<G2> {
    pub fn to_bbs_public_key(
        &self,
        message_count: usize,
    ) -> Result<PublicKey, BlsToBbsPublicKeyError> {
        let dpk = DeterministicPublicKey::from(self.0);
        dpk.to_public_key(message_count)
            .map_err(BlsToBbsPublicKeyError::Convert)
    }
}

/// A BLS keypair where the public key can be in either G1 or G2
pub struct BlsKeyPair<G: CurveProjective<Engine = Bls12, Scalar = Fr> + SerDes> {
    pub secret_key: BlsSecretKey,
    pub public_key: BlsPublicKey<G>,
    pub blinder: Option<Fr>,
}

impl<G: CurveProjective<Engine = Bls12, Scalar = Fr> + SerDes> BlsKeyPair<G> {
    /// Generates a key pair, blinded with the generator `blinder` when one is given.
    ///
    /// With `seed`, the keys are derived deterministically from it, so the seed must be secret,
    /// uniformly random and at least [`MIN_SEED_LEN`] bytes long. Without `seed`, the secret key
    /// and the blinding factor are each derived from [`MIN_SEED_LEN`] bytes of the operating
    /// system's CSPRNG.
    ///
    /// Fails with [`BlsGenerateKeyPairError::SeedTooShort`] if `seed` is shorter than
    /// [`MIN_SEED_LEN`], and with [`BlsGenerateKeyPairError::DeserializeBlinder`] if `blinder` is
    /// not a valid compressed point.
    pub fn new(
        seed: Option<&[u8]>,
        blinder: Option<&[u8]>,
    ) -> Result<Self, BlsGenerateKeyPairError> {
        bls_generate_keypair(seed, blinder)
    }
}

impl From<BlsSecretKey> for SecretKey {
    fn from(k: BlsSecretKey) -> Self {
        SecretKey::from(k.0)
    }
}

impl BlsSecretKey {
    pub fn to_bbs_public_key(
        &self,
        message_count: usize,
    ) -> Result<PublicKey, BlsToBbsPublicKeyError> {
        let mut g2 = G2::one();
        g2.mul_assign(self.0);
        let dpk = DeterministicPublicKey::from(g2);
        dpk.to_public_key(message_count)
            .map_err(BlsToBbsPublicKeyError::Convert)
    }
}

/// Error resulting from attempting to generate a BLS Keypair
///
/// Returned by [bls_generate_g1_key], [bls_generate_g2_key], [bls_generate_blinded_g1_key], [bls_generate_blinded_g2_key]
#[derive(Error, Debug)]
pub enum BlsGenerateKeyPairError {
    /// Unable to deserialize blinder.
    #[error("Unable to deserialize blinder")]
    DeserializeBlinder(#[source] std::io::Error),

    /// The seed is shorter than [`MIN_SEED_LEN`] bytes.
    #[error("Key generation seed must be at least {MIN_SEED_LEN} bytes, got {0}")]
    SeedTooShort(usize),
}

fn bls_generate_keypair<G: CurveProjective<Engine = Bls12, Scalar = Fr> + SerDes>(
    seed: Option<&[u8]>,
    blinder: Option<&[u8]>,
) -> Result<BlsKeyPair<G>, BlsGenerateKeyPairError> {
    bls_generate_keypair_with(seed, blinder, &mut OsRng)
}

/// [`bls_generate_keypair`] drawing the random seed and blinding input from `rng`.
fn bls_generate_keypair_with<G: CurveProjective<Engine = Bls12, Scalar = Fr> + SerDes>(
    seed: Option<&[u8]>,
    blinder: Option<&[u8]>,
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<BlsKeyPair<G>, BlsGenerateKeyPairError> {
    let passed_seed = seed.is_some();
    let seed = match seed {
        Some(arg) if arg.len() < MIN_SEED_LEN => {
            return Err(BlsGenerateKeyPairError::SeedTooShort(arg.len()))
        }
        Some(arg) => Zeroizing::new(arg.to_vec()),
        None => random_seed(rng),
    };

    let sk = gen_sk(seed.as_slice());
    let mut pk = G::one();
    pk.mul_assign(sk);

    let r = match blinder {
        Some(g) => {
            let mut data = Zeroizing::new(g.to_vec());
            let mut gg = g;
            if passed_seed {
                data.extend_from_slice(seed.as_slice());
            } else {
                data.extend_from_slice(random_seed(rng).as_slice());
            }
            let mut blinding_g = G::deserialize(&mut gg, true)
                .map_err(BlsGenerateKeyPairError::DeserializeBlinder)?;
            let r = gen_sk(data.as_slice());
            blinding_g.mul_assign(r);
            pk.add_assign(&blinding_g);
            Some(r)
        }
        None => None,
    };

    Ok(BlsKeyPair {
        secret_key: BlsSecretKey(sk),
        public_key: BlsPublicKey(pk),
        blinder: r,
    })
}

/// Returns [`MIN_SEED_LEN`] bytes from `rng`.
fn random_seed(rng: &mut (impl CryptoRng + RngCore)) -> Zeroizing<Vec<u8>> {
    let mut seed = Zeroizing::new(vec![0u8; MIN_SEED_LEN]);
    rng.fill_bytes(&mut seed);
    seed
}

fn gen_sk(msg: &[u8]) -> Fr {
    use sha2_old::digest::generic_array::{typenum::U48, GenericArray};
    const SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";
    // copy of `msg` with appended zero byte
    let mut msg_prime = Zeroizing::new(Vec::<u8>::with_capacity(msg.as_ref().len() + 1));
    msg_prime.extend_from_slice(msg.as_ref());
    msg_prime.extend_from_slice(&[0]);
    // `result` has enough length to hold the output from HKDF expansion
    let mut result = Zeroizing::new([0u8; 48]);
    assert!(
        hkdf::Hkdf::<sha2_old::Sha256>::new(Some(SALT), &msg_prime[..])
            .expand(&[0, 48], &mut result[..])
            .is_ok()
    );
    Fr::from_okm(GenericArray::<u8, U48>::from_slice(&result[..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn fr_bytes(x: &Fr) -> Vec<u8> {
        let mut bytes = Vec::new();
        x.serialize(&mut bytes, true).unwrap();
        bytes
    }

    /// Independently generated keys must all differ.
    #[test]
    fn generated_keys_differ() {
        let keys: HashSet<Vec<u8>> = (0..1024)
            .map(|_| fr_bytes(&bls_generate_g1_key().unwrap().secret_key.0))
            .collect();
        assert_eq!(keys.len(), 1024);

        let a = bls_generate_g2_key().unwrap();
        let b = bls_generate_g2_key().unwrap();
        assert_ne!(fr_bytes(&a.secret_key.0), fr_bytes(&b.secret_key.0));
    }

    #[test]
    fn generated_blinders_differ() {
        let blinders: HashSet<Vec<u8>> = (0..1024)
            .map(|_| fr_bytes(&bls_generate_blinded_g1_key().unwrap().blinder.unwrap()))
            .collect();
        assert_eq!(blinders.len(), 1024);
    }

    /// Records the length of every request and fills with 0, 1, 2, ...
    #[derive(Default)]
    struct RecordingRng {
        requests: Vec<usize>,
        next: u8,
    }

    impl RngCore for RecordingRng {
        fn next_u32(&mut self) -> u32 {
            unimplemented!("key generation only uses fill_bytes")
        }

        fn next_u64(&mut self) -> u64 {
            unimplemented!("key generation only uses fill_bytes")
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.requests.push(dest.len());
            for b in dest {
                *b = self.next;
                self.next = self.next.wrapping_add(1);
            }
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for RecordingRng {}

    #[test]
    fn random_draws_are_min_seed_len() {
        let mut rng = RecordingRng::default();
        let kp = bls_generate_keypair_with::<G2>(None, None, &mut rng).unwrap();
        assert_eq!(rng.requests, [MIN_SEED_LEN]);
        // The draw is the seed: bytes 0..32 give the known-answer key.
        assert_eq!(hex(&kp.secret_key.0), KAT_SK);

        let mut rng = RecordingRng::default();
        bls_generate_keypair_with::<G2>(None, Some(BLINDING_G2), &mut rng).unwrap();
        assert_eq!(rng.requests, [MIN_SEED_LEN, MIN_SEED_LEN]);

        let mut rng = RecordingRng::default();
        let seed = [7u8; MIN_SEED_LEN];
        bls_generate_keypair_with::<G2>(Some(&seed), Some(BLINDING_G2), &mut rng).unwrap();
        assert!(rng.requests.is_empty());
    }

    #[test]
    fn short_seed_is_refused() {
        for len in [0, 2, MIN_SEED_LEN - 1] {
            let seed = vec![7u8; len];
            assert!(matches!(
                BlsKeyPair::<G2>::new(Some(&seed), None),
                Err(BlsGenerateKeyPairError::SeedTooShort(l)) if l == len
            ));
            assert!(matches!(
                BlsKeyPair::<G2>::new(Some(&seed), Some(BLINDING_G2)),
                Err(BlsGenerateKeyPairError::SeedTooShort(l)) if l == len
            ));
        }
    }

    /// Keys derived from the seed 0x00, 0x01, ..., 0x1f by ssi-crypto 0.2.1.
    const KAT_SK: &str = "4a18022aa9097511134fcf6c024da289058c76d14de712ba264e50e306b6d6e3";
    const KAT_BLINDER: &str = "45e827c26e56bd00cf4cddc1a6f535bac491ce5eea201dd02d9fb7a9bd4d94fe";
    const KAT_BLINDED_G2_PK: &str = "884fbd7f19e39129c97191a128ff0aa86bce729cf21f4bb42ad2e42a2ebf4ce85f545b0d3538d90b1707174948145b55045ec5c7c5f03151f3131b0a416a8661d460be45957650b72c4688762d3be1a0fa03a459c6486abdcbe8b6f1ed0876f1";
    const KAT_G1_PK: &str = "8f336467f057b373bb3c43815a10ec131119d1bf50c14fa3f9ad86c0ec074f920f936a5315a8365a37fee0afa34c32c6";

    fn hex(x: &impl SerDes) -> String {
        let mut bytes = Vec::new();
        x.serialize(&mut bytes, true).unwrap();
        hex::encode(bytes)
    }

    #[test]
    fn seeded_keys_match_known_answers() {
        let seed: Vec<u8> = (0u8..32).collect();
        let kp = BlsKeyPair::<G2>::new(Some(&seed), Some(BLINDING_G2)).unwrap();
        assert_eq!(hex(&kp.secret_key.0), KAT_SK);
        assert_eq!(hex(&kp.blinder.unwrap()), KAT_BLINDER);
        assert_eq!(hex(&kp.public_key.0), KAT_BLINDED_G2_PK);

        let kp = BlsKeyPair::<G1>::new(Some(&seed), None).unwrap();
        assert_eq!(hex(&kp.secret_key.0), KAT_SK);
        assert_eq!(hex(&kp.public_key.0), KAT_G1_PK);
    }
}
