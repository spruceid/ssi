use iref::UriBuf;
use linked_data::{LinkedData, LinkedDataGraph};
use rdf_types::{Interpretation, Vocabulary};
use ssi_claims_core::{MessageSignatureError, ProofValidationError, SignatureError};
use ssi_crypto::algorithm::AnyESKeccakK;
use ssi_verification_methods::MessageSigner;

/// Common signature format for EIP-712-based cryptographic suites.
///
/// See: <https://eips.ethereum.org/EIPS/eip-712>
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Eip712Signature {
    /// Hex encoded output of the EIP712 signature function according to
    /// [EIP712](https://eips.ethereum.org/EIPS/eip-712).
    pub proof_value: String,
}

impl Eip712Signature {
    /// Encodes a 65-byte signature whose last byte is the recovery ID.
    ///
    /// # Panics
    ///
    /// Panics if `signature_bytes` is shorter than 65 bytes or, with overflow
    /// checks enabled, if its recovery ID is greater than 228. [`Self::sign`]
    /// checks both and returns an error instead.
    pub fn from_bytes(mut signature_bytes: Vec<u8>) -> Self {
        signature_bytes[64] += 27;
        Self {
            proof_value: format!("0x{}", hex::encode(signature_bytes)),
        }
    }

    /// Decodes a `0x`-prefixed hexadecimal signature of exactly 65 bytes whose
    /// recovery ID (last byte) is at least 27.
    pub fn decode(&self) -> Result<Vec<u8>, ProofValidationError> {
        let hex = self
            .proof_value
            .strip_prefix("0x")
            .ok_or(ProofValidationError::InvalidSignature)?;
        let mut bytes = hex::decode(hex).map_err(|_| ProofValidationError::InvalidSignature)?;
        if bytes.len() != 65 {
            return Err(ProofValidationError::InvalidSignature);
        }

        bytes[64] = bytes[64]
            .checked_sub(27)
            .ok_or(ProofValidationError::InvalidSignature)?;
        Ok(bytes)
    }

    pub async fn sign<S: MessageSigner<AnyESKeccakK>>(
        bytes: &[u8],
        signer: S,
        algorithm: AnyESKeccakK,
    ) -> Result<Self, SignatureError> {
        let signature = signer.sign(algorithm, bytes).await?;
        if signature.len() != 65 || signature[64] > u8::MAX - 27 {
            return Err(MessageSignatureError::InvalidResponse.into());
        }

        Ok(Eip712Signature::from_bytes(signature))
    }
}

impl AsRef<str> for Eip712Signature {
    fn as_ref(&self) -> &str {
        &self.proof_value
    }
}

impl ssi_data_integrity_core::signing::AlterSignature for Eip712Signature {
    fn alter(&mut self) {
        self.proof_value.push_str("ff")
    }
}

/// Meta-information about the signature generation process.
///
/// See: <https://w3c-ccg.github.io/ethereum-eip712-signature-2021-spec/#ethereum-eip712-signature-2021>
#[derive(
    Debug,
    serde::Serialize,
    serde::Deserialize,
    Clone,
    linked_data::Serialize,
    linked_data::Deserialize,
)]
#[ld(prefix("eip712" = "https://w3c-ccg.github.io/ethereum-eip712-signature-2021-spec/#"))]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub struct Eip712Metadata {
    /// URI to an object containing the JSON schema describing the message to
    /// be signed.
    ///
    // Allow messageSchema for backwards-compatibility since
    // changed in https://github.com/w3c-ccg/ethereum-eip712-signature-2021-spec/pull/32
    #[ld("eip712:message-schema")]
    #[serde(rename = "types", alias = "messageSchema")]
    pub types_or_uri: TypesOrURI,

    /// Value of the `primaryType` property of the `TypedData` object.
    #[ld("eip712:primary-type")]
    pub primary_type: ssi_eip712::StructName,

    /// Value of the `domain` property of the `TypedData` object.
    #[ld("eip712:domain")]
    pub domain: ssi_eip712::Value,
}

/// Object containing EIP-712 types, or a URI for such.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum TypesOrURI {
    URI(UriBuf),
    Object(ssi_eip712::Types),
}

linked_data::json_literal!(TypesOrURI);

impl<V: Vocabulary, I: Interpretation> LinkedDataGraph<I, V> for TypesOrURI {
    fn visit_graph<S>(&self, mut visitor: S) -> Result<S::Ok, S::Error>
    where
        S: linked_data::GraphVisitor<I, V>,
    {
        visitor.subject(self)?;
        visitor.end()
    }
}

impl<V: Vocabulary, I: Interpretation> LinkedData<I, V> for TypesOrURI {
    fn visit<S>(&self, mut visitor: S) -> Result<S::Ok, S::Error>
    where
        S: linked_data::Visitor<I, V>,
    {
        visitor.default_graph(self)?;
        visitor.end()
    }
}

#[cfg(test)]
mod tests {
    use super::Eip712Signature;
    use ssi_claims_core::MessageSignatureError;
    use ssi_crypto::algorithm::AnyESKeccakK;
    use ssi_verification_methods::MessageSigner;

    /// Signer that returns a fixed byte string, standing in for a remote or
    /// wallet signer.
    struct FixedSigner(Vec<u8>);

    impl MessageSigner<AnyESKeccakK> for FixedSigner {
        async fn sign(
            self,
            _algorithm: AnyESKeccakK,
            _message: &[u8],
        ) -> Result<Vec<u8>, MessageSignatureError> {
            Ok(self.0)
        }
    }

    fn signature(proof_value: &str) -> Eip712Signature {
        Eip712Signature {
            proof_value: proof_value.to_owned(),
        }
    }

    fn hex_signature(rec_id: u8) -> String {
        format!("0x{}{}", "00".repeat(64), hex::encode([rec_id]))
    }

    #[test]
    fn decodes_signature() {
        let bytes = signature(&hex_signature(28)).decode().unwrap();
        assert_eq!(bytes.len(), 65);
        assert_eq!(bytes[64], 1);
    }

    #[test]
    fn rejects_non_ascii_proof_value() {
        assert!(signature("aé00").decode().is_err());
        assert!(signature("0é00").decode().is_err());
    }

    #[test]
    fn rejects_short_proof_value() {
        assert!(signature("0x0000").decode().is_err());
        assert!(signature("0x").decode().is_err());
    }

    #[test]
    fn rejects_long_proof_value() {
        let proof_value = format!("{}00", hex_signature(27));
        assert!(signature(&proof_value).decode().is_err());
    }

    #[test]
    fn rejects_recovery_id_below_27() {
        assert!(signature(&hex_signature(0)).decode().is_err());
        assert!(signature(&hex_signature(26)).decode().is_err());
    }

    #[async_std::test]
    async fn sign_rejects_malformed_signer_output() {
        let sign = |signature: Vec<u8>| {
            Eip712Signature::sign(b"message", FixedSigner(signature), AnyESKeccakK::ESKeccakKR)
        };
        assert!(sign(vec![0u8; 64]).await.is_err());
        assert!(sign(vec![0u8; 66]).await.is_err());
        let mut signature = vec![0u8; 65];
        signature[64] = 255;
        assert!(sign(signature).await.is_err());
        assert!(sign(vec![0u8; 65]).await.is_ok());
    }

    #[test]
    fn round_trips_signature() {
        let mut bytes = vec![0u8; 65];
        bytes[64] = 1;
        let encoded = Eip712Signature::from_bytes(bytes.clone());
        assert_eq!(encoded.decode().unwrap(), bytes);
    }
}
