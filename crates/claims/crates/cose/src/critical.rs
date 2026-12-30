//! Processing of the `crit` (critical) header parameter.
//!
//! See: <https://www.rfc-editor.org/rfc/rfc9052#section-3.1>
use coset::{iana, iana::EnumI64, Header, Label, RegisteredLabel};

use crate::UnsignedCoseSign1;

/// Header labels this crate processes when verifying a `COSE_Sign1` object.
///
/// Verification accepts these in `crit`: `alg` (1), which selects the
/// signature algorithm, and `kid` (4), which selects the key.
///
/// Content type (3) and `typ` (16) are not in this list: this crate does not
/// check them, so a payload type that does lists them in
/// [`ValidateCoseHeader::critical_header_extensions`](crate::ValidateCoseHeader::critical_header_extensions).
pub const UNDERSTOOD_CRITICAL_LABELS: [Label; 2] = [
    Label::Int(iana::HeaderParameter::Alg as i64),
    Label::Int(iana::HeaderParameter::Kid as i64),
];

/// Invalid `crit` header parameter.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum CriticalHeaderError {
    /// `crit` is in the unprotected header.
    ///
    /// RFC 9052 §3.1 requires it in the protected header.
    #[error("`crit` is in the unprotected header")]
    Unprotected,

    /// `crit` lists the same label more than once.
    #[error("`crit` lists {} more than once", DisplayLabel(.0))]
    Duplicate(Label),

    /// `crit` lists a label the verifier was not told it understands.
    #[error("`crit` lists {}, a header parameter this verifier does not understand", DisplayLabel(.0))]
    Unknown(Label),

    /// `crit` lists a label that is not in the protected header.
    #[error("`crit` lists {}, which is missing from the protected header", DisplayLabel(.0))]
    Missing(Label),
}

struct DisplayLabel<'a>(&'a Label);

impl std::fmt::Display for DisplayLabel<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Label::Int(i) => write!(f, "label {i}"),
            Label::Text(t) => write!(f, "label {t:?}"),
        }
    }
}

fn to_label(label: &RegisteredLabel<iana::HeaderParameter>) -> Label {
    match label {
        RegisteredLabel::Assigned(p) => Label::Int(p.to_i64()),
        RegisteredLabel::Text(t) => Label::Text(t.clone()),
    }
}

/// Checks whether `header` contains the parameter with the given label.
///
/// A `kid`, `iv`, `partial_iv` or counter signature with an empty value
/// counts as absent. [`coset`] refuses those empty values when decoding, so
/// for a decoded object this matches the encoded header.
fn has_label(header: &Header, label: &Label) -> bool {
    use iana::HeaderParameter as P;
    match label {
        Label::Int(i) if *i == P::Alg as i64 => header.alg.is_some(),
        Label::Int(i) if *i == P::Crit as i64 => !header.crit.is_empty(),
        Label::Int(i) if *i == P::ContentType as i64 => header.content_type.is_some(),
        Label::Int(i) if *i == P::Kid as i64 => !header.key_id.is_empty(),
        Label::Int(i) if *i == P::Iv as i64 => !header.iv.is_empty(),
        Label::Int(i) if *i == P::PartialIv as i64 => !header.partial_iv.is_empty(),
        Label::Int(i) if *i == P::CounterSignature as i64 => !header.counter_signatures.is_empty(),
        _ => header.rest.iter().any(|(l, _)| l == label),
    }
}

impl<T> UnsignedCoseSign1<T> {
    /// Checks the `crit` header parameter against RFC 9052 §3.1.
    ///
    /// `extensions` lists the header labels the caller understands and
    /// processes, in addition to [`UNDERSTOOD_CRITICAL_LABELS`]. An object
    /// without `crit` passes.
    ///
    /// Fails if `crit` is in the unprotected header, lists a label more than
    /// once, lists a label that is not understood, or lists a label the
    /// protected header does not contain.
    ///
    /// Two `crit` rules are left to the decoder, [`coset`]:
    /// - an empty `crit` array fails to decode (RFC 9052 §3.1), so it never
    ///   reaches this check. [`Header`] stores an absent and an empty `crit`
    ///   the same way, so an object built in memory cannot hold one either;
    /// - `crit` can only hold text labels and the integer labels of
    ///   [`iana::HeaderParameter`]. Any other integer label, including `typ`
    ///   (16) and private-use labels, fails to decode, so listing such a
    ///   label in `extensions` has no effect.
    pub fn check_critical(&self, extensions: &[Label]) -> Result<(), CriticalHeaderError> {
        if !self.unprotected.crit.is_empty() {
            return Err(CriticalHeaderError::Unprotected);
        }

        let protected = &self.protected.header;
        for (i, label) in protected.crit.iter().enumerate() {
            if protected.crit[..i].contains(label) {
                return Err(CriticalHeaderError::Duplicate(to_label(label)));
            }

            let label = to_label(label);
            if !UNDERSTOOD_CRITICAL_LABELS.contains(&label) && !extensions.contains(&label) {
                return Err(CriticalHeaderError::Unknown(label));
            }

            if !has_label(protected, &label) {
                return Err(CriticalHeaderError::Missing(label));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CborValue, CoseSignatureBytes, DecodedCoseSign1, PayloadBytes, ValidateCoseHeader,
    };
    use coset::ProtectedHeader;
    use ssi_claims_core::{ClaimsValidity, ValidateClaims};

    fn text(t: &str) -> RegisteredLabel<iana::HeaderParameter> {
        RegisteredLabel::Text(t.to_owned())
    }

    fn unsigned(protected: Header, unprotected: Header) -> UnsignedCoseSign1<()> {
        UnsignedCoseSign1 {
            protected: ProtectedHeader {
                original_data: None,
                header: protected,
            },
            unprotected,
            payload: PayloadBytes::from_bytes(b"PAYLOAD".to_vec()),
        }
    }

    fn protected_with(
        crit: Vec<RegisteredLabel<iana::HeaderParameter>>,
        rest: Vec<(Label, CborValue)>,
    ) -> Header {
        Header {
            alg: Some(coset::Algorithm::Assigned(iana::Algorithm::ES256)),
            crit,
            rest,
            ..Default::default()
        }
    }

    fn unknown_param() -> (Label, CborValue) {
        (
            Label::Text("urn:example:unknown".to_owned()),
            CborValue::Bool(true),
        )
    }

    #[test]
    fn refuses_unknown_label() {
        let cose = unsigned(
            protected_with(vec![text("urn:example:unknown")], vec![unknown_param()]),
            Header::default(),
        );
        assert_eq!(
            cose.check_critical(&[]),
            Err(CriticalHeaderError::Unknown(Label::Text(
                "urn:example:unknown".to_owned()
            )))
        );
    }

    #[test]
    fn refuses_registered_labels_not_processed() {
        let cose = unsigned(
            protected_with(
                vec![RegisteredLabel::Assigned(
                    iana::HeaderParameter::CounterSignature,
                )],
                vec![],
            ),
            Header::default(),
        );
        assert!(matches!(
            cose.check_critical(&[]),
            Err(CriticalHeaderError::Unknown(Label::Int(7)))
        ));
    }

    #[test]
    fn refuses_crit_in_unprotected_header() {
        let cose = unsigned(
            protected_with(vec![], vec![]),
            Header {
                crit: vec![RegisteredLabel::Assigned(iana::HeaderParameter::Alg)],
                ..Default::default()
            },
        );
        assert_eq!(
            cose.check_critical(&[]),
            Err(CriticalHeaderError::Unprotected)
        );
    }

    #[test]
    fn refuses_labels_missing_from_protected_header() {
        let ext = Label::Text("urn:example:ext".to_owned());
        let cose = unsigned(
            protected_with(vec![text("urn:example:ext")], vec![]),
            Header {
                rest: vec![(ext.clone(), CborValue::Bool(true))],
                ..Default::default()
            },
        );
        assert_eq!(
            cose.check_critical(std::slice::from_ref(&ext)),
            Err(CriticalHeaderError::Missing(ext))
        );
    }

    #[test]
    fn refuses_duplicates() {
        let alg = || RegisteredLabel::Assigned(iana::HeaderParameter::Alg);
        let cose = unsigned(
            protected_with(vec![alg(), alg()], vec![]),
            Header::default(),
        );
        assert!(matches!(
            cose.check_critical(&[]),
            Err(CriticalHeaderError::Duplicate(Label::Int(1)))
        ));
    }

    #[test]
    fn refuses_content_type_unless_payload_processes_it() {
        let content_type = RegisteredLabel::Assigned(iana::HeaderParameter::ContentType);
        let cose = unsigned(
            Header {
                content_type: Some(coset::ContentType::Text("application/vc".to_owned())),
                ..protected_with(vec![content_type], vec![])
            },
            Header::default(),
        );
        assert_eq!(
            cose.check_critical(&[]),
            Err(CriticalHeaderError::Unknown(Label::Int(3)))
        );
        cose.check_critical(&[Label::Int(3)]).unwrap();
    }

    /// Encodes a header map as CBOR.
    fn encode_map(entries: Vec<(CborValue, CborValue)>) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(&CborValue::Map(entries), &mut bytes).unwrap();
        bytes
    }

    /// Decodes an untagged `COSE_Sign1` object with the given encoded
    /// protected header and unprotected header map.
    fn decode_sign1(
        protected: Vec<u8>,
        unprotected: Vec<(CborValue, CborValue)>,
    ) -> Result<DecodedCoseSign1, coset::CoseError> {
        let mut bytes = Vec::new();
        ciborium::into_writer(
            &CborValue::Array(vec![
                CborValue::Bytes(protected),
                CborValue::Map(unprotected),
                CborValue::Bytes(b"PAYLOAD".to_vec()),
                CborValue::Bytes(vec![0; 64]),
            ]),
            &mut bytes,
        )
        .unwrap();
        crate::CoseSign1Bytes::new(&bytes).decode(false)
    }

    fn int(i: i64) -> CborValue {
        CborValue::Integer(i.into())
    }

    #[test]
    fn empty_listed_parameter_does_not_decode() {
        for label in [4, 5, 6] {
            let protected = encode_map(vec![
                (int(1), int(-7)),
                (int(2), CborValue::Array(vec![int(label)])),
                (int(label), CborValue::Bytes(Vec::new())),
            ]);
            assert!(decode_sign1(protected, vec![]).is_err(), "label {label}");
        }

        // A listed `kid` with a value is accepted.
        let protected = encode_map(vec![
            (int(1), int(-7)),
            (int(2), CborValue::Array(vec![int(4)])),
            (int(4), CborValue::Bytes(b"key".to_vec())),
        ]);
        let decoded = decode_sign1(protected, vec![]).unwrap();
        decoded.signing_bytes.check_critical(&[]).unwrap();
    }

    #[test]
    fn empty_crit_does_not_decode() {
        let empty = || (int(2), CborValue::Array(vec![]));
        let protected = encode_map(vec![(int(1), int(-7)), empty()]);
        assert!(decode_sign1(protected, vec![]).is_err());

        let protected = encode_map(vec![(int(1), int(-7))]);
        assert!(decode_sign1(protected, vec![empty()]).is_err());
    }

    #[test]
    fn unregistered_integer_crit_label_does_not_decode() {
        for label in [16, -65536, -70000] {
            let protected = encode_map(vec![
                (int(1), int(-7)),
                (int(2), CborValue::Array(vec![int(label)])),
                (int(label), CborValue::Bool(true)),
            ]);
            assert!(decode_sign1(protected, vec![]).is_err(), "label {label}");
        }
    }

    #[test]
    fn accepts_understood_and_registered_labels() {
        let cose = unsigned(
            protected_with(
                vec![RegisteredLabel::Assigned(iana::HeaderParameter::Alg)],
                vec![],
            ),
            Header::default(),
        );
        cose.check_critical(&[]).unwrap();

        let ext = Label::Text("urn:example:unknown".to_owned());
        let cose = unsigned(
            protected_with(vec![text("urn:example:unknown")], vec![unknown_param()]),
            Header::default(),
        );
        cose.check_critical(&[ext]).unwrap();
    }

    /// Signs and encodes a tagged `COSE_Sign1` object, then decodes and
    /// verifies it.
    #[cfg(feature = "secp256r1")]
    async fn sign_and_verify(
        protected_crit: Vec<RegisteredLabel<iana::HeaderParameter>>,
        protected_rest: Vec<(Label, CborValue)>,
        unprotected: Header,
    ) -> ssi_claims_core::Verification {
        use crate::{key::CoseKeyGenerate, CoseSign1Bytes, CoseSigner};
        use coset::{CoseKey, TaggedCborSerializable};

        let key = CoseKey::generate_p256();
        let info = key.fetch_info().await.unwrap();
        let mut sign1 = coset::CoseSign1 {
            protected: ProtectedHeader {
                original_data: None,
                header: Header {
                    alg: info.algorithm,
                    key_id: info.key_id,
                    crit: protected_crit,
                    rest: protected_rest,
                    ..Default::default()
                },
            },
            unprotected,
            payload: Some(b"PAYLOAD".to_vec()),
            signature: Vec::new(),
        };
        sign1.signature = key.sign_bytes(&sign1.tbs_data(&[])).await.unwrap();
        let bytes = sign1.to_tagged_vec().unwrap();

        let decoded: DecodedCoseSign1 = CoseSign1Bytes::new(&bytes).decode(true).unwrap();
        let params = ssi_claims_core::VerificationParameters::from_resolver(&key);
        decoded.verify(&params).await.unwrap()
    }

    #[cfg(feature = "secp256r1")]
    #[async_std::test]
    async fn verification_checks_crit() {
        use ssi_claims_core::Invalid;

        let result = sign_and_verify(
            vec![text("urn:example:unknown")],
            vec![unknown_param()],
            Header::default(),
        )
        .await;
        assert!(matches!(result, Err(Invalid::Claims(_))), "{result:?}");

        let result = sign_and_verify(
            vec![],
            vec![],
            Header {
                crit: vec![text("urn:example:unknown")],
                rest: vec![unknown_param()],
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(result, Err(Invalid::Claims(_))), "{result:?}");

        let result = sign_and_verify(
            vec![RegisteredLabel::Assigned(iana::HeaderParameter::Alg)],
            vec![],
            Header::default(),
        )
        .await;
        assert_eq!(result, Ok(()));
    }

    /// Payload type that processes the `urn:example:unknown` header itself.
    struct WithExtension;

    impl<P> ValidateCoseHeader<P> for WithExtension {
        fn critical_header_extensions(&self, _params: &P) -> Vec<Label> {
            vec![Label::Text("urn:example:unknown".to_owned())]
        }
    }

    impl<P> ValidateClaims<P, CoseSignatureBytes> for WithExtension {}

    #[test]
    fn claims_validation_uses_payload_extensions() {
        let cose = unsigned(
            protected_with(vec![text("urn:example:unknown")], vec![unknown_param()]),
            Header::default(),
        );
        let signature = CoseSignatureBytes(Vec::new());

        let refused: ClaimsValidity = cose.validate_claims(&(), &signature);
        assert!(refused.is_err());

        let decoded = DecodedCoseSign1 {
            signing_bytes: cose,
            signature,
        }
        .map(|_, _| WithExtension);
        decoded
            .signing_bytes
            .validate_claims(&(), &decoded.signature)
            .unwrap();
    }
}
