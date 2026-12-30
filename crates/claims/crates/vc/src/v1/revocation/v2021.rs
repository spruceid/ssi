//! Status List 2021.
//!
//! See: <https://www.w3.org/community/reports/credentials/CG-FINAL-vc-status-list-2021-20230102/>
use bitvec::prelude::Msb0;
use bitvec::vec::BitVec;
use iref::UriBuf;
use serde::{Deserialize, Serialize};
use ssi_claims_core::VerificationParameters;
use ssi_data_integrity::AnyDataIntegrity;
use ssi_json_ld::STATUS_LIST_2021_V1_CONTEXT;
use ssi_verification_methods::{AnyMethod, VerificationMethodResolver};
use static_iref::iri;
use std::collections::BTreeMap;

use crate::{
    syntax::RequiredType,
    v1::{
        revocation::{load_resource, Reason},
        RequiredContext, SpecializedJsonCredential,
    },
};

use super::{
    CredentialStatus, EncodedList, List, NewEncodedListError, RevocationListIndex, SetStatusError,
    StatusCheck, StatusCheckError, MIN_BITSTRING_LENGTH,
};

pub struct StatusList2021Context;

impl RequiredContext for StatusList2021Context {
    const CONTEXT_IRI: &'static iref::Iri = iri!("https://w3id.org/vc/status-list/2021/v1");
}

/// Revocation List 2021 Status object, for use in a Verifiable Credential's credentialStatus
/// property.
/// <https://w3c-ccg.github.io/vc-status-list-2021/#statuslist2021entry>
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StatusList2021Entry {
    /// URL for status information of the verifiable credential - but not the URL of the status
    /// list.
    pub id: UriBuf,

    /// Status purpose
    ///
    /// Defined in <https://w3c-ccg.github.io/vc-status-list-2021/#statuslist2021entry>
    /// and <https://w3c-ccg.github.io/vc-status-list-2021/#statuslist2021credential>
    ///
    /// It is allowed to be an arbitrary string, although specific values "revocation" and
    /// "suspension" are defined.
    pub status_purpose: String,

    /// Index of this credential's status in the status list credential
    pub status_list_index: RevocationListIndex,

    /// URL to a [StatusList2021Credential]
    pub status_list_credential: UriBuf,
}

/// [Credential subject](https://www.w3.org/TR/vc-data-model/#credential-subject) of a [StatusList2021Credential]
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "type")]
pub enum StatusList2021Subject {
    StatusList2021(StatusList2021),
}

pub struct StatusList2021CredentialType;

impl RequiredType for StatusList2021CredentialType {
    const REQUIRED_TYPE: &'static str = "StatusList2021Credential";
}

/// Verifiable Credential of type RevocationList2020Credential.
///
/// <https://w3c-ccg.github.io/vc-status-rl-2020/#revocationlist2020credential>
pub type StatusList2021Credential = SpecializedJsonCredential<
    StatusList2021Subject,
    StatusList2021Context,
    StatusList2021CredentialType,
>;

/// Credential subject of type StatusList2021, expected to be used in a Verifiable Credential of type [StatusList2021Credential](https://w3c-ccg.github.io/vc-status-list-2021/#statuslist2021credential)
///
/// # Bit order
///
/// The Status List 2021 report does not say how a status index maps to a bit
/// within the decoded bytes. `ssi` uses the order defined by its
/// successor, [Bitstring Status List v1.0][bsl] (§2.2): index 0 is the
/// left-most bit of the bitstring, i.e. the most significant bit of the first
/// byte. Index 0 is `0x80` of byte 0, index 7 is `0x01` of byte 0, index 8 is
/// `0x80` of byte 1. The library the specification editors publish for status
/// lists (`@digitalbazaar/bitstring`) uses the same order by default, so `ssi`
/// reads and writes lists the same way as implementations built on it.
///
/// # Lists in the opposite order
///
/// Lists created with `ssi-vc` 0.9.2 or earlier are least significant bit first
/// and must be converted before this type reads or updates them: decode the
/// list, apply [`u8::reverse_bits`] to every byte, encode and sign it again.
/// Nothing in the credential tells the two orders apart, so an unconverted list
/// yields the status of another index, and [`StatusList2021::set_status`] on it
/// mixes both orders.
///
/// [bsl]: https://www.w3.org/TR/vc-bitstring-status-list/
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct StatusList2021 {
    pub encoded_list: EncodedList,

    #[serde(flatten)]
    pub more_properties: BTreeMap<String, json_syntax::Value>,
}

/// Error resulting from attempting to construct a [new StatusList2021](StatusList2021::new)
#[derive(Debug, thiserror::Error)]
pub enum NewStatusListError {
    #[error("Unable to encode list")]
    EncodedList(#[source] NewEncodedListError),
}

impl StatusList2021 {
    /// Construct a new empty [StatusList2021]
    pub fn new(len: usize) -> Result<Self, NewStatusListError> {
        Ok(StatusList2021 {
            encoded_list: EncodedList::new(len).map_err(NewStatusListError::EncodedList)?,
            more_properties: BTreeMap::new(),
        })
    }

    /// Set the revocation status for a given index in the list.
    ///
    /// Index 0 is the most significant bit of the first byte of the decoded
    /// list (see the [bit order](StatusList2021#bit-order)). A list in the
    /// opposite order must be [converted](StatusList2021#lists-in-the-opposite-order)
    /// first.
    ///
    /// Fails if the encoded list cannot be decoded or re-encoded, if it holds
    /// fewer than [`MIN_BITSTRING_LENGTH`] bits, or if `index` is outside the
    /// list. On error the list is left unchanged.
    // TODO: dedupe with RevocationList2020::set_status
    pub fn set_status(&mut self, index: usize, revoked: bool) -> Result<(), SetStatusError> {
        let mut list = List::try_from(&self.encoded_list)?;
        let bitstring_len = list.0.len() * 8;
        let mut bitstring = BitVec::<Msb0, u8>::try_from_vec(list.0)
            .map_err(|_| SetStatusError::ListTooLarge(bitstring_len))?;

        if bitstring_len < MIN_BITSTRING_LENGTH {
            return Err(SetStatusError::ListTooSmall(
                bitstring_len,
                MIN_BITSTRING_LENGTH,
            ));
        }

        if let Some(mut bitref) = bitstring.get_mut(index) {
            *bitref = revoked;
        } else {
            return Err(SetStatusError::OutOfBounds(index, bitstring_len));
        }

        list.0 = bitstring.into_vec();
        self.encoded_list = EncodedList::try_from(&list)?;
        Ok(())
    }
}

impl CredentialStatus for StatusList2021Entry {
    /// Validate a credential's revocation status according to
    /// [Status List 2021][1].
    ///
    /// The status bit is read most significant bit first (see the
    /// [bit order](StatusList2021#bit-order)).
    ///
    /// [1]: https://w3c-ccg.github.io/vc-status-list-2021/#validate-algorithm
    async fn check(
        &self,
        credential: &AnyDataIntegrity<SpecializedJsonCredential>,
        resolver: &impl VerificationMethodResolver<Method = AnyMethod>,
    ) -> Result<StatusCheck, StatusCheckError> {
        // Check context.
        if !credential.context.contains_iri(STATUS_LIST_2021_V1_CONTEXT) {
            // TODO: support JSON-LD credentials defining the terms elsewhere.
            return Ok(StatusCheck::Invalid(Reason::MissingRequiredLdContext(
                STATUS_LIST_2021_V1_CONTEXT.to_owned(),
            )));
        }

        if self.id == self.status_list_credential {
            return Ok(StatusCheck::Invalid(Reason::StatusIdMatchesCredentialId(
                self.id.clone(),
            )));
        }

        // Check the status list URL before attempting to load it.
        // Status List 2021 does not specify an expected URL scheme (URI scheme), but
        // examples and test vectors use https.
        if self.status_list_credential.scheme().as_str() != "https" {
            return Ok(StatusCheck::Invalid(Reason::UnsupportedUriScheme(
                self.status_list_credential.scheme().to_owned(),
            )));
        }

        let credential_data = load_resource(&self.status_list_credential).await?;
        let status_list_credential =
            serde_json::from_slice::<AnyDataIntegrity<StatusList2021Credential>>(&credential_data)?;

        if credential.issuer.id() != status_list_credential.issuer.id() {
            return Ok(StatusCheck::Invalid(Reason::IssuerMismatch(
                credential.issuer.id().to_owned(),
                status_list_credential.issuer.id().to_owned(),
            )));
        }

        let params = VerificationParameters::from_resolver(resolver);
        let vc_result = status_list_credential.verify(params).await?;

        if let Err(e) = vc_result {
            return Ok(StatusCheck::Invalid(Reason::CredentialVerification(e)));
        }

        if status_list_credential.id.as_deref() != Some(self.status_list_credential.as_uri()) {
            return Ok(StatusCheck::Invalid(Reason::IdMismatch(
                credential.issuer.id().to_owned(),
                status_list_credential.issuer.id().to_owned(),
            )));
        }

        let revocation_list = match status_list_credential.credential_subjects.as_ref() {
            [StatusList2021Subject::StatusList2021(l)] => l,
            [] => return Ok(StatusCheck::Invalid(Reason::MissingCredentialSubject)),
            _ => return Ok(StatusCheck::Invalid(Reason::TooManyCredentialSubjects)),
        };

        let list = match List::try_from(&revocation_list.encoded_list) {
            Ok(list) => list,
            Err(e) => return Ok(StatusCheck::Invalid(Reason::DecodeListError(e))),
        };

        let credential_index = self.status_list_index.0;
        let revoked = match read_status(list, credential_index) {
            Ok(Some(revoked)) => revoked,
            Ok(None) => return Ok(StatusCheck::Invalid(Reason::InvalidRevocationListIndex)),
            Err(len) => return Err(StatusCheckError::RevocationListTooLarge(len)),
        };

        if revoked {
            return Ok(StatusCheck::Invalid(Reason::Revoked));
        }

        Ok(StatusCheck::Valid)
    }
}

/// Reads the status bit at `index` of a decoded list, most significant bit
/// first (see the [bit order](StatusList2021#bit-order)).
///
/// Returns `Ok(None)` if `index` is outside the list, and `Err` with the list's
/// byte length if the list is too large to be addressed as a bitstring.
fn read_status(list: List, index: usize) -> Result<Option<bool>, usize> {
    let bitstring = BitVec::<Msb0, u8>::try_from_vec(list.0).map_err(|list| list.len())?;
    Ok(bitstring.get(index).map(|bit| *bit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::revocation::tests::{EXAMPLE_STATUS_LIST_2021, EXAMPLE_STATUS_LIST_2021_URL};
    use ssi_dids_core::{example::ExampleDIDResolver, VerificationMethodDIDResolver};

    const LIST_BYTES: usize = MIN_BITSTRING_LENGTH / 8;

    fn decoded_bytes(status_list: &StatusList2021) -> Vec<u8> {
        List::try_from(&status_list.encoded_list).unwrap().0
    }

    fn list_with(index: usize) -> Vec<u8> {
        let mut status_list = StatusList2021::new(MIN_BITSTRING_LENGTH).unwrap();
        status_list.set_status(index, true).unwrap();
        decoded_bytes(&status_list)
    }

    /// Expected bytes for a list with only the given bits set.
    fn bytes(set: &[(usize, u8)]) -> Vec<u8> {
        let mut bytes = vec![0u8; LIST_BYTES];
        for &(i, b) in set {
            bytes[i] = b;
        }
        bytes
    }

    #[test]
    fn set_status_writes_most_significant_bit_first() {
        assert_eq!(list_with(0), bytes(&[(0, 0x80)]));
        assert_eq!(list_with(1), bytes(&[(0, 0x40)]));
        assert_eq!(list_with(7), bytes(&[(0, 0x01)]));
        assert_eq!(list_with(8), bytes(&[(1, 0x80)]));
        assert_eq!(
            list_with(MIN_BITSTRING_LENGTH - 1),
            bytes(&[(LIST_BYTES - 1, 0x01)])
        );
    }

    #[test]
    fn set_status_does_not_write_least_significant_bit_first() {
        assert_ne!(list_with(0)[0], 0x01);
        assert_ne!(list_with(7)[0], 0x80);
    }

    #[test]
    fn set_status_clears_only_the_given_bit() {
        let mut status_list = StatusList2021::new(MIN_BITSTRING_LENGTH).unwrap();
        for index in [0, 1, 7, 8] {
            status_list.set_status(index, true).unwrap();
        }
        status_list.set_status(1, false).unwrap();
        assert_eq!(decoded_bytes(&status_list), bytes(&[(0, 0x81), (1, 0x80)]));
    }

    #[test]
    fn read_status_reads_most_significant_bit_first() {
        let list = || List(bytes(&[(0, 0x80), (1, 0x01)]));
        assert_eq!(read_status(list(), 0), Ok(Some(true)));
        assert_eq!(read_status(list(), 15), Ok(Some(true)));
        // The least-significant-bit-first positions of the same bits.
        assert_eq!(read_status(list(), 7), Ok(Some(false)));
        assert_eq!(read_status(list(), 8), Ok(Some(false)));
        assert_eq!(read_status(list(), MIN_BITSTRING_LENGTH), Ok(None));
    }

    #[test]
    fn set_status_then_read_status_round_trips() {
        let revoked = [0, 3, 7, 8, 9, 1000, 65537, MIN_BITSTRING_LENGTH - 1];
        let mut status_list = StatusList2021::new(MIN_BITSTRING_LENGTH).unwrap();
        for index in revoked {
            status_list.set_status(index, true).unwrap();
        }
        let list = List::try_from(&status_list.encoded_list).unwrap();
        let bits = BitVec::<Msb0, u8>::from_vec(list.0.clone());
        let read: Vec<usize> = bits.iter_ones().collect();
        assert_eq!(read, revoked);
        for index in 0..32 {
            assert_eq!(
                read_status(List(list.0.clone()), index),
                Ok(Some(revoked.contains(&index)))
            );
        }
    }

    /// The fixture list was written by `set_status(1, true)` (see
    /// `examples/issue-status-list.rs`), so its first byte is `0x40`.
    /// The conversion [`StatusList2021`] documents for lists in the opposite
    /// order.
    #[test]
    fn reversing_every_byte_converts_a_least_significant_bit_first_list() {
        use bitvec::prelude::Lsb0;

        let indices = [0, 1, 6, 7, 8, 12, MIN_BITSTRING_LENGTH - 1];
        let mut bits = BitVec::<Lsb0, u8>::from_vec(vec![0; LIST_BYTES]);
        for index in indices {
            bits.set(index, true);
        }

        let converted: Vec<u8> = bits.into_vec().into_iter().map(u8::reverse_bits).collect();
        for index in (0..16).chain([MIN_BITSTRING_LENGTH - 1]) {
            assert_eq!(
                read_status(List(converted.clone()), index),
                Ok(Some(indices.contains(&index))),
                "index {index}"
            );
        }
    }

    #[test]
    fn fixture_list_is_most_significant_bit_first() {
        let vc: StatusList2021Credential =
            serde_json::from_slice(EXAMPLE_STATUS_LIST_2021).unwrap();
        let [StatusList2021Subject::StatusList2021(status_list)] = vc.credential_subjects.as_ref()
        else {
            panic!("expected one StatusList2021 subject")
        };
        assert_eq!(decoded_bytes(status_list), bytes(&[(0, 0x40)]));
    }

    /// `Ok(())` for a valid status, the reason otherwise.
    async fn check_index(index: usize) -> Result<(), String> {
        let credential: AnyDataIntegrity<SpecializedJsonCredential> =
            serde_json::from_value(serde_json::json!({
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://w3id.org/vc/status-list/2021/v1"
                ],
                "type": ["VerifiableCredential"],
                "issuer": "did:example:12345",
                "issuanceDate": "2022-04-12T21:48:38Z",
                "credentialSubject": { "id": "did:example:subject" }
            }))
            .unwrap();
        let entry = StatusList2021Entry {
            id: format!("{EXAMPLE_STATUS_LIST_2021_URL}#{index}")
                .parse()
                .unwrap(),
            status_purpose: "revocation".to_owned(),
            status_list_index: RevocationListIndex(index),
            status_list_credential: EXAMPLE_STATUS_LIST_2021_URL.parse().unwrap(),
        };
        let resolver: VerificationMethodDIDResolver<_, AnyMethod> =
            VerificationMethodDIDResolver::new(ExampleDIDResolver::default());
        match entry.check(&credential, &resolver).await.unwrap() {
            StatusCheck::Valid => Ok(()),
            StatusCheck::Invalid(reason) => Err(reason.to_string()),
        }
    }

    #[async_std::test]
    async fn check_reads_most_significant_bit_first() {
        assert_eq!(check_index(1).await, Err(Reason::Revoked.to_string()));
        assert_eq!(check_index(0).await, Ok(()));
        // Index 6 is where a least-significant-bit-first reader finds the
        // fixture's set bit.
        assert_eq!(check_index(6).await, Ok(()));
    }
}
