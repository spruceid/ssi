use iref::{Iri, Uri, UriBuf};
use json_patch::{patch, Patch, PatchOperation};
use serde::Deserialize;
use ssi_dids_core::{
    document::{
        self,
        representation::{self, MediaType},
        verification_method::ValueOrReference,
        DIDVerificationMethod, Resource, Service,
    },
    resolution::Error,
    resolution::{self, Content, DIDMethodResolver, DerefError, Output, Parameter},
    DIDBuf, DIDMethod, DIDResolver, DIDURLBuf, Document, DID, DIDURL,
};
use ssi_jwk::{p256_parse, secp256k1_parse, Base64urlUInt, OctetParams, Params, JWK};
use ssi_jws::{decode_unverified, decode_verify};
use static_iref::iri;
use std::{collections::BTreeMap, future::Future, io};

mod explorer;
mod prefix;

pub use prefix::*;

/// Maximum length, in bytes, of the `updates` resolution option.
///
/// A longer value is refused with [`Error::InvalidOptions`] before it is
/// parsed.
pub const MAX_UPDATES_LEN: usize = 256 * 1024;

/// Maximum number of signed patches applied in one resolution.
///
/// More patches are refused with [`UpdateError::TooManyPatches`] before any
/// of them is verified or applied.
pub const MAX_SIGNED_PATCHES: usize = 16;

/// Maximum number of operations in one signed patch.
///
/// A patch with more operations is refused with
/// [`UpdateError::TooManyOperations`].
pub const MAX_PATCH_OPERATIONS: usize = 256;

/// Maximum size, in bytes, of the DID document serialized as compact JSON
/// while signed patches are applied.
///
/// The limit applies to an upper bound on the size, kept per resolution: the
/// size of the document before any patch, plus the size of every value an
/// operation writes (the `value` of `add` and `replace`, the value at `from`
/// for `copy` and `move`). `remove` and `test` add nothing, and moved,
/// replaced or removed values are not subtracted. Each operation is checked before it is
/// applied, and every size is measured with a serializer that stops once the
/// limit is passed, so the total measuring work stays about this limit.
/// Object keys and separators that operations write are not counted; they come
/// from the patch text, which [`MAX_UPDATES_LEN`] bounds.
///
/// An operation that takes the bound past this limit is refused with
/// [`UpdateError::DocumentTooLarge`].
pub const MAX_PATCHED_DOCUMENT_SIZE: usize = 1024 * 1024;

/// Maximum nesting depth of the DID document while signed patches are
/// applied.
///
/// The depth is the number of nested objects and arrays on the deepest path
/// (a document with only scalar properties has depth 1). The document is
/// checked before any patch is applied, and each `add`, `replace`, `copy` and
/// `move` is checked before it is applied: the depth of the value at its
/// destination is the number of tokens in the target JSON pointer plus the
/// depth of the value. Depths are computed without recursion.
///
/// An operation past this limit is refused with
/// [`UpdateError::DocumentTooDeep`].
pub const MAX_PATCHED_DOCUMENT_DEPTH: usize = 64;

/// Error raised while applying off-chain DID document updates.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    #[error("missing key id in patch")]
    MissingPatchKeyId,

    #[error("key id `{0}` in patch is not a DID URL")]
    InvalidPatchKeyId(String),

    #[error("invalid public key `{0}`")]
    InvalidPublicKey(String, ssi_jwk::Error),

    #[error("invalid public key `{0}`: not base58")]
    InvalidPublicKeyEncoding(String),

    #[error("{0} support not enabled")]
    PrefixNotEnabled(Prefix),

    #[error("dereference failed: {0}")]
    DereferenceFailed(DerefError),

    #[error("expected a DID document")]
    NotADocument,

    #[error("missing public key for patch")]
    MissingPublicKey,

    #[error("invalid JWS: {0}")]
    InvalidJws(ssi_jws::Error),

    #[error("invalid patch: {0}")]
    InvalidPatch(serde_json::Error),

    #[error(transparent)]
    Patch(json_patch::PatchError),

    #[error("invalid patched document: {0}")]
    InvalidPatchedDocument(serde_json::Error),

    /// The `updates` option holds more than [`MAX_SIGNED_PATCHES`] patches.
    #[error("too many signed patches: {0} (at most {MAX_SIGNED_PATCHES})")]
    TooManyPatches(usize),

    /// A signed patch holds more than [`MAX_PATCH_OPERATIONS`] operations.
    #[error("too many operations in patch: {0} (at most {MAX_PATCH_OPERATIONS})")]
    TooManyOperations(usize),

    /// The document, or a patch operation applied to it, passes
    /// [`MAX_PATCHED_DOCUMENT_SIZE`].
    #[error("patched document is larger than {MAX_PATCHED_DOCUMENT_SIZE} bytes")]
    DocumentTooLarge,

    /// The document, or a patch operation applied to it, passes
    /// [`MAX_PATCHED_DOCUMENT_DEPTH`].
    #[error("patched document is nested deeper than {MAX_PATCHED_DOCUMENT_DEPTH} levels")]
    DocumentTooDeep,
}

/// [`io::Write`] sink that counts bytes and fails once more than `limit`
/// bytes have been written.
struct SizeLimitWriter {
    written: usize,
    limit: usize,
}

impl io::Write for SizeLimitWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written = self.written.saturating_add(buf.len());
        if self.written > self.limit {
            Err(io::Error::other("size limit exceeded"))
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Returns the length of `value` serialized as compact JSON, or `None` if it
/// is longer than `limit` bytes.
///
/// Serialization stops as soon as the limit is passed, so this walks at most
/// about `limit` bytes of output and allocates nothing for it.
fn json_size(value: &serde_json::Value, limit: usize) -> Option<usize> {
    let mut writer = SizeLimitWriter { written: 0, limit };
    let _ = serde_json::to_writer(&mut writer, value);
    (writer.written <= limit).then_some(writer.written)
}

/// Returns the number of nested objects and arrays on the deepest path of
/// `value` (0 for a scalar).
///
/// Uses an explicit stack, so a deeply nested value cannot overflow the call
/// stack.
fn json_depth(value: &serde_json::Value) -> usize {
    let mut max = 0;
    let mut stack = vec![(value, 0)];
    while let Some((value, depth)) = stack.pop() {
        match value {
            serde_json::Value::Array(items) => {
                max = max.max(depth + 1);
                stack.extend(items.iter().map(|item| (item, depth + 1)));
            }
            serde_json::Value::Object(entries) => {
                max = max.max(depth + 1);
                stack.extend(entries.values().map(|item| (item, depth + 1)));
            }
            _ => {}
        }
    }
    max
}

/// Number of reference tokens in a JSON pointer.
fn pointer_len(pointer: &str) -> usize {
    pointer.matches('/').count()
}

/// Checks the size and depth of a DID document while the signed patches of
/// one resolution are applied to it, following the rules of
/// [`MAX_PATCHED_DOCUMENT_SIZE`] and [`MAX_PATCHED_DOCUMENT_DEPTH`].
struct PatchBudget {
    /// Starting size plus the size of every value written so far.
    size: usize,
}

impl PatchBudget {
    /// Measures the document before any patch is applied.
    fn new(doc: &serde_json::Value) -> Result<Self, UpdateError> {
        let size =
            json_size(doc, MAX_PATCHED_DOCUMENT_SIZE).ok_or(UpdateError::DocumentTooLarge)?;
        check_depth(json_depth(doc))?;
        Ok(Self { size })
    }

    /// Checks `operation` against the limits before it is applied to `doc`,
    /// and adds the size of the value it writes to the budget.
    fn admit(
        &mut self,
        doc: &serde_json::Value,
        operation: &PatchOperation,
    ) -> Result<(), UpdateError> {
        let (path, value) = match operation {
            PatchOperation::Add(op) => (&op.path, Some(&op.value)),
            PatchOperation::Replace(op) => (&op.path, Some(&op.value)),
            PatchOperation::Copy(op) => (&op.path, doc.pointer(&op.from)),
            // A move does not grow the document, but its value is measured
            // for the depth check, and counting it bounds that work too.
            PatchOperation::Move(op) => (&op.path, doc.pointer(&op.from)),
            PatchOperation::Remove(_) | PatchOperation::Test(_) => return Ok(()),
        };
        let Some(value) = value else {
            // Nothing at `from`: applying the operation fails.
            return Ok(());
        };

        // The size is measured first: it stops at the remaining budget, which
        // also bounds the work of measuring the depth below.
        let size = json_size(value, MAX_PATCHED_DOCUMENT_SIZE - self.size)
            .ok_or(UpdateError::DocumentTooLarge)?;
        self.size += size;
        check_depth(pointer_len(path) + json_depth(value))
    }
}

fn check_depth(depth: usize) -> Result<(), UpdateError> {
    if depth > MAX_PATCHED_DOCUMENT_DEPTH {
        return Err(UpdateError::DocumentTooDeep);
    }
    Ok(())
}

/// `did:tz` DID Method
///
/// [Specification](https://github.com/spruceid/did-tezos/)
///
/// # Resolution options
///
/// ## `tzkt_url`
/// Custom indexer endpoint URL.
///
/// ## `updates`
/// [Off-Chain DID Document Updates](https://did-tezos.spruceid.com/#off-chain-did-document-updates), as specified in the Tezos DID Method Specification.
///
/// Updates are bounded: the option may hold at most [`MAX_UPDATES_LEN`]
/// bytes, at most [`MAX_SIGNED_PATCHES`] signed patches of at most
/// [`MAX_PATCH_OPERATIONS`] operations each. The starting document plus every
/// value the operations write may not exceed [`MAX_PATCHED_DOCUMENT_SIZE`]
/// bytes of JSON (moved, removed or replaced values are not subtracted), and the
/// document may not be nested deeper than [`MAX_PATCHED_DOCUMENT_DEPTH`]
/// levels. Resolution fails when a limit is passed.
///
/// ## `public_key`
/// Public key in Base58 format ([publicKeyBase58](https://w3c-ccg.github.io/security-vocab/#publicKeyBase58)) to add to a [derived DID document (implicit resolution)](https://did-tezos.spruceid.com/#deriving-did-documents).
#[derive(Default, Clone)]
pub struct DIDTz {
    tzkt_url: Option<UriBuf>,
}

impl DIDTz {
    pub const fn new(tzkt_url: Option<UriBuf>) -> Self {
        Self { tzkt_url }
    }
}

impl DIDMethod for DIDTz {
    const DID_METHOD_NAME: &'static str = "tz";
}

impl DIDMethodResolver for DIDTz {
    async fn resolve_method_representation<'a>(
        &'a self,
        id: &'a str,
        options: ssi_dids_core::resolution::Options,
    ) -> Result<Output<Vec<u8>>, Error> {
        let did = DIDBuf::new(format!("did:tz:{id}").into_bytes()).unwrap();
        let (network, address) = id.split_once(':').unwrap_or(("mainnet", id));

        if address.len() != 36 {
            return Err(Error::InvalidMethodSpecificId(id.to_owned()));
        }

        // https://github.com/ChainAgnostic/CAIPs/blob/master/CAIPs/caip-26.md
        let genesis_block_hash = match network {
            "mainnet" => "NetXdQprcVkpaWU",
            "delphinet" => "NetXm8tYqnMWky1",
            "granadanet" => "NetXz969SFaFn8k",
            "edonet" => "NetXSgo1ZT2DRUG",
            "florencenet" => "NetXxkAx4woPLyu",
            _ => return Err(Error::InvalidMethodSpecificId(id.to_owned())),
        };

        let prefix = Prefix::from_address(address)
            .map_err(|_| Error::InvalidMethodSpecificId(id.to_owned()))?;

        let vm = TezosVerificationMethod {
            id: DIDURLBuf::new(format!("{did}#blockchainAccountId").into_bytes()).unwrap(),
            type_: VerificationMethodType::from_prefix(prefix),
            controller: did.clone(),
            blockchain_account_id: Some(format!("tezos:{}:{}", genesis_block_hash, address)),
            public_key: None,
        };

        let authentication_vm = options
            .parameters
            .additional
            .get("public_key")
            .map(|value| {
                value
                    .as_string()
                    .ok_or_else(|| Error::InvalidMethodSpecificId(id.to_owned()))
            })
            .transpose()?
            .map(|public_key| TezosVerificationMethod {
                id: vm.id.clone(),
                type_: vm.type_,
                controller: vm.controller.clone(),
                blockchain_account_id: None,
                public_key: Some(public_key.to_owned()),
            });

        let mut json_ld_context = JsonLdContext::default();
        json_ld_context.add_verification_method(&vm);
        if let Some(vm) = &authentication_vm {
            json_ld_context.add_verification_method(vm);
        }

        let mut doc = DIDTz::tier1_derivation(&did, vm, authentication_vm);

        let tzkt_url = match options.parameters.additional.get("tzkt_url") {
            Some(value) => match value {
                Parameter::String(v) => match UriBuf::new(v.as_bytes().to_vec()) {
                    Ok(url) => url,
                    Err(_) => return Err(Error::InvalidOptions),
                },
                _ => return Err(Error::InvalidOptions),
            },
            None => match &self.tzkt_url {
                Some(u) => u.clone(),
                None => UriBuf::new(format!("https://api.{network}.tzkt.io").into_bytes()).unwrap(),
            },
        };

        if let (Some(service), Some(vm_url)) =
            DIDTz::tier2_resolution(prefix, &tzkt_url, &did, address).await?
        {
            doc.service.push(service);
            doc.verification_relationships
                .authentication
                .push(ValueOrReference::Reference(vm_url.into()));
        }

        if let Some(updates_metadata) = options.parameters.additional.get("updates") {
            let conversion: String = match updates_metadata {
                Parameter::String(s) if s.len() > MAX_UPDATES_LEN => {
                    return Err(Error::InvalidOptions)
                }
                Parameter::String(s) => s.clone(),
                // Parameter::Map(m) => match serde_json::to_string(m) {
                //     Ok(s) => s.clone(),
                //     Err(e) => {
                //         return (
                //             ResolutionMetadata {
                //                 error: Some(e.to_string()),
                //                 ..Default::default()
                //             },
                //             Some(doc),
                //             None,
                //         )
                //     }
                // },
                _ => return Err(Error::InvalidOptions),
            };

            let updates: Updates = match serde_json::from_str(&conversion) {
                Ok(uu) => uu,
                Err(_) => return Err(Error::InvalidOptions),
            };

            self.tier3_updates(prefix, &mut doc, updates)
                .await
                .map_err(Error::internal)?;
        }

        let content_type = options.accept.unwrap_or(MediaType::JsonLd);
        let represented = doc.into_representation(representation::Options::from_media_type(
            content_type,
            move || representation::json_ld::Options {
                context: representation::json_ld::Context::array(
                    representation::json_ld::DIDContext::V1,
                    vec![json_ld_context.into()],
                ),
            },
        ));

        Ok(Output::new(
            represented.to_bytes(),
            document::Metadata::default(),
            resolution::Metadata::from_content_type(Some(content_type.to_string())),
        ))
    }
}

fn get_public_key_from_doc<'a>(doc: &'a Document, auth_vm_id: &DIDURL) -> Option<&'a str> {
    let mut is_authentication_method = false;
    for vm in &doc.verification_relationships.authentication {
        #[allow(clippy::single_match)]
        match vm {
            ValueOrReference::Value(vm) => {
                if vm.id == auth_vm_id {
                    return vm
                        .properties
                        .get("publicKeyBase58")
                        .and_then(serde_json::Value::as_str);
                }
            }
            ValueOrReference::Reference(_) => is_authentication_method = true,
        }
    }

    if is_authentication_method {
        for vm in &doc.verification_method {
            if vm.id == auth_vm_id {
                return vm
                    .properties
                    .get("publicKeyBase58")
                    .and_then(serde_json::Value::as_str);
            }
        }
    }

    None
}

pub struct TezosVerificationMethod {
    id: DIDURLBuf,
    type_: VerificationMethodType,
    controller: DIDBuf,
    blockchain_account_id: Option<String>,
    public_key: Option<String>,
}

impl From<TezosVerificationMethod> for DIDVerificationMethod {
    fn from(value: TezosVerificationMethod) -> Self {
        let mut properties = BTreeMap::new();

        if let Some(v) = value.blockchain_account_id {
            properties.insert(
                "blockchainAccountId".to_string(),
                serde_json::Value::String(v),
            );
        }

        if let Some(v) = value.public_key {
            properties.insert("publicKeyBase58".to_string(), serde_json::Value::String(v));
        }

        DIDVerificationMethod::new(
            value.id,
            value.type_.name().to_string(),
            value.controller,
            properties,
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub enum VerificationMethodType {
    Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021,
    EcdsaSecp256k1RecoveryMethod2020,
    P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021,
}

impl VerificationMethodType {
    pub fn from_prefix(prefix: Prefix) -> Self {
        match prefix {
            Prefix::TZ1 | Prefix::KT1 => {
                Self::Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021
            }
            Prefix::TZ2 => VerificationMethodType::EcdsaSecp256k1RecoveryMethod2020,
            Prefix::TZ3 => {
                VerificationMethodType::P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021
            }
        }
    }

    pub fn curve(&self) -> &'static str {
        match self {
            Self::Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => "Ed25519",
            Self::EcdsaSecp256k1RecoveryMethod2020 => "secp256k1",
            Self::P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => "P-256",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => {
                "Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021"
            }
            Self::EcdsaSecp256k1RecoveryMethod2020 => "EcdsaSecp256k1RecoveryMethod2020",
            Self::P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => {
                "P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021"
            }
        }
    }

    pub fn as_iri(&self) -> &'static Iri {
        match self {
            Self::Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => iri!("https://w3id.org/security#Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021"),
            Self::EcdsaSecp256k1RecoveryMethod2020 => iri!("https://identity.foundation/EcdsaSecp256k1RecoverySignature2020#EcdsaSecp256k1RecoveryMethod2020"),
            Self::P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => iri!("https://w3id.org/security#P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021")
        }
    }
}

/// Decodes a base58check Tezos public key and strips its 4-byte prefix.
fn decode_public_key(public_key: &str) -> Result<Vec<u8>, UpdateError> {
    let invalid = || UpdateError::InvalidPublicKeyEncoding(public_key.to_owned());
    // Base58 decoding takes quadratic time: refuse long input before decoding.
    if public_key.len() > ssi_crypto::MAX_BASE58_INPUT_LEN {
        return Err(invalid());
    }
    let bytes = bs58::decode(public_key)
        .with_check(None)
        .into_vec()
        .map_err(|_| invalid())?;
    bytes.get(4..).map(<[u8]>::to_vec).ok_or_else(invalid)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct SignedIetfJsonPatchPayload {
    ietf_json_patch: Patch,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(tag = "type", content = "value")]
enum Updates {
    SignedIetfJsonPatch(Vec<String>),
}

#[derive(Debug, Default)]
struct JsonLdContext {
    ecdsa_secp256k1_recovery_method_2020: bool,
    ed_25519_public_key_blake2b_digest_size_20_base58_check_encoded2021: bool,
    p256_public_key_blake2b_digest_size_20_base58_check_encoded2021: bool,
    blockchain_account_id: bool,
    public_key_base58: bool,
}

impl JsonLdContext {
    pub fn add_verification_method(&mut self, m: &TezosVerificationMethod) {
        self.blockchain_account_id |= m.blockchain_account_id.is_some();
        self.public_key_base58 |= m.public_key.is_some();
        self.add_verification_method_type(m.type_);
    }

    pub fn add_verification_method_type(&mut self, ty: VerificationMethodType) {
        match ty {
            VerificationMethodType::EcdsaSecp256k1RecoveryMethod2020 => {
                self.ecdsa_secp256k1_recovery_method_2020 = true
            }
            VerificationMethodType::Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => {
                self.ed_25519_public_key_blake2b_digest_size_20_base58_check_encoded2021 = true
            }
            VerificationMethodType::P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021 => {
                self.p256_public_key_blake2b_digest_size_20_base58_check_encoded2021 = true
            }
        }
    }
}

impl From<JsonLdContext> for representation::json_ld::ContextEntry {
    fn from(value: JsonLdContext) -> Self {
        use representation::json_ld::context::{Definition, TermDefinition};
        let mut def = Definition::new();

        if value.ecdsa_secp256k1_recovery_method_2020 {
            let ty = VerificationMethodType::EcdsaSecp256k1RecoveryMethod2020;
            def.bindings.insert(
                ty.name().into(),
                TermDefinition::Simple(ty.as_iri().to_owned().into()).into(),
            );
        }

        if value.ed_25519_public_key_blake2b_digest_size_20_base58_check_encoded2021 {
            let ty =
                VerificationMethodType::Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021;
            def.bindings.insert(
                ty.name().into(),
                TermDefinition::Simple(ty.as_iri().to_owned().into()).into(),
            );
        }

        if value.p256_public_key_blake2b_digest_size_20_base58_check_encoded2021 {
            let ty = VerificationMethodType::P256PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021;
            def.bindings.insert(
                ty.name().into(),
                TermDefinition::Simple(ty.as_iri().to_owned().into()).into(),
            );
        }

        if value.blockchain_account_id {
            def.bindings.insert(
                "blockchainAccountId".into(),
                TermDefinition::Simple(
                    iri!("https://w3id.org/security#blockchainAccountId")
                        .to_owned()
                        .into(),
                )
                .into(),
            );
        }

        Self::Definition(def)
    }
}

impl DIDTz {
    // TODO need to handle different networks
    pub fn generate(&self, jwk: &JWK) -> Result<DIDBuf, ssi_jwk::Error> {
        let hash = ssi_jwk::blakesig::hash_public_key(jwk)?;
        Ok(DIDBuf::from_string(format!("did:tz:{hash}")).unwrap())
    }

    fn tier1_derivation(
        did: &DID,
        verification_method: TezosVerificationMethod,
        authentication_verification_method: Option<TezosVerificationMethod>,
    ) -> Document {
        // let mut context = BTreeMap::new();

        // context.insert(
        //     "blockchainAccountId".to_string(),
        //     Value::String("https://w3id.org/security#blockchainAccountId".to_string()),
        // );

        // context.insert(
        //     proof_type.to_string(),
        //     Value::String(proof_type_iri.to_string()),
        // );

        // if public_key.is_some() {
        //     context.insert(
        //         "publicKeyBase58".to_string(),
        //         Value::String("https://w3id.org/security#publicKeyBase58".to_string()),
        //     );
        // }

        let mut document = Document::new(did.to_owned());

        let authentication_verification_method = match authentication_verification_method {
            Some(vm) => ValueOrReference::Value(vm.into()),
            None => ValueOrReference::Reference(verification_method.id.clone().into()),
        };

        document
            .verification_relationships
            .assertion_method
            .push(ValueOrReference::Reference(
                verification_method.id.clone().into(),
            ));
        document
            .verification_relationships
            .authentication
            .push(authentication_verification_method);
        document
            .verification_method
            .push(verification_method.into());

        document
    }

    async fn tier2_resolution(
        prefix: Prefix,
        tzkt_url: &Uri,
        did: &DID,
        address: &str,
    ) -> Result<(Option<Service>, Option<DIDURLBuf>), Error> {
        if let Some(did_manager) = match prefix {
            Prefix::KT1 => Some(address.to_string()),
            _ => explorer::retrieve_did_manager(tzkt_url, address).await?,
        } {
            Ok((
                Some(explorer::execute_service_view(tzkt_url, did, &did_manager).await?),
                Some(explorer::execute_auth_view(tzkt_url, &did_manager).await?),
            ))
        } else {
            Ok((None, None))
        }
    }

    fn tier3_updates<'a>(
        &'a self,
        prefix: Prefix,
        doc: &'a mut Document,
        updates: Updates,
    ) -> impl 'a + Future<Output = Result<(), UpdateError>> {
        Box::pin(async move {
            match updates {
                Updates::SignedIetfJsonPatch(patches) => {
                    if patches.len() > MAX_SIGNED_PATCHES {
                        return Err(UpdateError::TooManyPatches(patches.len()));
                    }

                    let mut budget = PatchBudget::new(&serde_json::to_value(&*doc).unwrap())?;

                    for jws in patches {
                        let mut doc_json = serde_json::to_value(&*doc).unwrap();
                        let (patch_metadata, _) =
                            decode_unverified(&jws).map_err(UpdateError::InvalidJws)?;
                        let curve = VerificationMethodType::from_prefix(prefix)
                            .curve()
                            .to_string();

                        let kid = match patch_metadata.key_id {
                            Some(k) => DIDURLBuf::from_string(k)
                                .map_err(|e| UpdateError::InvalidPatchKeyId(e.0)),
                            None => {
                                // No kid in JWS JSON patch.
                                Err(UpdateError::MissingPatchKeyId)
                            }
                        }?;

                        // TODO need to compare address + network instead of the String
                        // did:tz:tz1blahblah == did:tz:mainnet:tz1blahblah
                        let kid_doc = if kid.did() == &doc.id {
                            doc.clone()
                        } else {
                            let deref = self
                                .dereference(&kid)
                                .await
                                .map_err(UpdateError::DereferenceFailed)?;
                            match deref.content {
                                Content::Resource(Resource::Document(d)) => *d,
                                _ => {
                                    // Dereferenced content not a DID document.
                                    return Err(UpdateError::NotADocument);
                                }
                            }
                        };

                        if let Some(public_key) = get_public_key_from_doc(&kid_doc, &kid) {
                            let jwk = match prefix {
                                Prefix::TZ1 | Prefix::KT1 => {
                                    let pk = decode_public_key(public_key)?;

                                    JWK {
                                        params: Params::OKP(OctetParams {
                                            curve,
                                            public_key: Base64urlUInt(pk),
                                            private_key: None,
                                        }),
                                        public_key_use: None,
                                        key_operations: None,
                                        algorithm: None,
                                        key_id: None,
                                        x509_url: None,
                                        x509_thumbprint_sha1: None,
                                        x509_certificate_chain: None,
                                        x509_thumbprint_sha256: None,
                                    }
                                }
                                Prefix::TZ2 => {
                                    let pk = decode_public_key(public_key)?;
                                    secp256k1_parse(&pk).map_err(|e| {
                                        // Couldn't create JWK from secp256k1 public key: {e}
                                        UpdateError::InvalidPublicKey(public_key.to_owned(), e)
                                    })?
                                }
                                Prefix::TZ3 => {
                                    let pk = decode_public_key(public_key)?;
                                    p256_parse(&pk).map_err(|e| {
                                        // Couldn't create JWK from P-256 public key: {e}
                                        UpdateError::InvalidPublicKey(public_key.to_owned(), e)
                                    })?
                                }
                                #[allow(unreachable_patterns)]
                                p => {
                                    // {p} support not enabled.
                                    return Err(UpdateError::PrefixNotEnabled(p));
                                }
                            };
                            let (_, patch_) =
                                decode_verify(&jws, &jwk).map_err(UpdateError::InvalidJws)?;
                            let Patch(operations) =
                                serde_json::from_slice::<SignedIetfJsonPatchPayload>(&patch_)
                                    .map_err(UpdateError::InvalidPatch)?
                                    .ietf_json_patch;
                            if operations.len() > MAX_PATCH_OPERATIONS {
                                return Err(UpdateError::TooManyOperations(operations.len()));
                            }

                            // Operations are applied one at a time so each
                            // one can be checked against the size and depth
                            // limits before it runs. `doc_json` is a copy: if
                            // an operation fails, the whole patch is dropped
                            // and `doc` is unchanged.
                            for operation in operations {
                                budget.admit(&doc_json, &operation)?;
                                patch(&mut doc_json, &Patch(vec![operation]))
                                    .map_err(UpdateError::Patch)?;
                            }

                            *doc = serde_json::from_value(doc_json)
                                .map_err(UpdateError::InvalidPatchedDocument)?;
                        } else {
                            // Need public key for signed patches
                            return Err(UpdateError::MissingPublicKey);
                        }
                    }
                }
            }

            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ssi_core::one_or_many::OneOrMany;
    use ssi_dids_core::document::service;
    use ssi_jws::encode_sign;
    use static_iref::uri;

    const DIDTZ: DIDTz = DIDTz { tzkt_url: None };

    const JSON_PATCH: &str = r#"{"ietf-json-patch": [
                                {
                                    "op": "add",
                                    "path": "/service/1",
                                    "value": {
                                        "id": "http://example.org/test_service_id",
                                        "type": "test_service",
                                        "serviceEndpoint": "http://example.org/test_service_endpoint"
                                    }
                                }
                            ]}"#;

    #[test]
    fn decode_public_key_length_limit() {
        let pk =
            decode_public_key("edpkvGfYw3LyB1UcCahKQk4rF2tvbMUk8GFiTuMjL75uGXrpvKXhjn").unwrap();
        assert_eq!(pk.len(), 32);

        // At the limit: a valid base58check string of exactly 4096 characters decodes. Built by
        // decoding a run of a mid-alphabet digit and replacing its last 4 bytes with the checksum,
        // which changes only the last few digits.
        let mut bytes = bs58::decode("V".repeat(ssi_crypto::MAX_BASE58_INPUT_LEN))
            .into_vec()
            .unwrap();
        bytes.truncate(bytes.len() - 4);
        let at_limit = bs58::encode(bytes).with_check().into_string();
        assert_eq!(at_limit.len(), ssi_crypto::MAX_BASE58_INPUT_LEN);
        decode_public_key(&at_limit).unwrap();

        let long = "1".repeat(ssi_crypto::MAX_BASE58_INPUT_LEN + 1);
        assert!(matches!(
            decode_public_key(&long),
            Err(UpdateError::InvalidPublicKeyEncoding(_))
        ));
    }

    #[tokio::test]
    async fn test_json_patch_tz1() {
        let address = "tz1VSUr8wwNhLAzempoch5d6hLRiTh8Cjcjb";
        let pk = "edpkvGfYw3LyB1UcCahKQk4rF2tvbMUk8GFiTuMjL75uGXrpvKXhjn";
        let sk = "edsk3QoqBuvdamxouPhin7swCvkQNgq4jP5KZPbwWNnwdZpSpJiEbq";
        let did = format!("did:tz:{}:{}", "sandbox", address);
        let mut doc: Document = serde_json::from_value(json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": did,
            "authentication": [{
                "id": format!("{did}#blockchainAccountId"),
                "type": "Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021",
                "controller": did,
                "blockchainAccountId": format!("tezos:sandbox:{address}"),
                "publicKeyBase58": pk
            }],
            "service": [{
                "id": format!("{did}#discovery"),
                "type": "TezosDiscoveryService",
                "serviceEndpoint": "test_service"
            }]
        }))
        .unwrap();
        let key = JWK {
            key_id: Some(format!("{}#blockchainAccountId", did)),
            ..ssi_tzkey::jwk_from_tezos_key(sk).unwrap()
        };
        let jws = encode_sign(ssi_jwk::Algorithm::EdDSA, JSON_PATCH, &key).unwrap();
        let json_update = Updates::SignedIetfJsonPatch(vec![jws.clone()]);
        DIDTZ
            .tier3_updates(Prefix::TZ1, &mut doc, json_update)
            .await
            .unwrap();
        assert_eq!(
            doc.service[1],
            Service {
                id: uri!("http://example.org/test_service_id").to_owned(),
                type_: OneOrMany::One("test_service".to_string()),
                service_endpoint: Some(OneOrMany::One(service::Endpoint::Uri(
                    uri!("http://example.org/test_service_endpoint").to_owned()
                ))),
                property_set: BTreeMap::new()
            }
        );
    }

    #[tokio::test]
    async fn test_json_patch_tz2() {
        let address = "tz2RZoj9oqoA8bDeUoAKLjf8nLPQKmYjaj6Q";
        let pk = "sppk7bRNbJ2n9PNQo295UJiYQ8iMma8ysRH9mCRFB14yhzLCwdGay9y";
        let sk = "spsk1Uc5MDutpZmwPVeSLL2BbtCAqfrG8zbMs6dwoaeXX8kw35S474";
        let did = format!("did:tz:{}:{}", "sandbox", address);
        let mut doc: Document = serde_json::from_value(json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": did,
            "authentication": [{
            "id": format!("{}#blockchainAccountId", did),
            "type": "EcdsaSecp256k1RecoveryMethod2020",
            "controller": did,
            "blockchainAccountId": format!("tezos:sandbox:{}", address),
            "publicKeyBase58": pk
            }],
            "service": [{
            "id": format!("{}#discovery", did),
            "type": "TezosDiscoveryService",
            "serviceEndpoint": "test_service"
            }]
        }))
        .unwrap();
        // let public_key = pk.from_base58check().unwrap()[4..].to_vec();
        let private_key = bs58::decode(&sk).with_check(None).into_vec().unwrap()[4..].to_owned();
        use ssi_jwk::ECParams;
        let key = JWK {
            params: ssi_jwk::Params::EC(ECParams {
                curve: Some("secp256k1".to_string()),
                x_coordinate: None,
                y_coordinate: None,
                ecc_private_key: Some(Base64urlUInt(private_key)),
            }),
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: Some(format!("{}#blockchainAccountId", did)),
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        };
        let jws = encode_sign(ssi_jwk::Algorithm::ES256KR, JSON_PATCH, &key).unwrap();
        let json_update = Updates::SignedIetfJsonPatch(vec![jws.clone()]);
        DIDTZ
            .tier3_updates(Prefix::TZ2, &mut doc, json_update)
            .await
            .unwrap();
        assert_eq!(
            doc.service[1],
            Service {
                id: uri!("http://example.org/test_service_id").to_owned(),
                type_: OneOrMany::One("test_service".to_string()),
                service_endpoint: Some(OneOrMany::One(service::Endpoint::Uri(
                    uri!("http://example.org/test_service_endpoint").to_owned()
                ))),
                property_set: BTreeMap::new()
            }
        );
    }

    #[tokio::test]
    async fn test_json_patch_tz3() {
        let address = "tz3agP9LGe2cXmKQyYn6T68BHKjjktDbbSWX";
        let pk = "p2pk679D18uQNkdjpRxuBXL5CqcDKTKzsiXVtc9oCUT6xb82zQmgUks";
        let sk = "p2sk3PM77YMR99AvD3fSSxeLChMdiQ6kkEzqoPuSwQqhPsh29irGLC";
        let did = format!("did:tz:{}:{}", "sandbox", address);
        let mut doc: Document = serde_json::from_value(json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": did,
            "authentication": [{
            "id": format!("{}#blockchainAccountId", did),
            "type": "JsonWebKey2020",
            "controller": did,
            "blockchainAccountId": format!("tezos:sandbox:{}", address),
            "publicKeyBase58": pk
            }],
            "service": [{
            "id": format!("{}#discovery", did),
            "type": "TezosDiscoveryService",
            "serviceEndpoint": "test_service"
            }]
        }))
        .unwrap();
        // let public_key = pk.from_base58check().unwrap()[4..].to_vec();
        let private_key = bs58::decode(&sk).with_check(None).into_vec().unwrap()[4..].to_owned();
        let key = JWK {
            params: ssi_jwk::Params::EC(ssi_jwk::ECParams {
                curve: Some("P-256".to_string()),
                x_coordinate: None,
                y_coordinate: None,
                ecc_private_key: Some(Base64urlUInt(private_key)),
            }),
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: Some(format!("{}#blockchainAccountId", did)),
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        };
        let jws = encode_sign(ssi_jwk::Algorithm::ES256, JSON_PATCH, &key).unwrap();
        let json_update = Updates::SignedIetfJsonPatch(vec![jws.clone()]);
        DIDTZ
            .tier3_updates(Prefix::TZ3, &mut doc, json_update)
            .await
            .unwrap();
        assert_eq!(
            doc.service[1],
            Service {
                id: uri!("http://example.org/test_service_id").to_owned(),
                type_: OneOrMany::One("test_service".to_string()),
                service_endpoint: Some(OneOrMany::One(service::Endpoint::Uri(
                    uri!("http://example.org/test_service_endpoint").to_owned()
                ))),
                property_set: BTreeMap::new()
            }
        );
    }

    const TZ1_ADDRESS: &str = "tz1VSUr8wwNhLAzempoch5d6hLRiTh8Cjcjb";
    const TZ1_PK: &str = "edpkvGfYw3LyB1UcCahKQk4rF2tvbMUk8GFiTuMjL75uGXrpvKXhjn";
    const TZ1_SK: &str = "edsk3QoqBuvdamxouPhin7swCvkQNgq4jP5KZPbwWNnwdZpSpJiEbq";

    /// Derived tz1 document and the matching signing key.
    fn tz1_fixture() -> (Document, JWK) {
        let did = format!("did:tz:sandbox:{TZ1_ADDRESS}");
        let doc: Document = serde_json::from_value(json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "id": did,
            "authentication": [{
                "id": format!("{did}#blockchainAccountId"),
                "type": "Ed25519PublicKeyBLAKE2BDigestSize20Base58CheckEncoded2021",
                "controller": did,
                "blockchainAccountId": format!("tezos:sandbox:{TZ1_ADDRESS}"),
                "publicKeyBase58": TZ1_PK
            }],
            "service": [{
                "id": format!("{did}#discovery"),
                "type": "TezosDiscoveryService",
                "serviceEndpoint": "test_service"
            }]
        }))
        .unwrap();
        let key = JWK {
            key_id: Some(format!("{did}#blockchainAccountId")),
            ..ssi_tzkey::jwk_from_tezos_key(TZ1_SK).unwrap()
        };
        (doc, key)
    }

    fn sign_patch(key: &JWK, operations: serde_json::Value) -> String {
        let payload = json!({ "ietf-json-patch": operations }).to_string();
        encode_sign(ssi_jwk::Algorithm::EdDSA, &payload, key).unwrap()
    }

    #[tokio::test]
    async fn json_patch_count_limit() {
        let (doc, key) = tz1_fixture();
        let jws = sign_patch(
            &key,
            json!([{ "op": "test", "path": "/id", "value": doc.id.as_str() }]),
        );

        let mut at_limit = doc.clone();
        DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut at_limit,
                Updates::SignedIetfJsonPatch(vec![jws.clone(); MAX_SIGNED_PATCHES]),
            )
            .await
            .unwrap();

        let mut over_limit = doc.clone();
        let err = DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut over_limit,
                Updates::SignedIetfJsonPatch(vec![jws; MAX_SIGNED_PATCHES + 1]),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UpdateError::TooManyPatches(n) if n == MAX_SIGNED_PATCHES + 1),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn json_patch_operation_limit() {
        let (doc, key) = tz1_fixture();
        let op = json!({ "op": "test", "path": "/id", "value": doc.id.as_str() });

        let at_limit = sign_patch(&key, json!(vec![op.clone(); MAX_PATCH_OPERATIONS]));
        let mut d = doc.clone();
        DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![at_limit]),
            )
            .await
            .unwrap();

        let over_limit = sign_patch(&key, json!(vec![op; MAX_PATCH_OPERATIONS + 1]));
        let mut d = doc.clone();
        let err = DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![over_limit]),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, UpdateError::TooManyOperations(n) if n == MAX_PATCH_OPERATIONS + 1),
            "{err:?}"
        );
    }

    /// Patch that inserts an array of about 2^`copies` KiB at `/d`, with one
    /// `add` and `copies` `copy` operations.
    fn array_patch(copies: usize) -> serde_json::Value {
        let mut ops = vec![json!({ "op": "add", "path": "/d", "value": ["x".repeat(1024)] })];
        ops.extend(std::iter::repeat_n(
            json!({ "op": "copy", "from": "/d", "path": "/d/-" }),
            copies,
        ));
        json!(ops)
    }

    #[tokio::test]
    async fn json_patch_document_size_limit() {
        let (doc, key) = tz1_fixture();

        // 1 KiB * 2^8 = 256 KiB: under the limit.
        let under_limit = sign_patch(&key, array_patch(8));
        let mut d = doc.clone();
        DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![under_limit]),
            )
            .await
            .unwrap();
        assert!(d.property_set.contains_key("d"));

        // Over the limit: the operation that takes the document past
        // `MAX_PATCHED_DOCUMENT_SIZE` is refused.
        let over_limit = sign_patch(&key, array_patch(20));
        let mut d = doc.clone();
        let err = DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![over_limit]),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UpdateError::DocumentTooLarge), "{err:?}");
        // A refused patch leaves the document unchanged.
        assert!(!d.property_set.contains_key("d"));
    }

    /// Object nested `depth` levels deep: `{"a":{"a":...{}}}`.
    fn nested_object(depth: usize) -> serde_json::Value {
        let mut value = json!({});
        for _ in 1..depth {
            value = json!({ "a": value });
        }
        value
    }

    #[tokio::test]
    async fn json_patch_document_depth_limit() {
        let (doc, key) = tz1_fixture();

        // `/x` is one token below the root, so a value of depth
        // `MAX_PATCHED_DOCUMENT_DEPTH - 1` puts the document exactly at the
        // limit.
        let at_limit = sign_patch(
            &key,
            json!([{ "op": "add", "path": "/x", "value": nested_object(MAX_PATCHED_DOCUMENT_DEPTH - 1) }]),
        );
        let mut d = doc.clone();
        DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![at_limit]),
            )
            .await
            .unwrap();
        assert!(d.property_set.contains_key("x"));

        let over_limit = sign_patch(
            &key,
            json!([{ "op": "add", "path": "/x", "value": nested_object(MAX_PATCHED_DOCUMENT_DEPTH) }]),
        );
        let mut d = doc.clone();
        let err = DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![over_limit]),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UpdateError::DocumentTooDeep), "{err:?}");
        assert!(!d.property_set.contains_key("x"));
    }

    #[tokio::test]
    async fn json_patch_nesting_copies_refused() {
        let (doc, key) = tz1_fixture();

        // Each copy of `/x` into `/x/a` nests the value one level deeper.
        let mut ops = vec![json!({ "op": "add", "path": "/x", "value": {} })];
        ops.extend(std::iter::repeat_n(
            json!({ "op": "copy", "from": "/x", "path": "/x/a" }),
            200,
        ));
        let jws = sign_patch(&key, json!(ops));
        let mut d = doc.clone();
        let err = DIDTZ
            .tier3_updates(Prefix::TZ1, &mut d, Updates::SignedIetfJsonPatch(vec![jws]))
            .await
            .unwrap_err();
        assert!(matches!(err, UpdateError::DocumentTooDeep), "{err:?}");
        assert!(!d.property_set.contains_key("x"));
    }

    #[tokio::test]
    async fn json_patch_move_depth_limit() {
        let (doc, key) = tz1_fixture();

        // Each round moves `/x` one level deeper without copying it.
        let mut ops = vec![json!({ "op": "add", "path": "/x", "value": {} })];
        for _ in 0..80 {
            ops.push(json!({ "op": "add", "path": "/p", "value": {} }));
            ops.push(json!({ "op": "move", "from": "/x", "path": "/p/x" }));
            ops.push(json!({ "op": "move", "from": "/p", "path": "/x" }));
        }
        let jws = sign_patch(&key, json!(ops));
        let mut d = doc.clone();
        let err = DIDTZ
            .tier3_updates(Prefix::TZ1, &mut d, Updates::SignedIetfJsonPatch(vec![jws]))
            .await
            .unwrap_err();
        assert!(matches!(err, UpdateError::DocumentTooDeep), "{err:?}");
    }

    #[tokio::test]
    async fn json_patch_moves_of_shallow_values() {
        let (doc, key) = tz1_fixture();

        // Every move puts a scalar two levels deeper than it was, but always
        // at the same place, so the document stays three levels deep.
        let mut ops = vec![json!({ "op": "add", "path": "/x", "value": { "a": {} } })];
        for i in 0..100 {
            ops.push(json!({ "op": "add", "path": "/y", "value": i }));
            ops.push(json!({ "op": "move", "from": "/y", "path": "/x/a/b" }));
        }
        let jws = sign_patch(&key, json!(ops));
        let mut d = doc.clone();
        DIDTZ
            .tier3_updates(Prefix::TZ1, &mut d, Updates::SignedIetfJsonPatch(vec![jws]))
            .await
            .unwrap();
        let d = serde_json::to_value(&d).unwrap();
        assert_eq!(d["x"], json!({ "a": { "b": 99 } }));
    }

    #[tokio::test]
    async fn json_patch_moves_count_towards_size_limit() {
        let (doc, key) = tz1_fixture();

        // The value is written once by `add`, then once by each move.
        let patch = |moves: usize| {
            let mut ops = vec![json!({
                "op": "add",
                "path": "/x0",
                "value": "x".repeat(MAX_PATCHED_DOCUMENT_SIZE / 8)
            })];
            ops.extend((0..moves).map(|i| {
                json!({
                    "op": "move",
                    "from": format!("/x{i}"),
                    "path": format!("/x{}", i + 1)
                })
            }));
            sign_patch(&key, json!(ops))
        };

        let mut d = doc.clone();
        DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![patch(6)]),
            )
            .await
            .unwrap();
        assert!(d.property_set.contains_key("x6"));

        let mut d = doc.clone();
        let err = DIDTZ
            .tier3_updates(
                Prefix::TZ1,
                &mut d,
                Updates::SignedIetfJsonPatch(vec![patch(7)]),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, UpdateError::DocumentTooLarge), "{err:?}");
        assert!(!d.property_set.contains_key("x0"));
    }

    #[tokio::test]
    async fn json_patch_tests_on_large_document() {
        let (doc, key) = tz1_fixture();

        // One patch brings the document close to the size limit, then the
        // other patches run as many `test` operations as allowed. `test`
        // inserts nothing, so the document is not measured again for them.
        let grow = sign_patch(
            &key,
            json!([{
                "op": "add",
                "path": "/big",
                "value": "x".repeat(MAX_PATCHED_DOCUMENT_SIZE - 2048)
            }]),
        );
        let test = sign_patch(
            &key,
            json!(vec![
                json!({ "op": "test", "path": "/id", "value": doc.id.as_str() });
                MAX_PATCH_OPERATIONS
            ]),
        );
        let mut patches = vec![grow];
        patches.extend(std::iter::repeat_n(test, MAX_SIGNED_PATCHES - 1));

        let mut d = doc.clone();
        DIDTZ
            .tier3_updates(Prefix::TZ1, &mut d, Updates::SignedIetfJsonPatch(patches))
            .await
            .unwrap();
        assert!(d.property_set.contains_key("big"));
    }

    #[test]
    fn json_size_stops_at_limit() {
        let value = json!({ "a": "x".repeat(100) });
        let len = serde_json::to_string(&value).unwrap().len();
        assert_eq!(json_size(&value, len), Some(len));
        assert_eq!(json_size(&value, len - 1), None);
    }

    #[test]
    fn json_depth_counts_containers() {
        assert_eq!(json_depth(&json!("x")), 0);
        assert_eq!(json_depth(&json!({})), 1);
        assert_eq!(json_depth(&json!({ "a": [1, { "b": [] }], "c": {} })), 4);
        assert_eq!(json_depth(&nested_object(1000)), 1000);
    }

    #[test]
    fn json_depth_does_not_recurse() {
        // The stack has less than one byte per level: a recursive walk
        // overflows it.
        const DEPTH: usize = 1_000_000;
        const STACK_SIZE: usize = 256 * 1024;

        let mut value = serde_json::Value::Array(Vec::new());
        for _ in 1..DEPTH {
            value = serde_json::Value::Array(vec![value]);
        }

        std::thread::Builder::new()
            .stack_size(STACK_SIZE)
            .spawn(move || {
                assert_eq!(json_depth(&value), DEPTH);

                // `Value` is dropped recursively: take it apart level by level.
                while let serde_json::Value::Array(mut items) = value {
                    match items.pop() {
                        Some(item) => value = item,
                        None => break,
                    }
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Resolves `did:tz:<TZ1_ADDRESS>` with the given `updates` option against
    /// a local indexer stub that knows no DID manager contract.
    async fn resolve_tz1_with_updates(updates: String) -> Result<Output<Vec<u8>>, Error> {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("v1/contracts"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&mock_server)
            .await;

        let did_tz = DIDTz::new(Some(UriBuf::new(mock_server.uri().into_bytes()).unwrap()));
        let mut options = resolution::Options::default();
        options.parameters.additional.insert(
            "public_key".to_owned(),
            Parameter::String(TZ1_PK.to_owned()),
        );
        options
            .parameters
            .additional
            .insert("updates".to_owned(), Parameter::String(updates));
        did_tz
            .resolve_method_representation(TZ1_ADDRESS, options)
            .await
    }

    #[tokio::test]
    async fn updates_option_length_limit() {
        let did = format!("did:tz:{TZ1_ADDRESS}");
        let key = JWK {
            key_id: Some(format!("{did}#blockchainAccountId")),
            ..ssi_tzkey::jwk_from_tezos_key(TZ1_SK).unwrap()
        };
        let jws = sign_patch(
            &key,
            json!([{
                "op": "add",
                "path": "/service",
                "value": [{
                    "id": "http://example.org/test_service_id",
                    "type": "test_service",
                    "serviceEndpoint": "http://example.org/test_service_endpoint"
                }]
            }]),
        );

        let valid = json!({ "type": "signed-ietf-json-patch", "value": [jws] }).to_string();

        // Trailing whitespace pads the valid value to exactly the limit.
        let at_limit = format!("{valid}{}", " ".repeat(MAX_UPDATES_LEN - valid.len()));
        assert_eq!(at_limit.len(), MAX_UPDATES_LEN);
        let output = resolve_tz1_with_updates(at_limit.clone()).await.unwrap();
        let resolved: serde_json::Value = serde_json::from_slice(&output.document).unwrap();
        assert_eq!(
            resolved["service"][0]["id"],
            "http://example.org/test_service_id"
        );

        let too_long = format!("{at_limit} ");
        let err = resolve_tz1_with_updates(too_long).await.unwrap_err();
        assert!(matches!(err, Error::InvalidOptions), "{err:?}");
    }

    #[test]
    fn decode_public_key_rejects_short_payload() {
        // Valid base58check encoding of an empty payload.
        assert!(matches!(
            decode_public_key("3QJmnh"),
            Err(UpdateError::InvalidPublicKeyEncoding(_))
        ));
    }

    async fn resolve_with_tzkt_url(did: &str, tzkt_url: &str) -> Result<Output, Error> {
        let mut options = resolution::Options::default();
        options.parameters.additional.insert(
            "tzkt_url".to_owned(),
            Parameter::String(tzkt_url.to_owned()),
        );
        let did = DIDBuf::from_string(did.to_owned()).unwrap();
        DIDTZ.resolve_with(&did, options).await
    }

    #[tokio::test]
    async fn resolution_rejects_unusable_tzkt_url() {
        for did in [
            "did:tz:tz1giDGsifWB9q9siekCKQaJKrmC9da5M43J",
            "did:tz:KT1ACXxefCq3zVG9cth4whZqS1XYK9Qsn8Gi",
        ] {
            for tzkt_url in ["http://a:99999", "urn:x"] {
                assert!(
                    matches!(
                        resolve_with_tzkt_url(did, tzkt_url).await,
                        Err(Error::InvalidOptions)
                    ),
                    "{did} with {tzkt_url}"
                );
            }
        }
    }
}
