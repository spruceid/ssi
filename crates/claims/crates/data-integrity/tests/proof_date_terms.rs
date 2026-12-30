//! The `created` and `expires` dates checked on a proof are the ones its
//! signature covers, whatever JSON key carries them.
#![cfg(all(feature = "w3c", feature = "secp256r1", feature = "ed25519"))]

use serde_json::{json, Map, Value};
use ssi_claims_core::chrono::{DateTime, Utc};
use ssi_claims_core::{Invalid, InvalidProof, ProofValidationError, VerificationParameters};
use ssi_data_integrity::{
    AnySuite, CryptographicSuite, DataIntegrity, DataIntegrityDocument, ProofOptions,
};
use ssi_dids::{AnyDidMethod, DIDKey, VerificationMethodDIDResolver};
use ssi_jwk::JWK;
use ssi_verification_methods::{AnyMethod, ReferenceOrOwned, SingleSecretSigner};

const CREATED: &str = "2025-01-01T00:00:00Z";
const EXPIRES: &str = "2025-02-01T00:00:00Z";

/// After [`EXPIRES`].
const AFTER_EXPIRY: &str = "2026-01-01T00:00:00Z";
/// Before [`CREATED`].
const BEFORE_CREATION: &str = "2024-06-01T00:00:00Z";
/// Between [`CREATED`] and [`EXPIRES`].
const WITHIN: &str = "2025-01-15T00:00:00Z";

const SEC_EXPIRATION: &str = "https://w3id.org/security#expiration";
const DC_CREATED: &str = "http://purl.org/dc/terms/created";
const XSD_DATE_TIME: &str = "http://www.w3.org/2001/XMLSchema#dateTime";

type Signed = DataIntegrity<DataIntegrityDocument, AnySuite>;
type Outcome = Result<Result<(), Invalid>, ProofValidationError>;

fn date(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Suite {
    EcdsaRdfc2019,
    EddsaRdfc2022,
    Ed25519Signature2018,
    Ed25519Signature2020,
    EcdsaSecp256r1Signature2019,
}

const SUITES: [Suite; 5] = [
    Suite::EcdsaRdfc2019,
    Suite::EddsaRdfc2022,
    Suite::Ed25519Signature2018,
    Suite::Ed25519Signature2020,
    Suite::EcdsaSecp256r1Signature2019,
];

impl Suite {
    fn any(self) -> AnySuite {
        match self {
            Self::EcdsaRdfc2019 => AnySuite::EcdsaRdfc2019,
            Self::EddsaRdfc2022 => AnySuite::EdDsaRdfc2022,
            Self::Ed25519Signature2018 => AnySuite::Ed25519Signature2018,
            Self::Ed25519Signature2020 => AnySuite::Ed25519Signature2020,
            Self::EcdsaSecp256r1Signature2019 => AnySuite::EcdsaSecp256r1Signature2019,
        }
    }

    fn key(self) -> JWK {
        match self {
            Self::EcdsaRdfc2019 | Self::EcdsaSecp256r1Signature2019 => JWK::generate_p256(),
            _ => JWK::generate_ed25519().unwrap(),
        }
    }

    fn credentials_context(self) -> &'static str {
        match self {
            Self::EcdsaRdfc2019 | Self::EddsaRdfc2022 => "https://www.w3.org/ns/credentials/v2",
            _ => "https://www.w3.org/2018/credentials/v1",
        }
    }
}

/// Which proof date a case is about.
#[derive(Clone, Copy, Debug)]
enum Date {
    Created,
    Expires,
}

impl Date {
    fn key(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Expires => "expires",
        }
    }

    fn iri(self) -> &'static str {
        match self {
            Self::Created => DC_CREATED,
            Self::Expires => SEC_EXPIRATION,
        }
    }

    fn value(self) -> &'static str {
        match self {
            Self::Created => CREATED,
            Self::Expires => EXPIRES,
        }
    }

    /// A date at which the proof is outside its validity period because of
    /// this date.
    fn outside(self) -> &'static str {
        match self {
            Self::Created => BEFORE_CREATION,
            Self::Expires => AFTER_EXPIRY,
        }
    }
}

/// Another JSON key for the same proof property.
#[derive(Clone, Copy, Debug)]
enum Rename {
    FullIriTyped,
    FullIriString,
    CompactIri,
    ProofContextAlias,
    Nest,
    NestAlias,
}

const RENAMES: [Rename; 6] = [
    Rename::FullIriTyped,
    Rename::FullIriString,
    Rename::CompactIri,
    Rename::ProofContextAlias,
    Rename::Nest,
    Rename::NestAlias,
];

/// Adds `entry` to the proof's own `@context`.
fn add_proof_context(proof: &mut Map<String, Value>, entry: Value) {
    let context = match proof.remove("@context") {
        None => entry,
        Some(Value::Array(mut items)) => {
            items.push(entry);
            Value::Array(items)
        }
        Some(other) => json!([other, entry]),
    };
    proof.insert("@context".to_owned(), context);
}

impl Rename {
    /// Moves `date` from its own key to another key that expands to the same
    /// property.
    fn apply(self, proof: &mut Map<String, Value>, date: Date) {
        let value = proof.remove(date.key()).expect("proof date");
        let typed = json!({ "@type": XSD_DATE_TIME, "@value": value });
        match self {
            Self::FullIriTyped => {
                proof.insert(date.iri().to_owned(), typed);
            }
            Self::FullIriString => {
                proof.insert(date.iri().to_owned(), value);
            }
            Self::CompactIri => {
                let (prefix, iri, suffix) = match date {
                    Date::Created => ("dcterms", "http://purl.org/dc/terms/", "created"),
                    Date::Expires => ("sec", "https://w3id.org/security#", "expiration"),
                };
                add_proof_context(proof, json!({ prefix: iri }));
                proof.insert(format!("{prefix}:{suffix}"), typed);
            }
            Self::ProofContextAlias => {
                add_proof_context(
                    proof,
                    json!({ "when": { "@id": date.iri(), "@type": XSD_DATE_TIME } }),
                );
                proof.insert("when".to_owned(), value);
            }
            Self::Nest => {
                proof.insert("@nest".to_owned(), json!({ date.key(): value }));
            }
            Self::NestAlias => {
                add_proof_context(proof, json!({ "nested": "@nest" }));
                proof.insert("nested".to_owned(), json!({ date.key(): value }));
            }
        }
    }
}

/// Signs a document with `suite`, with a proof created at [`CREATED`] that
/// expires at [`EXPIRES`], plus the given extra proof properties.
async fn sign(suite: Suite, extra: Map<String, Value>) -> Signed {
    try_sign(suite, extra).await.unwrap()
}

/// Like [`sign`], but returns the signing error.
async fn try_sign(
    suite: Suite,
    extra: Map<String, Value>,
) -> Result<Signed, ssi_claims_core::SignatureError> {
    let jwk = suite.key();
    let vm = DIDKey::generate_url(&jwk).unwrap();
    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());

    let document: DataIntegrityDocument = serde_json::from_value(json!({
        "@context": [suite.credentials_context()],
        "type": ["VerifiableCredential"],
        "issuer": vm.did().as_str(),
        "credentialSubject": { "id": "did:example:subject" }
    }))
    .unwrap();

    let mut options = ProofOptions::from_method(ReferenceOrOwned::Reference(vm.into_iri()));
    options.created = Some(CREATED.parse().unwrap());
    options.expires = Some(EXPIRES.parse().unwrap());
    for (key, value) in extra {
        options
            .extra_properties
            .insert(key, serde_json::from_value(value).unwrap());
    }

    suite
        .any()
        .sign(
            document,
            &resolver,
            SingleSecretSigner::new(jwk).into_local(),
            options,
        )
        .await
}

/// Applies `edit` to the JSON of the first proof of `signed`.
fn edit_proof(signed: &Signed, edit: impl FnOnce(&mut Map<String, Value>)) -> Signed {
    let mut json = serde_json::to_value(signed).unwrap();
    let proof = match json.get_mut("proof").unwrap() {
        Value::Array(proofs) => proofs[0].as_object_mut().unwrap(),
        proof => proof.as_object_mut().unwrap(),
    };
    edit(proof);
    serde_json::from_value(json).unwrap()
}

async fn verify_at(signed: &Signed, now: &str) -> Outcome {
    let resolver = VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());
    signed
        .verify(VerificationParameters::from_resolver(resolver).with_date_time(date(now)))
        .await
}

fn is_refused(outcome: &Outcome) -> bool {
    !matches!(outcome, Ok(Ok(())))
}

/// Whether the proof was refused because of its dates, not its signature.
fn is_date_refusal(outcome: &Outcome) -> bool {
    match outcome {
        Ok(Err(Invalid::Proof(InvalidProof::Expired { .. } | InvalidProof::Premature { .. }))) => {
            true
        }
        Err(e) => e.to_string().contains("date does not match"),
        _ => false,
    }
}

#[async_std::test]
async fn unedited_proofs_verify_within_their_validity_period() {
    for suite in SUITES {
        let signed = sign(suite, Map::new()).await;
        assert!(
            matches!(verify_at(&signed, WITHIN).await, Ok(Ok(()))),
            "{suite:?}"
        );
        assert!(
            matches!(
                verify_at(&signed, AFTER_EXPIRY).await,
                Ok(Err(Invalid::Proof(InvalidProof::Expired { .. })))
            ),
            "{suite:?}"
        );
        assert!(
            matches!(
                verify_at(&signed, BEFORE_CREATION).await,
                Ok(Err(Invalid::Proof(InvalidProof::Premature { .. })))
            ),
            "{suite:?}"
        );
    }
}

/// A date moved to another key that expands to the same property is still
/// checked, or the proof is refused.
#[async_std::test]
async fn renamed_proof_dates_are_refused() {
    let mut accepted = Vec::new();
    for suite in SUITES {
        let signed = sign(suite, Map::new()).await;
        for date in [Date::Created, Date::Expires] {
            for rename in RENAMES {
                let edited = edit_proof(&signed, |proof| rename.apply(proof, date));
                let outcome = verify_at(&edited, date.outside()).await;
                if !is_date_refusal(&outcome) {
                    accepted.push(format!("{suite:?} {date:?} {rename:?}"));
                }
            }
        }
    }
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

/// A configuration with a second value for a date, under another key, is
/// neither signed nor verified: signing and verification expand the
/// configuration the same way.
#[async_std::test]
async fn second_signed_date_is_refused() {
    for suite in SUITES {
        for (date, other) in [
            (Date::Created, "2024-01-01T00:00:00Z"),
            (Date::Expires, "2025-01-10T00:00:00Z"),
        ] {
            let extra = Map::from_iter([(
                date.iri().to_owned(),
                json!({ "@type": XSD_DATE_TIME, "@value": other }),
            )]);
            match try_sign(suite, extra).await {
                Err(_) => (),
                Ok(signed) => {
                    let outcome = verify_at(&signed, WITHIN).await;
                    assert!(is_refused(&outcome), "{suite:?} {date:?}: {outcome:?}");
                }
            }
        }
    }
}

/// A copy of a date under another key with the same value describes the same
/// proof, so the proof verifies within its period and expires as usual.
#[async_std::test]
async fn same_date_under_two_keys() {
    for suite in SUITES {
        for date in [Date::Created, Date::Expires] {
            let signed = sign(suite, Map::new()).await;
            let edited = edit_proof(&signed, |proof| {
                proof.insert(
                    date.iri().to_owned(),
                    json!({ "@type": XSD_DATE_TIME, "@value": date.value() }),
                );
            });
            assert!(
                matches!(verify_at(&edited, WITHIN).await, Ok(Ok(()))),
                "{suite:?} {date:?}"
            );
            assert!(
                is_refused(&verify_at(&edited, date.outside()).await),
                "{suite:?} {date:?}"
            );
        }
    }
}

/// A node in `@included` with the proof's own id adds its dates to the proof.
#[async_std::test]
async fn date_in_included_node_with_the_proof_id() {
    for suite in [Suite::EcdsaRdfc2019, Suite::EddsaRdfc2022] {
        let extra = Map::from_iter([("id".to_owned(), json!("urn:example:proof"))]);
        let signed = sign(suite, extra).await;
        assert!(
            matches!(verify_at(&signed, WITHIN).await, Ok(Ok(()))),
            "{suite:?}"
        );
        for date in [Date::Created, Date::Expires] {
            let edited = edit_proof(&signed, |proof| {
                let value = proof.remove(date.key()).unwrap();
                proof.insert(
                    "@included".to_owned(),
                    json!([{
                        "@id": "urn:example:proof",
                        date.iri(): { "@type": XSD_DATE_TIME, "@value": value }
                    }]),
                );
            });
            let outcome = verify_at(&edited, date.outside()).await;
            assert!(is_date_refusal(&outcome), "{suite:?} {date:?}: {outcome:?}");
        }
    }
}

/// A proof `@context` that gives `created` or `expires` another meaning:
/// the proof's own field is still checked.
#[async_std::test]
async fn proof_context_that_redefines_a_date_term() {
    for suite in [Suite::EcdsaRdfc2019, Suite::Ed25519Signature2020] {
        for date in [Date::Created, Date::Expires] {
            let jwk = suite.key();
            let vm = DIDKey::generate_url(&jwk).unwrap();
            let resolver =
                VerificationMethodDIDResolver::<_, AnyMethod>::new(AnyDidMethod::default());
            let document: DataIntegrityDocument = serde_json::from_value(json!({
                "@context": [suite.credentials_context()],
                "type": ["VerifiableCredential"],
                "issuer": vm.did().as_str(),
                "credentialSubject": { "id": "did:example:subject" }
            }))
            .unwrap();
            let mut options = ProofOptions::from_method(ReferenceOrOwned::Reference(vm.into_iri()));
            options.created = Some(CREATED.parse().unwrap());
            options.expires = Some(EXPIRES.parse().unwrap());
            options.context = Some(
                serde_json::from_value(json!({
                    date.key(): { "@id": "https://example.org/otherDate" }
                }))
                .unwrap(),
            );
            let signed = suite
                .any()
                .sign(
                    document,
                    &resolver,
                    SingleSecretSigner::new(jwk).into_local(),
                    options,
                )
                .await;
            if let Ok(signed) = signed {
                let outcome = verify_at(&signed, date.outside()).await;
                assert!(is_refused(&outcome), "{suite:?} {date:?}: {outcome:?}");
            }
        }
    }
}
