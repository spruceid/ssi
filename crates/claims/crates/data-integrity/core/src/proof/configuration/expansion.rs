use ::linked_data::{LinkedDataResource, LinkedDataSubject};
use iref::IriBuf;
use linked_data::LinkedData;
use rdf_types::{
    dataset::{BTreeGraph, IndexedBTreeDataset, PatternMatchingDataset},
    interpretation::{ReverseTermInterpretation, WithGenerator},
    vocabulary::IriVocabulary,
    Id, InterpretationMut, LexicalQuad, Quad, Term, Triple, Vocabulary, VocabularyMut,
};
use serde::Serialize;
use ssi_core::Lexical;
use ssi_json_ld::{
    CompactJsonLd, Expandable, ExpandedDocument, JsonLdError, JsonLdLoaderProvider,
    JsonLdNodeObject, JsonLdObject, JsonLdTypes, Loader,
};
use ssi_rdf::{urdna2015, Interpretation, IntoNQuads, LdEnvironment};
use std::{borrow::Cow, hash::Hash};

use crate::{suite::SerializeCryptographicSuite, CryptographicSuite, ProofConfigurationRef};

impl<'a, S: CryptographicSuite> ProofConfigurationRef<'a, S> {
    pub fn embed<'d>(
        self,
        document: &'d impl JsonLdNodeObject,
    ) -> EmbeddedProofConfigurationRef<'d, 'a, S> {
        EmbeddedProofConfigurationRef {
            context: document.json_ld_context(),
            type_: document.json_ld_type(),
            proof: self,
        }
    }

    pub async fn expand(
        self,
        environment: &impl JsonLdLoaderProvider,
        document: &impl JsonLdNodeObject,
    ) -> Result<ExpandedProofConfiguration, ConfigurationExpansionError>
    where
        S: SerializeCryptographicSuite,
    {
        let created = self.created.map(lexical_form);
        let expires = self.expires.map(lexical_form);
        let embedded = self.embed(document);
        let expanded = embedded.expand(environment.loader()).await?;
        let mut interpretation = WithGenerator::new((), ssi_rdf::generator::Blank::new());
        let configuration = expanded.extract(&mut (), &mut interpretation)?;
        configuration.check_date("created", DC_CREATED, created.as_deref())?;
        configuration.check_date("expires", SEC_EXPIRATION, expires.as_deref())?;
        Ok(configuration)
    }
}

/// Property of the proof's `created` date.
const DC_CREATED: &str = "http://purl.org/dc/terms/created";

/// Property of the proof's `expires` date.
const SEC_EXPIRATION: &str = "https://w3id.org/security#expiration";

/// Lexical form of a proof date, as it appears in the expanded configuration.
fn lexical_form(date: &Lexical<xsd_types::DateTimeStamp>) -> String {
    match serde_json::to_value(date) {
        Ok(serde_json::Value::String(s)) => s,
        _ => date.to_string(),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigurationExpansionError {
    #[error("JSON-LD expansion failed: {0}")]
    Expansion(#[from] JsonLdError),

    #[error(transparent)]
    IntoQuads(#[from] ::linked_data::IntoQuadsError),

    #[error("missing proof configuration")]
    MissingProof,

    #[error("missing proof configuration value")]
    InvalidProofValue,

    #[error("invalid proof type")]
    InvalidProofType,

    #[error("missing proof configuration graph")]
    MissingProofGraph,

    #[error("invalid JSON-LD context")]
    InvalidContext,

    /// The expanded proof configuration gives the proof a `created` or
    /// `expires` date that is not the value of the proof's own field, or does
    /// not include the field's date.
    #[error("proof `{0}` date does not match the signed proof configuration")]
    DateMismatch(&'static str),
}

#[derive(Serialize)]
#[serde(bound = "S: SerializeCryptographicSuite")]
pub struct EmbeddedProofConfigurationRef<'d, 'a, S: CryptographicSuite> {
    #[serde(rename = "@context", default, skip_serializing_if = "Option::is_none")]
    context: Option<Cow<'d, ssi_json_ld::syntax::Context>>,

    #[serde(rename = "type", skip_serializing_if = "JsonLdTypes::is_empty")]
    type_: JsonLdTypes<'d>,

    proof: ProofConfigurationRef<'a, S>,
}

impl<S: CryptographicSuite> JsonLdObject for EmbeddedProofConfigurationRef<'_, '_, S> {
    fn json_ld_context(&'_ self) -> Option<Cow<'_, ssi_json_ld::syntax::Context>> {
        self.context.as_deref().map(Cow::Borrowed)
    }
}

impl<S: CryptographicSuite> JsonLdNodeObject for EmbeddedProofConfigurationRef<'_, '_, S> {
    fn json_ld_type(&'_ self) -> JsonLdTypes<'_> {
        self.type_.reborrow()
    }
}

impl<S: SerializeCryptographicSuite> Expandable for EmbeddedProofConfigurationRef<'_, '_, S> {
    type Error = ConfigurationExpansionError;
    type Expanded<I, V>
        = ExpandedEmbeddedProofConfiguration<V::Iri, V::BlankId>
    where
        I: Interpretation,
        V: VocabularyMut,
        V::Iri: LinkedDataResource<I, V> + LinkedDataSubject<I, V>,
        V::BlankId: LinkedDataResource<I, V> + LinkedDataSubject<I, V>;

    async fn expand_with<I, V>(
        &self,
        ld: &mut LdEnvironment<V, I>,
        loader: &impl Loader,
    ) -> Result<Self::Expanded<I, V>, Self::Error>
    where
        I: Interpretation,
        V: VocabularyMut,
        V::Iri: Clone + Eq + Hash + LinkedDataResource<I, V> + LinkedDataSubject<I, V>,
        V::BlankId: Clone + Eq + Hash + LinkedDataResource<I, V> + LinkedDataSubject<I, V>,
    {
        let json = json_syntax::to_value(self).unwrap();
        let mut expanded = CompactJsonLd(json).expand_with(ld, loader).await?;
        expanded.canonicalize();
        Ok(ExpandedEmbeddedProofConfiguration(expanded))
    }
}

pub struct ExpandedEmbeddedProofConfiguration<I, B>(ssi_json_ld::ExpandedDocument<I, B>);

impl<I, B> ExpandedEmbeddedProofConfiguration<I, B>
where
    I: Clone + Eq + Hash,
    B: Clone + Eq + Hash,
{
    pub fn extract<V, R>(
        self,
        vocabulary: &mut V,
        interpretation: &mut R,
    ) -> Result<ExpandedProofConfiguration, ConfigurationExpansionError>
    where
        R: InterpretationMut<V>
            + ReverseTermInterpretation<Iri = I, BlankId = B, Literal = V::Literal>,
        R::Resource: Clone,
        V: VocabularyMut<Iri = I, BlankId = B>,
        I: LinkedDataResource<R, V> + LinkedDataSubject<R, V>,
        B: LinkedDataResource<R, V> + LinkedDataSubject<R, V>,
    {
        match self.0.into_main_node() {
            Some(node) => {
                // Get the proof type IRI.
                let proof_prop = ssi_json_ld::Id::iri(
                    vocabulary
                        .get(ssi_security::PROOF)
                        .ok_or(ConfigurationExpansionError::MissingProof)?,
                );
                let proof_type = match node.get_any(&proof_prop) {
                    Some(proof) => match proof.as_node() {
                        Some(proof) => match &proof.graph {
                            Some(proof_graph) => match proof_graph.first() {
                                Some(proof) => match proof.as_node() {
                                    Some(proof) => match proof.types() {
                                        [ssi_json_ld::Id::Valid(Id::Iri(iri))] => {
                                            Ok(vocabulary.iri(iri).unwrap().to_owned())
                                        }
                                        _ => Err(ConfigurationExpansionError::InvalidProofType),
                                    },
                                    None => Err(ConfigurationExpansionError::InvalidProofValue),
                                },
                                None => Err(ConfigurationExpansionError::MissingProof),
                            },
                            None => Err(ConfigurationExpansionError::InvalidProofValue),
                        },
                        None => Err(ConfigurationExpansionError::InvalidProofValue),
                    },
                    None => Err(ConfigurationExpansionError::MissingProof),
                }?;

                let (subject, quads) = ::linked_data::to_lexical_subject_quads_with(
                    vocabulary,
                    interpretation,
                    None,
                    &node,
                )?;

                let subject = Term::Id(subject);

                let mut dataset: IndexedBTreeDataset = quads
                    .into_iter()
                    .map(|q| Quad(Term::Id(q.0), Term::iri(q.1), q.2, q.3.map(Term::Id)))
                    .collect();

                let proof_prop = Term::iri(ssi_security::PROOF.to_owned());
                match dataset.quad_objects(None, &subject, &proof_prop).next() {
                    Some(Term::Id(proof_id)) => {
                        let proof_id = Term::Id(proof_id.clone());
                        match dataset.remove_graph(Some(&proof_id)) {
                            Some(graph) => Ok(ExpandedProofConfiguration {
                                type_iri: proof_type,
                                graph,
                            }),
                            None => Err(ConfigurationExpansionError::MissingProofGraph),
                        }
                    }
                    Some(Term::Literal(_)) => Err(ConfigurationExpansionError::InvalidProofValue),
                    None => Err(ConfigurationExpansionError::MissingProof),
                }
            }
            None => Err(ConfigurationExpansionError::InvalidContext),
        }
    }
}

impl<I: Interpretation, V: Vocabulary> LinkedData<I, V>
    for ExpandedEmbeddedProofConfiguration<V::Iri, V::BlankId>
where
    ExpandedDocument<V::Iri, V::BlankId>: LinkedData<I, V>,
{
    fn visit<S>(&self, visitor: S) -> Result<S::Ok, S::Error>
    where
        S: linked_data::Visitor<I, V>,
    {
        self.0.visit(visitor)
    }
}

/// Linked-Data proof configuration.
pub struct ExpandedProofConfiguration {
    pub type_iri: IriBuf,
    pub graph: BTreeGraph,
}

impl ExpandedProofConfiguration {
    /// Checks that every value of `property` in the proof configuration, on
    /// any node, is a literal with the lexical form `expected`, and that there
    /// is at least one, or none when `expected` is `None`.
    ///
    /// The proof's validity period is checked on its parsed `created` and
    /// `expires` fields; this keeps those fields equal to the dates that the
    /// signature covers, whatever JSON key or context produced them.
    fn check_date(
        &self,
        name: &'static str,
        property: &str,
        expected: Option<&str>,
    ) -> Result<(), ConfigurationExpansionError> {
        let matches = |object: &Term| match (object, expected) {
            (Term::Literal(literal), Some(expected)) => literal.value == expected,
            _ => false,
        };

        let mut found = false;
        for Triple(_, predicate, object) in self.graph.iter() {
            if matches!(predicate, Term::Id(Id::Iri(iri)) if iri.as_str() == property) {
                if !matches(object) {
                    return Err(ConfigurationExpansionError::DateMismatch(name));
                }
                found = true;
            }
        }

        if found == expected.is_some() {
            Ok(())
        } else {
            Err(ConfigurationExpansionError::DateMismatch(name))
        }
    }

    /// Returns the quads of the proof configuration, in canonical form.
    pub fn quads(&self) -> impl '_ + Iterator<Item = LexicalQuad> {
        let quads = self.graph.iter().map(|Triple(s, p, o)| {
            Quad(
                s.as_lexical_term_ref().into_id().unwrap(),
                p.as_lexical_term_ref().into_iri().unwrap(),
                o.as_lexical_term_ref(),
                None,
            )
        });

        urdna2015::normalize(quads)
    }

    /// Returns the quads of the proof configuration, in canonical form.
    pub fn nquads_lines(&self) -> Vec<String> {
        self.quads().into_nquads_lines()
    }

    /// Returns the quads of the proof configuration, in canonical form.
    pub fn nquads(&self) -> String {
        self.quads().into_nquads()
    }
}

#[cfg(test)]
mod tests {
    use rdf_types::{BlankIdBuf, Literal, LiteralType};

    use super::*;

    fn iri(iri: &str) -> IriBuf {
        IriBuf::new(iri.to_owned()).unwrap()
    }

    fn configuration(dates: &[&str]) -> ExpandedProofConfiguration {
        let proof = || Id::Blank(BlankIdBuf::from_suffix("proof").unwrap());
        ExpandedProofConfiguration {
            type_iri: iri("https://w3id.org/security#DataIntegrityProof"),
            graph: dates
                .iter()
                .map(|date| {
                    Triple(
                        Term::Id(proof()),
                        Term::Id(Id::Iri(iri("https://w3id.org/security#expiration"))),
                        Term::Literal(Literal::new(
                            (*date).to_owned(),
                            LiteralType::Any(iri("http://www.w3.org/2001/XMLSchema#dateTime")),
                        )),
                    )
                })
                .collect(),
        }
    }

    #[test]
    fn checked_date_must_be_in_the_configuration() {
        const DATE: &str = "2025-02-01T00:00:00Z";
        const OTHER: &str = "2026-02-01T00:00:00Z";

        for (signed, field, accepted) in [
            (&[DATE][..], Some(DATE), true),
            (&[][..], None, true),
            (&[DATE][..], None, false),
            (&[DATE][..], Some(OTHER), false),
            (&[DATE, OTHER][..], Some(DATE), false),
            // The signature does not cover the field's date.
            (&[][..], Some(DATE), false),
        ] {
            let result = configuration(signed).check_date("expires", SEC_EXPIRATION, field);
            assert_eq!(result.is_ok(), accepted, "{signed:?}, {field:?}");
        }
    }
}
