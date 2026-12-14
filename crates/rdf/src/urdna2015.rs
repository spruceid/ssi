//! URDNA2015 canonicalization algorithm implementation.
//!
//! Canonicalization is bounded by [`Limits`]: RDFC-1.0 requires implementations
//! to stop with an error on datasets that are too complex to canonicalize
//! (<https://www.w3.org/TR/rdf-canon/#canon-algo-algo>,
//! <https://www.w3.org/TR/rdf-canon/#dataset-poisoning>).
use std::collections::BTreeMap as Map;
use std::collections::HashSet;
use std::fmt;

use indexmap::IndexMap;
use rdf_types::BlankId;
use rdf_types::BlankIdBuf;
use rdf_types::Id;
use rdf_types::LexicalQuad;
use rdf_types::LexicalQuadRef;

use ssi_crypto::hashes::sha256::sha256;

use crate::{IntoNQuads, NQuadsStatement};

/// Bounds on the work done by one canonicalization.
///
/// Work is counted in units: one per call to [`hash_n_degree_quads`] and one per
/// quad mentioning the blank node it hashes, plus, for every permutation it
/// tries, one per related blank node and one per identifier in the temporary
/// issuer it copies (the copy dominates the cost of a permutation once many
/// identifiers have been issued).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum number of work units for one canonicalization.
    pub max_work: u64,

    /// Maximum nesting of recursive [`hash_n_degree_quads`] calls.
    ///
    /// Bounds stack usage independently of `max_work`.
    pub max_depth: usize,
}

impl Limits {
    /// Default limits.
    ///
    /// Every RDFC-1.0 / URDNA2015 conformance test that is expected to succeed
    /// fits with ample margin, and so do credentials with many repeated
    /// structures; exhausting the work budget takes a fraction of a second.
    pub const DEFAULT: Self = Self {
        max_work: DEFAULT_MAX_WORK,
        max_depth: DEFAULT_MAX_DEPTH,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const DEFAULT_MAX_WORK: u64 = 100_000;
const DEFAULT_MAX_DEPTH: usize = 64;

/// The dataset is too complex to canonicalize within the given [`Limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TooComplex {
    /// More than `max_work` work units would be needed.
    Work { max_work: u64 },

    /// Hash N-Degree Quads would recurse deeper than `max_depth`.
    Depth { max_depth: usize },
}

impl fmt::Display for TooComplex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Work { max_work } => write!(
                f,
                "RDF dataset too complex to canonicalize: more than {max_work} work units needed"
            ),
            Self::Depth { max_depth } => write!(
                f,
                "RDF dataset too complex to canonicalize: blank node recursion deeper than {max_depth}"
            ),
        }
    }
}

impl std::error::Error for TooComplex {}

/// Work spent so far by one canonicalization, checked against its [`Limits`].
#[derive(Debug, Clone)]
pub struct WorkBudget {
    limits: Limits,
    work: u64,
    depth: usize,
}

impl WorkBudget {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            work: 0,
            depth: 0,
        }
    }

    /// Work units spent so far.
    pub fn work(&self) -> u64 {
        self.work
    }

    fn ensure_affordable(&self, units: u64) -> Result<(), TooComplex> {
        if self.work.saturating_add(units) > self.limits.max_work {
            Err(TooComplex::Work {
                max_work: self.limits.max_work,
            })
        } else {
            Ok(())
        }
    }

    fn spend(&mut self, units: usize) -> Result<(), TooComplex> {
        self.work = self.work.saturating_add(units as u64);
        if self.work > self.limits.max_work {
            Err(TooComplex::Work {
                max_work: self.limits.max_work,
            })
        } else {
            Ok(())
        }
    }
}

/// Lower bound of the work units needed to try every permutation of `n`
/// items: `n! * n`, saturating.
fn permutations_cost(n: usize) -> u64 {
    (2..=n as u64).fold(n as u64, |cost, k| cost.saturating_mul(k))
}

impl Default for WorkBudget {
    fn default() -> Self {
        Self::new(Limits::DEFAULT)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlankIdPosition {
    Subject,
    Object,
    Graph,
}

impl BlankIdPosition {
    pub fn into_char(self) -> char {
        match self {
            Self::Subject => 's',
            Self::Object => 'o',
            Self::Graph => 'g',
        }
    }
}

impl From<BlankIdPosition> for char {
    fn from(p: BlankIdPosition) -> Self {
        p.into_char()
    }
}

impl fmt::Display for BlankIdPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.into_char().fmt(f)
    }
}

pub trait BlankNodeComponents<'a> {
    fn blank_node_components(&self) -> Vec<&'a BlankId>;

    fn blank_node_components_with_position(&self) -> Vec<(&'a BlankId, BlankIdPosition)>;
}

pub trait BlankNodeComponentsMut {
    fn blank_node_components_mut(&mut self) -> Vec<&mut BlankIdBuf>;
}

impl<'a> BlankNodeComponents<'a> for LexicalQuadRef<'a> {
    fn blank_node_components(&self) -> Vec<&'a BlankId> {
        self.blank_node_components_with_position()
            .into_iter()
            .map(|(label, _position)| label)
            .collect()
    }

    fn blank_node_components_with_position(&self) -> Vec<(&'a BlankId, BlankIdPosition)> {
        let mut labels = Vec::new();
        if let rdf_types::Subject::Blank(label) = self.0 {
            labels.push((label, BlankIdPosition::Subject))
        }
        if let rdf_types::Object::Id(Id::Blank(label)) = self.2 {
            labels.push((label, BlankIdPosition::Object))
        }
        if let Some(rdf_types::GraphLabel::Blank(label)) = self.3 {
            labels.push((label, BlankIdPosition::Graph))
        }
        labels
    }
}

impl BlankNodeComponentsMut for LexicalQuad {
    fn blank_node_components_mut(&mut self) -> Vec<&mut BlankIdBuf> {
        let mut labels: Vec<&mut BlankIdBuf> = Vec::new();
        if let rdf_types::Subject::Blank(label) = &mut self.0 {
            labels.push(label)
        }
        if let rdf_types::Object::Id(Id::Blank(label)) = &mut self.2 {
            labels.push(label)
        }
        if let Some(rdf_types::GraphLabel::Blank(label)) = &mut self.3 {
            labels.push(label)
        }
        labels
    }
}

/// <https://www.w3.org/TR/rdf-canon/#normalization-state>
#[derive(Debug, Clone)]
pub struct NormalizationState<'a> {
    pub blank_node_to_quads: Map<&'a BlankId, Vec<LexicalQuadRef<'a>>>,
    pub hash_to_blank_nodes: Map<String, Vec<&'a BlankId>>,
    pub canonical_issuer: IdentifierIssuer,
    /// Hash First Degree Quads results, which depend only on the dataset.
    pub first_degree_hashes: Map<BlankIdBuf, String>,
}

/// <https://www.w3.org/TR/rdf-canon/#dfn-identifier-issuer>  
/// <https://www.w3.org/TR/rdf-canon/#blank-node-identifier-issuer-state>
#[derive(Debug, Clone)]
pub struct IdentifierIssuer {
    pub identifier_prefix: String,
    pub identifier_counter: u64,
    pub issued_identifiers: IndexMap<BlankIdBuf, BlankIdBuf>,
}

impl IdentifierIssuer {
    pub fn new(prefix: String) -> Self {
        Self {
            identifier_prefix: prefix,
            identifier_counter: 0,
            issued_identifiers: IndexMap::new(),
        }
    }
    pub fn find_issued_identifier(&self, existing_identifier: &BlankId) -> Option<&BlankId> {
        self.issued_identifiers
            .get(existing_identifier)
            .map(BlankIdBuf::as_blank_id_ref)
    }
}

#[derive(Debug, Clone)]
pub struct HashNDegreeQuadsOutput {
    pub hash: String,
    pub issuer: IdentifierIssuer,
}

fn digest_to_lowerhex(digest: &[u8]) -> String {
    use fmt::Write;
    digest.iter().fold(String::new(), |mut s, byte| {
        let _ = write!(s, "{byte:02x}");
        s
    })
}

/// <https://www.w3.org/TR/rdf-canon/#hash-1d-quads>
///
/// Each blank node's hash is computed once and kept in `normalization_state`.
pub fn hash_first_degree_quads(
    normalization_state: &mut NormalizationState,
    reference_blank_node_identifier: &BlankId,
) -> String {
    if let Some(hash) = normalization_state
        .first_degree_hashes
        .get(reference_blank_node_identifier)
    {
        return hash.clone();
    }
    // https://www.w3.org/TR/rdf-canon/#algorithm-1
    // 1
    let mut nquads: Vec<String> = Vec::new();
    // 2
    if let Some(quads) = normalization_state
        .blank_node_to_quads
        .get(reference_blank_node_identifier)
    {
        // 3
        for quad in quads {
            // 3.1
            let mut quad: LexicalQuad = quad.into_owned();
            // 3.1.1
            for label in quad.blank_node_components_mut() {
                // 3.1.1.1
                let suffix = if label == reference_blank_node_identifier {
                    "a"
                } else {
                    "z"
                };
                // A one-letter suffix is always a valid blank node label.
                #[allow(clippy::unwrap_used)]
                let placeholder = BlankIdBuf::from_suffix(suffix).unwrap();
                *label = placeholder;
            }
            let nquad = NQuadsStatement(&quad).to_string();
            nquads.push(nquad);
        }
    }
    // 4
    nquads.sort();
    // 5
    let joined_nquads = nquads.join("");
    let nquads_digest = sha256(joined_nquads.as_bytes());
    let hash = digest_to_lowerhex(&nquads_digest);
    normalization_state
        .first_degree_hashes
        .insert(reference_blank_node_identifier.to_owned(), hash.clone());
    hash
}

/// Canonicalizes `quads` with the default [`Limits`].
///
/// <https://www.w3.org/TR/rdf-canon/>
pub fn normalize<'a, Q: IntoIterator<Item = LexicalQuadRef<'a>>>(
    quads: Q,
) -> Result<NormalizedQuads<'a, Q::IntoIter>, TooComplex>
where
    Q::IntoIter: Clone,
{
    normalize_with(quads, Limits::DEFAULT)
}

/// Canonicalizes `quads`, failing with [`TooComplex`] instead of exceeding
/// `limits`.
///
/// <https://www.w3.org/TR/rdf-canon/>
pub fn normalize_with<'a, Q: IntoIterator<Item = LexicalQuadRef<'a>>>(
    quads: Q,
    limits: Limits,
) -> Result<NormalizedQuads<'a, Q::IntoIter>, TooComplex>
where
    Q::IntoIter: Clone,
{
    let mut budget = WorkBudget::new(limits);
    // https://www.w3.org/TR/rdf-canon/#algorithm
    // 1
    let mut normalization_state = NormalizationState {
        blank_node_to_quads: Map::new(),
        hash_to_blank_nodes: Map::new(),
        canonical_issuer: IdentifierIssuer::new("_:c14n".to_string()),
        first_degree_hashes: Map::new(),
    };
    // 2
    let quads = quads.into_iter();
    for quad in quads.clone() {
        // 2.1
        for blank_node_identifier in quad.blank_node_components() {
            normalization_state
                .blank_node_to_quads
                .entry(blank_node_identifier)
                .or_default()
                .push(quad);
        }
    }
    // 3
    let mut non_normalized_identifiers: HashSet<&BlankId> = normalization_state
        .blank_node_to_quads
        .keys()
        .cloned()
        .collect();
    // 4
    let mut simple = true;
    // 5
    while simple {
        // 5.1
        simple = false;
        // 5.2
        normalization_state.hash_to_blank_nodes.clear();
        // 5.3
        for identifier in non_normalized_identifiers.iter() {
            // 5.3.1
            let hash = hash_first_degree_quads(&mut normalization_state, identifier);
            // 5.3.2
            normalization_state
                .hash_to_blank_nodes
                .entry(hash)
                .or_default()
                .push(identifier);
        }
        // 5.4
        let mut hashes_to_remove = Vec::new();
        for (hash, identifier_list) in normalization_state.hash_to_blank_nodes.iter() {
            // 5.4.1
            if identifier_list.len() > 1 {
                continue;
            }
            // 5.4.2
            let identifier = match identifier_list.iter().next() {
                Some(id) => id,
                None => continue,
            };
            // note: canonical issuer is not passed
            issue_identifier(&mut normalization_state.canonical_issuer, identifier);
            // 5.4.3
            non_normalized_identifiers.remove(identifier);
            // 5.4.4
            // Cannot remove while iterating
            hashes_to_remove.push(hash.clone());
            // 5.4.5
            simple = true;
        }
        for hash in hashes_to_remove {
            normalization_state.hash_to_blank_nodes.remove(&hash);
        }
        // 6
        // Clone normalization_state to avoid mutable borrow
        for (_hash, identifier_list) in normalization_state.hash_to_blank_nodes.clone() {
            // 6.1
            let mut hash_path_list: Vec<HashNDegreeQuadsOutput> = Vec::new();
            // 6.2
            for identifier in identifier_list {
                // 6.2.1
                if normalization_state
                    .canonical_issuer
                    .find_issued_identifier(identifier)
                    .is_some()
                {
                    continue;
                }
                // 6.2.2
                let mut temporary_issuer = IdentifierIssuer::new("_:b".to_string());
                // 6.2.3
                issue_identifier(&mut temporary_issuer, identifier);
                // 6.2.4
                hash_path_list.push(hash_n_degree_quads(
                    &mut normalization_state,
                    identifier,
                    &mut temporary_issuer,
                    &mut budget,
                )?);
            }
            // 6.3
            hash_path_list.sort_by(|a, b| a.hash.cmp(&b.hash));
            for result in hash_path_list {
                // 6.3.1
                let identifier_issuer = result.issuer;
                for (existing_identifier, _) in identifier_issuer.issued_identifiers {
                    issue_identifier(
                        &mut normalization_state.canonical_issuer,
                        &existing_identifier,
                    );
                }
            }
        }
    }
    // 7
    Ok(NormalizedQuads {
        quads,
        normalization_state,
    })
}

pub struct NormalizedQuads<'a, Q> {
    quads: Q,
    normalization_state: NormalizationState<'a>,
}

pub type NormalizingSubstitution = IndexMap<BlankIdBuf, BlankIdBuf>;

impl<'a, Q: Iterator<Item = LexicalQuadRef<'a>>> NormalizedQuads<'a, Q> {
    pub fn into_nquads_lines(self) -> Vec<String> {
        IntoNQuads::into_nquads_lines(self)
    }

    pub fn into_nquads(self) -> String {
        IntoNQuads::into_nquads(self)
    }

    pub fn into_substitution(mut self) -> NormalizingSubstitution {
        (&mut self).last(); // make sure all the quads have been normalized.
        self.normalization_state.canonical_issuer.issued_identifiers
    }
}

impl<'a, Q: Iterator<Item = LexicalQuadRef<'a>>> Iterator for NormalizedQuads<'a, Q> {
    type Item = LexicalQuad;

    fn next(&mut self) -> Option<Self::Item> {
        self.quads.next().map(|quad| {
            // 7.1
            let mut quad_copy = quad.into_owned();
            for label in quad_copy.blank_node_components_mut() {
                // `normalize_with` issues a canonical identifier to every
                // blank node of the dataset before returning.
                #[allow(clippy::unwrap_used)]
                let canonical_identifier = self
                    .normalization_state
                    .canonical_issuer
                    .find_issued_identifier(label)
                    .unwrap();
                *label = canonical_identifier.to_owned();
            }
            // 7.2
            quad_copy
        })
    }
}

/// <https://www.w3.org/TR/rdf-canon/#issue-identifier-algorithm>
pub fn issue_identifier(
    identifier_issuer: &mut IdentifierIssuer,
    existing_identifier: &BlankId,
) -> BlankIdBuf {
    // https://www.w3.org/TR/rdf-canon/#algorithm-0
    // 1
    if let Some(id) = identifier_issuer.find_issued_identifier(existing_identifier) {
        return id.to_owned();
    }
    // 2
    // The prefixes used here (`_:c14n`, `_:b`) followed by digits are valid
    // blank node labels.
    #[allow(clippy::unwrap_used)]
    let issued_identifier = BlankIdBuf::new(
        identifier_issuer.identifier_prefix.to_owned()
            + &identifier_issuer.identifier_counter.to_string(),
    )
    .unwrap();
    // 3
    identifier_issuer
        .issued_identifiers
        .insert(existing_identifier.to_owned(), issued_identifier.clone());
    // 4
    identifier_issuer.identifier_counter += 1;
    // 5
    issued_identifier
}

/// <https://www.w3.org/TR/rdf-canon/#hash-n-degree-quads>
///
/// Fails with [`TooComplex`] once `budget` is exhausted.
pub fn hash_n_degree_quads(
    normalization_state: &mut NormalizationState,
    identifier: &BlankId,
    issuer: &mut IdentifierIssuer,
    budget: &mut WorkBudget,
) -> Result<HashNDegreeQuadsOutput, TooComplex> {
    if budget.depth >= budget.limits.max_depth {
        return Err(TooComplex::Depth {
            max_depth: budget.limits.max_depth,
        });
    }
    budget.spend(1)?;
    budget.depth += 1;
    let result = hash_n_degree_quads_step(normalization_state, identifier, issuer, budget);
    budget.depth -= 1;
    result
}

fn hash_n_degree_quads_step(
    normalization_state: &mut NormalizationState,
    identifier: &BlankId,
    issuer: &mut IdentifierIssuer,
    budget: &mut WorkBudget,
) -> Result<HashNDegreeQuadsOutput, TooComplex> {
    let mut issuer = issuer;
    // https://www.w3.org/TR/rdf-canon/#algorithm-3
    let mut issuer_tmp: IdentifierIssuer;
    // 1
    let mut hash_to_related_blank_nodes: Map<String, Vec<&BlankId>> = Map::new();
    // 2
    if let Some(quads) = normalization_state
        .blank_node_to_quads
        .get(identifier)
        // Clone to prevent multiple mutable borrows of normalization state
        .cloned()
    {
        budget.spend(quads.len())?;
        // 3
        for quad in quads {
            // 3.1
            for (component, position) in quad.blank_node_components_with_position() {
                // Not checking for predicate since that cannot be a blank node identifier anyway
                if component != identifier {
                    // 3.1.1
                    let hash = hash_related_blank_node(
                        normalization_state,
                        component,
                        quad,
                        issuer,
                        position,
                    );
                    // 3.1.2
                    hash_to_related_blank_nodes
                        .entry(hash)
                        .or_default()
                        .push(component);
                }
            }
        }
    }
    // 4
    let mut data_to_hash = String::new();
    // 5
    // Using BTreeMap for sort by hash
    for (related_hash, blank_node_list) in hash_to_related_blank_nodes {
        // 5.1
        data_to_hash.push_str(&related_hash);
        // 5.2
        let mut chosen_path = String::new();
        // 5.3
        let mut chosen_issuer = None;
        // 5.4
        // Every permutation is tried and costs at least its length: give up
        // before starting if that alone exceeds the budget.
        budget.ensure_affordable(permutations_cost(blank_node_list.len()))?;
        let mut permutations = Permutations::new(blank_node_list.len());
        'permutations: while let Some(order) = permutations.next_order() {
            budget.spend(order.len() + issuer.issued_identifiers.len())?;
            let permutation = order
                .iter()
                .filter_map(|&i| blank_node_list.get(i).copied());
            // 5.4.1
            let mut issuer_copy = issuer.clone();
            // 5.4.2
            let mut path = String::new();
            // 5.4.3
            let mut recursion_list: Vec<BlankIdBuf> = Vec::new();
            // 5.4.4
            for related in permutation {
                // 5.4.4.1
                if let Some(canonical_identifier) = normalization_state
                    .canonical_issuer
                    .find_issued_identifier(related)
                {
                    path.push_str(canonical_identifier.as_str());
                // 5.4.4.2
                } else {
                    // 5.4.4.2.1
                    if issuer_copy.find_issued_identifier(related).is_none() {
                        recursion_list.push(related.to_owned());
                    }
                    // 5.4.4.2.2
                    path += &issue_identifier(&mut issuer_copy, related);
                }
                // 5.4.4.3
                if !chosen_path.is_empty() && path.len() >= chosen_path.len() && path > chosen_path
                {
                    continue 'permutations;
                }
            }
            // 5.4.5
            for related in recursion_list {
                // 5.4.5.1
                let result =
                    hash_n_degree_quads(normalization_state, &related, &mut issuer_copy, budget)?;
                // 5.4.5.2
                path.push_str(&issue_identifier(&mut issuer_copy, &related));
                // 5.4.5.3
                path.push('<');
                path.push_str(&result.hash);
                path.push('>');
                // 5.4.5.4
                issuer_copy = result.issuer;
                // 5.4.5.5
                if !chosen_path.is_empty() && path.len() >= chosen_path.len() && path > chosen_path
                {
                    continue 'permutations;
                }
            }
            // 5.4.6
            if chosen_path.is_empty() || path < chosen_path {
                chosen_path = path;
                chosen_issuer.replace(issuer_copy);
            }
        }
        // 5.5
        data_to_hash.push_str(&chosen_path);
        // 5.6
        // The first permutation is never skipped, so an issuer is always chosen.
        if let Some(chosen) = chosen_issuer {
            issuer_tmp = chosen;
            issuer = &mut issuer_tmp;
        }
    }
    // 6
    let digest = sha256(data_to_hash.as_bytes());
    let hash = digest_to_lowerhex(&digest);
    Ok(HashNDegreeQuadsOutput {
        hash,
        issuer: issuer.to_owned(),
    })
}

/// Index orders of a list of `n` items, produced one at a time.
///
/// Yields every permutation exactly once, in the order of
/// `combination::permutate`: the permutations of the first `n - 1` items in
/// their own order, each followed by item `n - 1` inserted at every position
/// from first to last, with `[0, 1]` before `[1, 0]` for two items.
/// When several permutations give the same path, the first one wins, so the
/// order decides the issued identifiers (and selective disclosure label maps);
/// it must stay the same across ssi versions.
struct Permutations {
    n: usize,
    /// `insert_at[m]` is where item `m` is inserted (`0..=m`), for `m >= 2`.
    insert_at: Vec<usize>,
    /// For two or more items: whether item 1 goes before item 0.
    swapped: bool,
    order: Vec<usize>,
    done: bool,
}

impl Permutations {
    fn new(n: usize) -> Self {
        Self {
            n,
            insert_at: vec![0; n.max(2)],
            swapped: false,
            order: Vec::with_capacity(n),
            done: false,
        }
    }

    fn next_order(&mut self) -> Option<&[usize]> {
        if self.done {
            return None;
        }
        self.order.clear();
        if self.n <= 1 {
            self.order.extend(0..self.n);
        } else {
            if self.swapped {
                self.order.extend([1, 0]);
            } else {
                self.order.extend([0, 1]);
            }
            for m in 2..self.n {
                self.order.insert(self.insert_at[m], m);
            }
        }
        self.advance();
        Some(&self.order)
    }

    /// Moves to the next permutation: the last item's position changes fastest.
    fn advance(&mut self) {
        let mut m = self.n;
        while m > 2 {
            m -= 1;
            if self.insert_at[m] < m {
                self.insert_at[m] += 1;
                return;
            }
            self.insert_at[m] = 0;
        }
        if self.n >= 2 && !self.swapped {
            self.swapped = true;
        } else {
            self.done = true;
        }
    }
}

/// <https://www.w3.org/TR/rdf-canon/#hash-related-blank-node>
pub fn hash_related_blank_node(
    normalization_state: &mut NormalizationState,
    related: &BlankId,
    quad: LexicalQuadRef,
    issuer: &mut IdentifierIssuer,
    position: BlankIdPosition,
) -> String {
    // https://www.w3.org/TR/rdf-canon/#algorithm-2
    // 1
    let identifier = match normalization_state
        .canonical_issuer
        .find_issued_identifier(related)
    {
        Some(id) => id.to_string(),
        None => match issuer.find_issued_identifier(related) {
            Some(id) => id.to_string(),
            None => hash_first_degree_quads(normalization_state, related),
        },
    };
    // 2
    let mut input = position.to_string();
    // 3
    if position != BlankIdPosition::Graph {
        input.push('<');
        input.push_str(quad.predicate().as_str());
        input.push('>');
    }
    // 4
    input += &identifier;
    // 5
    let digest = sha256(input.as_bytes());
    digest_to_lowerhex(&digest)
}

#[cfg(test)]
mod tests {
    use locspan::Meta;
    use nquads_syntax::Parse;

    use super::*;

    #[test]
    fn permutations_keep_the_order_of_combination() {
        for n in 0..=7 {
            let mut permutations = Permutations::new(n);
            let mut orders = Vec::new();
            while let Some(order) = permutations.next_order() {
                orders.push(order.to_vec());
            }
            let expected = if n == 0 {
                vec![vec![]]
            } else {
                combination::permutate::index(n)
            };
            assert_eq!(orders, expected, "n = {n}");
        }
    }

    #[test]
    /// <https://json-ld.github.io/rdf-dataset-canonicalization/tests/>
    fn normalization_test_suite() {
        use std::fs::{self};
        use std::path::PathBuf;
        let case = std::env::args().nth(2);
        // Example usage to run a single test case:
        //   cargo test normalization_test_suite -- test022
        let mut passed = 0;
        let mut total = 0;
        for entry in fs::read_dir("canonicalization/tests").unwrap() {
            let entry = entry.unwrap();
            let filename = entry.file_name().into_string().unwrap();
            if !filename.starts_with("test") || !filename.ends_with("-urdna2015.nq") {
                continue;
            }
            let num = &filename[0..7].to_string();
            if let Some(ref case) = case {
                if case != num {
                    continue;
                }
            }
            total += 1;
            let mut path = entry.path();
            let expected_str = fs::read_to_string(&path).unwrap();
            let in_file_name = num.to_string() + "-in.nq";
            path.set_file_name(PathBuf::from(in_file_name));
            let in_str = fs::read_to_string(&path).unwrap();
            let dataset = nquads_syntax::Document::parse_str(&in_str).unwrap();
            let stripped_dataset: Vec<_> = dataset
                .into_value()
                .into_iter()
                .map(Meta::into_value)
                .map(nquads_syntax::strip_quad)
                .collect();
            let normalized = normalize(
                stripped_dataset
                    .iter()
                    .map(LexicalQuad::as_lexical_quad_ref),
            )
            .unwrap()
            .into_nquads();
            if normalized == expected_str {
                passed += 1;
            } else {
                let changes = difference::Changeset::new(&normalized, &expected_str, "\n");
                eprintln!("test {}: failed. diff:\n{}", num, changes);
            }
        }
        assert!(total > 0);
        assert_eq!(passed, total);
    }
}
