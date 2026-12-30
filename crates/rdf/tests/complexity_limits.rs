//! Canonicalization limits (RDFC-1.0 §4.4.3, §7.1): datasets over [`Limits`]
//! fail with `TooComplex`, and the W3C tests that fit within the default limits
//! produce the expected output.
//!
//! `fixtures/rdfc10-test0*` are from the W3C RDFC-1.0 test suite
//! (<https://github.com/w3c/rdf-canon/tree/main/tests/rdfc10>, W3C test suite
//! license): tests 044–046 are positive evaluation tests, 074 is a negative one.

use locspan::Meta;
use nquads_syntax::Parse;
use ssi_rdf::{
    urdna2015::{normalize, normalize_with, Limits, TooComplex},
    LexicalQuad,
};

fn parse_nquads(src: &str) -> Vec<LexicalQuad> {
    nquads_syntax::Document::parse_str(src)
        .expect("valid n-quads")
        .0
        .into_iter()
        .map(Meta::into_value)
        .map(nquads_syntax::strip_quad)
        .collect()
}

fn canonicalize(quads: &[LexicalQuad]) -> Result<String, TooComplex> {
    Ok(normalize(quads.iter().map(LexicalQuad::as_lexical_quad_ref))?.into_nquads())
}

fn blank_node_quads(edges: impl IntoIterator<Item = (usize, usize)>) -> Vec<LexicalQuad> {
    let src: String = edges
        .into_iter()
        .map(|(s, o)| format!("_:e{s} <http://example.com/p> _:e{o} .\n"))
        .collect();
    parse_nquads(&src)
}

#[test]
fn w3c_tests_044_to_046_succeed() {
    for (input, expected) in [
        (
            include_str!("fixtures/rdfc10-test044-in.nq"),
            include_str!("fixtures/rdfc10-test044-rdfc10.nq"),
        ),
        (
            include_str!("fixtures/rdfc10-test045-in.nq"),
            include_str!("fixtures/rdfc10-test045-rdfc10.nq"),
        ),
        (
            include_str!("fixtures/rdfc10-test046-in.nq"),
            include_str!("fixtures/rdfc10-test046-rdfc10.nq"),
        ),
    ] {
        assert_eq!(canonicalize(&parse_nquads(input)).unwrap(), expected);
    }
}

#[test]
fn w3c_test_074_is_too_complex() {
    let quads = parse_nquads(include_str!("fixtures/rdfc10-test074-in.nq"));
    assert!(matches!(canonicalize(&quads), Err(TooComplex::Work { .. })));
}

/// Every ordered pair of `n` blank nodes linked by the same predicate.
#[test]
fn blank_node_cliques_are_too_complex() {
    for n in [8, 12] {
        let quads = blank_node_quads((0..n).flat_map(|i| (0..n).map(move |j| (i, j))));
        assert!(canonicalize(&quads).is_err(), "clique of {n}");
    }
}

/// Two identical stars of `k` leaves each: every group of related blank nodes
/// is over the default work limit.
#[test]
fn identical_stars_are_too_complex() {
    let k = 12;
    let quads = blank_node_quads(
        (0..2).flat_map(|star| (1..=k).map(move |leaf| (star * (k + 1), star * (k + 1) + leaf))),
    );
    assert!(matches!(canonicalize(&quads), Err(TooComplex::Work { .. })));
}

/// A cycle of `n` identical blank nodes, over the default limits.
#[test]
fn long_blank_node_cycles_are_too_complex() {
    let n = 5000;
    let quads = blank_node_quads((0..n).map(|i| (i, (i + 1) % n)));
    assert!(canonicalize(&quads).is_err());
}

#[test]
fn depth_limit_applies() {
    let n = 50;
    let quads = blank_node_quads((0..n).map(|i| (i, (i + 1) % n)));
    let limits = Limits {
        max_depth: 10,
        ..Limits::DEFAULT
    };
    assert!(matches!(
        normalize_with(quads.iter().map(LexicalQuad::as_lexical_quad_ref), limits),
        Err(TooComplex::Depth { max_depth: 10 })
    ));
}

#[test]
fn work_limit_is_configurable() {
    let quads = parse_nquads(include_str!("fixtures/rdfc10-test044-in.nq"));
    let tight = Limits {
        max_work: 100,
        ..Limits::DEFAULT
    };
    assert!(matches!(
        normalize_with(quads.iter().map(LexicalQuad::as_lexical_quad_ref), tight),
        Err(TooComplex::Work { max_work: 100 })
    ));
}

/// Two identical hubs, each linked to many leaves through distinct predicates:
/// every leaf relates to a high-degree blank node.
#[test]
fn high_degree_blank_nodes_stay_bounded() {
    let leaves = 3000;
    let src: String = (0..2)
        .flat_map(|hub| {
            (0..leaves).map(move |leaf| {
                format!("_:h{hub} <http://example.com/p{leaf}> _:l{hub}x{leaf} .\n")
            })
        })
        .collect();
    let quads = parse_nquads(&src);
    let start = std::time::Instant::now();
    let _ = canonicalize(&quads);
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}
