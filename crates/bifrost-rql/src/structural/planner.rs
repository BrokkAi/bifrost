//! Candidate pruning for structural queries.
//!
//! The planner's contract: it may only *skip* files that provably cannot
//! contain a match, and only based on **positive** constraints. Negative
//! constraints (`not_kind`, `not_has`, `not_inside`) are verifier-only — they
//! never contribute to pruning, because "file lacks X" makes a negation
//! *easier* to satisfy, not harder.
//!
//! Seed-query pruning is literal-anchor based: exact `name` predicates outside
//! operator roles (and `kwargs` keywords) reachable through conjunctive positive
//! pattern positions match a span of the file's own source text, so a file whose
//! source does not contain one of those strings cannot match. A name that a
//! call spelling derives from a different token (`attr=`, `[]`; see
//! `CalleeSpelling`) also admits that token. Anchors are
//! checked against the analyzer's retained in-memory source before any parse
//! happens. This subsumes declaration-index pruning: a declared name is a
//! source span like any other.

use super::capabilities::QueryFeatures;
use crate::structural::Role;
use crate::structural::index_query::{
    SourceAnchorGroup, StructuralAccessRequirements, StructuralPostingTerm,
    supports_exact_role_name_posting,
};
use brokk_bifrost_core::analyzer::structural::callable::CalleeSpelling;
use brokk_bifrost_rql::{CodeQuerySeed, Pattern, StringPredicate};

/// Language-independent execution plan derived from a parsed query.
///
/// The plan is intentionally conservative: it only records facts that are safe
/// to use before verification, while keeping the original [`CodeQuery`] as the
/// semantic authority for matching.
#[derive(Debug, Clone)]
pub(crate) struct QueryPlan {
    positive_source_anchors: Vec<SourceAnchorGroup>,
    positive_source_anchors_without_inside_decl: Vec<SourceAnchorGroup>,
    structural_access: StructuralAccessRequirements,
    features: QueryFeatures,
}

impl QueryPlan {
    pub(crate) fn for_query(query: &CodeQuerySeed) -> Self {
        Self {
            positive_source_anchors: collect_positive_source_anchors(query, true),
            positive_source_anchors_without_inside_decl: collect_positive_source_anchors(
                query, false,
            ),
            structural_access: structural_access_for_query(query),
            features: QueryFeatures::for_query(query),
        }
    }

    pub(crate) fn features(&self) -> &QueryFeatures {
        &self.features
    }

    pub(crate) fn has_source_anchors(&self) -> bool {
        self.has_source_anchors_for(true)
    }

    pub(crate) fn has_source_anchors_for(&self, include_inside_decl: bool) -> bool {
        !self.source_anchors(include_inside_decl).is_empty()
    }

    pub(crate) fn build_source_index(&self, include_inside_decl: bool) -> SourceCandidateIndex<'_> {
        SourceCandidateIndex {
            required_anchors: self.source_anchors(include_inside_decl),
        }
    }

    fn source_anchors(&self, include_inside_decl: bool) -> &[SourceAnchorGroup] {
        if include_inside_decl {
            &self.positive_source_anchors
        } else {
            &self.positive_source_anchors_without_inside_decl
        }
    }

    pub(crate) fn structural_access(&self) -> &StructuralAccessRequirements {
        &self.structural_access
    }
}

fn structural_access_for_query(query: &CodeQuerySeed) -> StructuralAccessRequirements {
    let mut terms = Vec::new();
    if !query.root.kinds.is_empty() {
        terms.push(StructuralPostingTerm::Kinds(query.root.kinds.clone()));
    }
    if let Some(names) = query
        .root
        .name
        .as_ref()
        .and_then(StringPredicate::exact_alternatives)
    {
        terms.push(StructuralPostingTerm::ExactName(names));
    }
    for &role in Role::single_target_roles() {
        if let Some(pattern) = query.root.single_role_pattern(role) {
            push_role_name_term(&mut terms, role, pattern);
        }
    }
    for &role in Role::list_target_roles() {
        for pattern in query.root.list_role_patterns(role) {
            push_role_name_term(&mut terms, role, pattern);
        }
    }
    for (keyword, pattern) in &query.root.kwargs {
        terms.push(StructuralPostingTerm::KwargKeyword(keyword.clone()));
        push_role_name_term(&mut terms, Role::Kwarg, pattern);
    }
    let mut unique = Vec::with_capacity(terms.len());
    for term in terms {
        if !unique.contains(&term) {
            unique.push(term);
        }
    }
    StructuralAccessRequirements::new(unique)
}

fn push_role_name_term(terms: &mut Vec<StructuralPostingTerm>, role: Role, pattern: &Pattern) {
    if !supports_exact_role_name_posting(role) {
        return;
    }
    if let Some(names) = pattern
        .name
        .as_ref()
        .and_then(StringPredicate::exact_alternatives)
    {
        terms.push(StructuralPostingTerm::RoleName { role, names });
    }
}

/// Source-level candidate index for a single planned query.
///
/// The index uses only the query's required literal anchors and checks them against
/// each file's retained source text. Keeping this behind a named index boundary
/// lets richer candidate indexes replace the implementation without changing
/// search execution.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceCandidateIndex<'a> {
    required_anchors: &'a [SourceAnchorGroup],
}

impl SourceCandidateIndex<'_> {
    pub(crate) fn requires_source(&self) -> bool {
        !self.required_anchors.is_empty()
    }

    pub(crate) fn required_anchors(&self) -> &[SourceAnchorGroup] {
        self.required_anchors
    }

    pub(crate) fn may_match(&self, source: &str) -> bool {
        self.required_anchors
            .iter()
            .all(|group| group.may_match_source(source))
    }
}

/// Anchor groups that must each be satisfied (at least one alternative
/// present in the file's source) for the query's root (plus positive
/// containment) constraints to possibly match. Empty when the query has no
/// exact-name anchors (opaque-regex/text/kind-only queries prune nothing).
fn collect_positive_source_anchors(
    query: &CodeQuerySeed,
    include_inside_decl: bool,
) -> Vec<SourceAnchorGroup> {
    let mut anchors = Vec::new();
    collect_pattern_anchors(&query.root, &mut anchors);
    if let Some(inside) = &query.inside {
        collect_pattern_anchors(inside, &mut anchors);
    }
    if include_inside_decl && let Some(inside_decl) = &query.inside_decl {
        collect_pattern_anchors(inside_decl, &mut anchors);
    }
    // query.not_inside intentionally ignored: verifier-only.
    anchors.sort_unstable();
    anchors.dedup();
    anchors
}

/// Recurses over pattern nesting (bounded by the query the caller wrote, same
/// as the matcher). Only conjunctive positive positions contribute; `not_has`
/// is skipped.
fn collect_pattern_anchors(pattern: &Pattern, out: &mut Vec<SourceAnchorGroup>) {
    if let Some(mut alternatives) = pattern
        .name
        .as_ref()
        .and_then(StringPredicate::exact_alternatives)
    {
        // A spelled callee (`attr=`, `[]`) is written as a different token.
        let recorded = alternatives
            .iter()
            .filter_map(|name| CalleeSpelling::recorded_token_of(name))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        alternatives.extend(recorded);
        alternatives.sort_unstable();
        alternatives.dedup();
        out.push(SourceAnchorGroup::new(alternatives));
    }
    for &role in Role::single_target_roles() {
        if role != Role::Operator
            && let Some(sub) = pattern.single_role_pattern(role)
        {
            // Operator names may be canonical spellings absent from source.
            collect_pattern_anchors(sub, out);
        }
    }
    if let Some(sub) = &pattern.has {
        collect_pattern_anchors(sub, out);
    }
    if let Some(sub) = &pattern.each {
        collect_pattern_anchors(sub, out);
    }
    for &role in Role::list_target_roles() {
        for sub in pattern.list_role_patterns(role) {
            collect_pattern_anchors(sub, out);
        }
    }
    for (keyword, sub) in &pattern.kwargs {
        // The keyword itself is spelled in source (`shell=True`).
        out.push(SourceAnchorGroup::new(vec![keyword.clone()]));
        collect_pattern_anchors(sub, out);
    }
    // pattern.not_has intentionally ignored: verifier-only.
}

/// Each chain-compatible role demand keeps its own necessary operator
/// predicate. None is opaque: Boolean/negative positions, wildcards and
/// operand-only demands cannot be discharged by an operator domain (#5964).
/// This inventory deliberately includes unconstrained kinds and all compiled
/// children; omission would turn an unsupported query into a clean negative.
/// The walk touches only the compiled query pattern, never source facts, so
/// callers must pass a non-charging step: fact_nodes measure source work.
pub(crate) fn comparison_chain_role_demands<'a>(
    seed: &'a CodeQuerySeed,
    step: &mut dyn FnMut() -> bool,
) -> Option<Vec<Option<&'a Pattern>>> {
    use crate::structural::NormalizedKind;

    let mut stack = Vec::new();
    for (pattern, opaque) in std::iter::once((&seed.root, false))
        .chain(seed.inside.iter().map(|pattern| (pattern, false)))
        .chain(seed.inside_decl.iter().map(|pattern| (pattern, false)))
        .chain(seed.inside_iteration.iter().map(|pattern| (pattern, false)))
        .chain(seed.not_inside.iter().map(|pattern| (pattern, true)))
    {
        if !step() {
            return None;
        }
        stack.push((pattern, opaque));
    }
    let mut demands = Vec::new();
    while let Some((pattern, opaque)) = stack.pop() {
        if !step() {
            return None;
        }
        let opaque = opaque
            || pattern.not.is_some()
            || pattern.not_has.is_some()
            || pattern.count.is_some()
            || !pattern.all.is_empty()
            || !pattern.any.is_empty();
        let compatible = (pattern.kinds.is_empty()
            || pattern
                .kinds
                .iter()
                .any(|kind| NormalizedKind::ComparisonChain.satisfies(*kind)))
            && !pattern
                .not_kinds
                .iter()
                .any(|kind| NormalizedKind::ComparisonChain.satisfies(*kind));
        if compatible
            && (pattern.left.is_some() || pattern.right.is_some() || pattern.operator.is_some())
        {
            demands.push(pattern.operator.as_deref().filter(|operator| {
                !opaque
                    && operator.not_kinds.is_empty()
                    && operator.nested_patterns().next().is_none()
                    && (operator.name.is_some() || operator.text.is_some())
            }));
        }
        for child in pattern.nested_patterns() {
            if !step() {
                return None;
            }
            stack.push((child, opaque));
        }
    }
    step().then_some(demands)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::structural::CodeQuery;
    use serde_json::json;

    fn anchors_of(query: serde_json::Value) -> Vec<Vec<String>> {
        let query = CodeQuery::from_json(&query).expect("query should parse");
        QueryPlan::for_query(query.seed().unwrap())
            .positive_source_anchors
            .into_iter()
            .map(|group| group.alternatives().to_vec())
            .collect()
    }

    fn group(alternatives: &[&str]) -> Vec<String> {
        alternatives
            .iter()
            .map(|alternative| alternative.to_string())
            .collect()
    }

    #[test]
    fn negation_and_opaque_regexes_contribute_no_anchors() {
        let anchors = anchors_of(json!({
            "match": {
                "kind": "call",
                "name": { "regex": "^eval_[a-z]+$" },
                "not_has": { "name": "Sandbox" }
            },
            "not_inside": { "kind": "class", "name": "Sandbox" }
        }));
        assert!(
            anchors.is_empty(),
            "negations/opaque regexes must never prune: {anchors:?}"
        );
    }

    #[test]
    fn source_prefilter_requires_every_anchor_group() {
        let anchors = vec![
            SourceAnchorGroup::new(vec!["eval".to_string()]),
            SourceAnchorGroup::new(vec!["shell".to_string(), "spawn".to_string()]),
        ];
        let plan = QueryPlan {
            positive_source_anchors: anchors.clone(),
            positive_source_anchors_without_inside_decl: anchors,
            structural_access: StructuralAccessRequirements::default(),
            features: QueryFeatures::default(),
        };
        let index = plan.build_source_index(true);
        assert!(index.may_match("eval(x, shell=True)"));
        assert!(index.may_match("eval(x, spawn=True)"));
        assert!(!index.may_match("eval(x)"));
        assert!(!index.may_match("shell(x)"));

        let plan = QueryPlan {
            positive_source_anchors: Vec::new(),
            positive_source_anchors_without_inside_decl: Vec::new(),
            structural_access: StructuralAccessRequirements::default(),
            features: QueryFeatures::default(),
        };
        assert!(plan.build_source_index(true).may_match("anything"));
    }

    #[test]
    fn collects_conjunctive_positive_anchors() {
        let anchors = anchors_of(json!({
            "match": {
                "kind": "call",
                "callee": { "name": "run" },
                "receiver": { "name": "subprocess" },
                "kwargs": { "shell": { "kind": "boolean_literal" } }
            },
            "inside": { "kind": "class", "name": "Controller" }
        }));
        assert_eq!(
            anchors,
            vec![
                group(&["Controller"]),
                group(&["run"]),
                group(&["shell"]),
                group(&["subprocess"]),
            ]
        );
    }

    #[test]
    fn declaration_bounded_containment_contributes_positive_anchors() {
        let anchors = anchors_of(json!({
            "schema_version": 1,
            "match": { "kind": "call", "name": "run" },
            "inside_decl": { "kind": "loop", "name": "retry" }
        }));
        assert_eq!(anchors, vec![group(&["retry"]), group(&["run"])]);
    }
}
