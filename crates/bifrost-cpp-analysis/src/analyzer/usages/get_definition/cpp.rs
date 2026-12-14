use crate::analyzer::CppAnalyzer;
use crate::analyzer::cpp::cpp_callable_definitions_share_identity_evidence_with_visibility;
use crate::analyzer::cpp::cpp_header_body_files_are_related;
use crate::analyzer::usages::cpp_graph::CppDispatch;
use brokk_bifrost_analysis::analyzer::QueryToken;
use brokk_bifrost_analysis::analyzer::lexical_definitions::resolve_lexical_binding_from_focus;
use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
use brokk_bifrost_analysis::analyzer::semantic::ResolverOwnedExternalCalleeIdentity;
use brokk_bifrost_analysis::analyzer::usages::applicability::ApplicabilityOutcome;
use brokk_bifrost_analysis::analyzer::usages::applicability::CandidateApplicability;
use brokk_bifrost_analysis::analyzer::usages::applicability::arity_verdict;
use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::callee_node_for_call;
use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::is_call_expression_node;
use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::terminal_callee_leaf;
use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
use brokk_bifrost_analysis::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
use brokk_bifrost_analysis::analyzer::usages::reference_site::{
    ResolvedReferenceSite, smallest_named_node_covering,
};
use brokk_bifrost_analysis::analyzer::usages::target_kind::TypeLookupTargetKind;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    ReplayingMemo, ReplayingMemoEntry, memo_attribution,
};
use brokk_bifrost_analysis::analyzer::{
    AnalyzerDefinitionLookup, AnalyzerQueryScope, CodeUnit, IAnalyzer, Language, ProjectFile,
    Range, resolve_analyzer,
};
use brokk_bifrost_analysis::cancellation::CancellationToken;
use brokk_bifrost_analysis::hash::{HashMap, HashSet};
use brokk_bifrost_analysis::navigation::NavigationOperation;
use brokk_bifrost_analysis::path_utils::rel_path_string;
use brokk_bifrost_analysis::text_utils::{compute_line_starts, find_line_index_for_offset};
use brokk_bifrost_core::analyzer::CodeUnitIndex;
use brokk_bifrost_core::analyzer::cpp_facts::{CppEnumOwnerKind, CppStructuredAliasTarget};
use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::model::SignatureMetadata;
use brokk_bifrost_core::analyzer::model::StructuredTypeName;
use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
use brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict;
use brokk_bifrost_core::analyzer::structural::callable::CallableRejectionReason;
use brokk_bifrost_core::analyzer::structural::resolution::HierarchyRelation;
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
use brokk_bifrost_core::analyzer::structural::resolution::RejectionReason;
use brokk_bifrost_core::analyzer::tree_walk::subtree_contains;
use brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex;
use brokk_bifrost_core::analyzer::usages::inverted_edges::first_precise;
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_cpp::call_match::cpp_split_top_level_commas;
use brokk_bifrost_cpp::call_match::{
    CppArgType, CppArgumentApplicability, CppRefQualifier, cpp_candidate_argument_applicability,
    cpp_filter_candidates_by_args_with_parameter_types, cpp_forwarding_call_argument,
    cpp_literal_arg_type, cpp_parameter_type_text, cpp_signature_ref_qualifier,
    cpp_type_text_pointer_depth, normalize_cpp_type_name,
};
use brokk_bifrost_cpp::declarations::node_text as cpp_node_text;
use brokk_bifrost_cpp::graph::CppGraphSource;
use brokk_bifrost_cpp::graph::extractor::BareCallTargetResolution as CppBareCallTargetResolution;
use brokk_bifrost_cpp::graph::extractor::BlockUsingCallTargetResolution as CppBlockUsingCallTargetResolution;
use brokk_bifrost_cpp::graph::extractor::LexicalScopeResolution as CppLexicalScopeResolution;
use brokk_bifrost_cpp::graph::extractor::enclosing_lexical_scope_components as cpp_enclosing_lexical_scope_components;
use brokk_bifrost_cpp::graph::extractor::initialized_ordinary_type_imports as cpp_initialized_effective_using_imports;
use brokk_bifrost_cpp::graph::extractor::resolve_bare_call_target as cpp_resolve_bare_call_target;
use brokk_bifrost_cpp::graph::extractor::resolve_block_using_call_target as cpp_resolve_block_using_call_target;
use brokk_bifrost_cpp::graph::extractor::resolve_callable_candidates_with_relatedness as cpp_resolve_callable_candidates_with_relatedness;
use brokk_bifrost_cpp::graph::extractor::resolve_type_components_lexically_at_preserving_alias as cpp_resolve_type_components_lexically_at_preserving_alias;
use brokk_bifrost_cpp::graph::extractor::{
    QualifiedReceiverBase,
    dependent_nested_alias_concrete_target as cpp_dependent_nested_alias_concrete_target,
    error_contains_class_header as cpp_error_contains_class_header,
    is_malformed_wrapper_function_definition as cpp_malformed_wrapper_function_definition,
    macro_fracture_boundary as cpp_macro_fracture_boundary, qualified_receiver_base,
};
use brokk_bifrost_cpp::graph::extractor::{QualifierOwnerSelection, select_qualifier_owner};
use brokk_bifrost_cpp::graph::resolver::CallArityEvidence;
use brokk_bifrost_cpp::graph::resolver::CppTemplateResolutionError;
use brokk_bifrost_cpp::graph::resolver::DesignatedInitializerOwner as CppDesignatedInitializerOwner;
use brokk_bifrost_cpp::graph::resolver::LexicalTypeResolution as CppLexicalTypeResolution;
use brokk_bifrost_cpp::graph::resolver::TargetKind as CppTargetKind;
use brokk_bifrost_cpp::graph::resolver::VisibilityIndex as CppVisibilityIndex;
use brokk_bifrost_cpp::graph::resolver::argument_children as cpp_argument_children;
use brokk_bifrost_cpp::graph::resolver::canonical_cpp_scope_components;
use brokk_bifrost_cpp::graph::resolver::constructor_type_node as cpp_constructor_type_node;
use brokk_bifrost_cpp::graph::resolver::cpp_function_return_type_text;
use brokk_bifrost_cpp::graph::resolver::cpp_name_for;
use brokk_bifrost_cpp::graph::resolver::cpp_reference_fqn_candidates;
use brokk_bifrost_cpp::graph::resolver::cpp_template_reference_arguments;
use brokk_bifrost_cpp::graph::resolver::cpp_type_name_components;
use brokk_bifrost_cpp::graph::resolver::declaration_declarator as cpp_declaration_declarator;
use brokk_bifrost_cpp::graph::resolver::designated_initializer_owner as cpp_designated_initializer_owner;
use brokk_bifrost_cpp::graph::resolver::extract_variable_name;
use brokk_bifrost_cpp::graph::resolver::field_declared_type_binding as cpp_field_declared_type_binding;
use brokk_bifrost_cpp::graph::resolver::first_type_child as cpp_first_type_child;
use brokk_bifrost_cpp::graph::resolver::is_declaration_name as cpp_is_declaration_name;
use brokk_bifrost_cpp::graph::resolver::is_declarator_node as cpp_is_declarator_node;
use brokk_bifrost_cpp::graph::resolver::is_globally_qualified_cpp_name;
use brokk_bifrost_cpp::graph::resolver::lexical_component_tiers;
use brokk_bifrost_cpp::graph::resolver::normalize_type_text as normalize_cpp_type_text;
use brokk_bifrost_cpp::graph::resolver::recovered_c_new_expression_argument_at as cpp_recovered_c_new_expression_argument_at;
use brokk_bifrost_cpp::graph::resolver::{
    CppClassDeclarationStrength, MacroLocalBinding, OrdinaryMacroReferenceResolution,
    PreprocessorContextCache, anonymous_aggregate_owner, c_offsetof_member_parts,
    cpp_binding_parts, cpp_class_declaration_strength, cpp_field_expression_receiver,
    cpp_member_call_callee, cpp_new_expression_type_node, cpp_qualified_name_has_scope_suffix,
    cpp_template_function_has_type_owner, declaration_declarator, field_declared_binding,
    field_initializer_holds_subobject, guard_requirements_hold_at_reference,
    is_c_offsetof_member_node, is_c_sizeof_expression_type_candidate, is_c_source_file,
    is_type_shaped_template_argument_name, preprocessor_guard_environment,
    preprocessor_guard_environment_with_cache, recovered_c_block_call_envelope,
    recovered_c_new_expression_argument_at, recovered_macro_decorated_declarator_type,
    same_logical_symbol, same_visible_symbol, select_alias_spelling_with_agreed_targets,
    type_owner_of,
};
use brokk_bifrost_cpp::graph::resolver::{
    cpp_tag_specifier_ancestors_before_type_reference_context, cpp_tag_specifier_declares_name,
};
use brokk_bifrost_cpp::graph_support::CppSource;
use brokk_bifrost_cpp::identity::CppOccurrenceRole;
use brokk_bifrost_cpp::identity::cpp_is_range_for_binding_name;
use brokk_bifrost_cpp::identity::cpp_range_is_pure_virtual_declaration;
use brokk_bifrost_cpp::identity::cpp_same_node;
use brokk_bifrost_cpp::imports::resolve_include_targets;
use brokk_bifrost_cpp::imports::resolve_include_targets_with_index;
use std::sync::Arc;
use std::time::Instant;
#[cfg(any(test, feature = "test-support"))]
use tree_sitter::Parser;
use tree_sitter::{Node, Tree};

// A definition batch opens a separate capture per request. Each reusable
// projection therefore carries its build receipt, including the negative case.
type DefinitionMemo<K, V> = ReplayingMemo<HashMap<K, Arc<ReplayingMemoEntry<V, ReadKey>>>>;

fn definition_memo_value<K: Eq + std::hash::Hash, V: Clone>(
    memo: &mut DefinitionMemo<K, V>,
    analyzer: &dyn IAnalyzer,
    key: K,
    build: impl FnOnce() -> V,
) -> V {
    let value = memo
        .read_mut(&memo_attribution(analyzer), |entries, capture| {
            if let Some(entry) = entries.get(&key) {
                return Ok::<_, std::convert::Infallible>(Arc::clone(entry));
            }
            let entry = Arc::new(capture.build(build));
            if entry
                .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run)
            {
                entries.insert(key, Arc::clone(&entry));
            } else {
                brokk_bifrost_core::profile_count!("memo.not_retained.run", 1);
            }
            Ok(entry)
        })
        .expect("infallible definition memo build");
    (*value).clone()
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static DEFINITION_BUILDS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_definition_builds_for_test() -> (usize, usize) {
    DEFINITION_BUILDS.with(|counts| counts.replace((0, 0)))
}

#[derive(Default)]
pub(crate) struct CppDefinitionState {
    cpp_visibility:
        DefinitionMemo<ProjectFile, Arc<brokk_bifrost_cpp::graph::resolver::VisibilityIndexData>>,
    cpp_live_sources_seeded: DefinitionMemo<(), ()>,
    cpp_structural_alias_paths: DefinitionMemo<CodeUnit, Vec<String>>,
    cpp_class_ranges: DefinitionMemo<ProjectFile, Arc<ClassRangeIndex>>,
    #[cfg(test)]
    pub(crate) cpp_class_range_builds: usize,
}

impl brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLanguageState
    for CppDefinitionState
{
    fn retention_bytes(&self) -> Option<usize> {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        let Self {
            cpp_visibility,
            cpp_live_sources_seeded,
            cpp_structural_alias_paths,
            cpp_class_ranges,
            #[cfg(test)]
                cpp_class_range_builds: _,
        } = self;
        Some(
            std::mem::size_of::<Self>()
                + definition_memo_bytes(cpp_visibility, RetainedBytes::retained_bytes, |data| {
                    arc_value_bytes::<brokk_bifrost_cpp::graph::resolver::VisibilityIndexData>(
                        data.as_ref().retained_bytes(),
                    )
                })
                + definition_memo_bytes(cpp_live_sources_seeded, |_| 0, |_| 0)
                + definition_memo_bytes(
                    cpp_structural_alias_paths,
                    RetainedBytes::retained_bytes,
                    RetainedBytes::retained_bytes,
                )
                + definition_memo_bytes(
                    cpp_class_ranges,
                    RetainedBytes::retained_bytes,
                    |ranges| arc_value_bytes::<ClassRangeIndex>(ranges.as_ref().retained_bytes()),
                ),
        )
    }

    fn fills_are_self_receipted(&self) -> bool {
        true
    }

    fn can_carry(&self) -> bool {
        self.exclusively_owned()
    }
}

/// Bytes of one `Arc<T>` field: the pointer, the shared allocation holding
/// the counts and `T`, and `T`'s own heap. `pointee_bytes` is `T`'s full size.
fn arc_value_bytes<T>(pointee_bytes: usize) -> usize {
    use std::mem::size_of;
    size_of::<Arc<T>>()
        + brokk_bifrost_core::allocation_size::allocation_size(
            2 * size_of::<usize>() + size_of::<T>(),
        )
        + pointee_bytes.saturating_sub(size_of::<T>())
}

/// Heap bytes of a definition memo: its table, keys, entry allocations,
/// read receipts and values. `key` and `value` return full retained sizes.
fn definition_memo_bytes<K, V>(
    memo: &DefinitionMemo<K, V>,
    key: impl Fn(&K) -> usize,
    value: impl Fn(&V) -> usize,
) -> usize {
    use std::mem::size_of;
    memo.account(|entries| {
        brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
            K,
            Arc<ReplayingMemoEntry<V, ReadKey>>,
        )>(entries.capacity())
            + entries
                .iter()
                .map(|(entry_key, entry)| {
                    key(entry_key).saturating_sub(size_of::<K>())
                        + brokk_bifrost_core::allocation_size::allocation_size(
                            2 * size_of::<usize>() + size_of::<ReplayingMemoEntry<V, ReadKey>>(),
                        )
                        + entry.allocated_read_bytes(
                            brokk_bifrost_analysis::analyzer::common::allocated_read_key_bytes,
                        )
                        + value(entry.value()).saturating_sub(size_of::<V>())
                })
                .sum::<usize>()
    })
}

impl CppDefinitionState {
    /// A visibility handle can fill lazy cells after the state is weighed.
    /// Retain the state only after every call-local handle has been dropped.
    pub(crate) fn exclusively_owned(&self) -> bool {
        self.cpp_visibility.account(|entries| {
            entries
                .values()
                .filter(|entry| Arc::strong_count(entry.value()) != 1)
                .count()
        }) == 0
    }

    pub(crate) fn cpp_visibility<'a>(
        &mut self,
        cpp: &'a crate::analyzer::CppAnalyzer,
        token: QueryToken<'a>,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Arc<CppVisibilityIndex<'a>> {
        let dispatch = CppDispatch::new(analyzer, token);
        definition_memo_value(&mut self.cpp_live_sources_seeded, analyzer, (), || {
            // Seed live sources before include-edge reads; each request must
            // receive the listing receipt even when this batch is already warm.
            let _ = cpp.analyzed_files();
        });
        let data = definition_memo_value(&mut self.cpp_visibility, analyzer, file.clone(), || {
            #[cfg(any(test, feature = "test-support"))]
            DEFINITION_BUILDS.with(|counts| {
                let (visibility, classes) = counts.get();
                counts.set((visibility + 1, classes));
            });
            let roots = HashSet::from_iter([file.clone()]);
            CppVisibilityIndex::build(
                cpp.read_capability(),
                cpp,
                token,
                &dispatch.source(),
                &roots,
            )
            .data()
        });
        Arc::new(CppVisibilityIndex::from_data(cpp, token, data))
    }

    pub(crate) fn cpp_class_ranges(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
    ) -> Arc<ClassRangeIndex> {
        definition_memo_value(&mut self.cpp_class_ranges, analyzer, file.clone(), || {
            #[cfg(test)]
            {
                self.cpp_class_range_builds += 1;
            }
            #[cfg(any(test, feature = "test-support"))]
            DEFINITION_BUILDS.with(|counts| {
                let (visibility, classes) = counts.get();
                counts.set((visibility, classes + 1));
            });
            analyzer.class_range_index(file)
        })
    }
}

/// The user-facing explanation for a failed C++ template resolution. Each
/// failure mode gets an honest message; the ambiguous case names every
/// contender.
fn cpp_template_resolution_message(text: &str, error: &CppTemplateResolutionError) -> String {
    match error {
        CppTemplateResolutionError::AliasCycle { alias } => format!(
            "`{text}` expands through a recursive C++ template alias chain that revisits `{}`",
            alias.fq_name()
        ),
        CppTemplateResolutionError::ArgumentBinding => format!(
            "the template arguments of `{text}` do not bind to the declared C++ template parameters"
        ),
        CppTemplateResolutionError::Substitution => format!(
            "the template arguments of `{text}` do not substitute into its C++ template alias target"
        ),
        CppTemplateResolutionError::PrimarySelection => format!(
            "`{text}` has no visible C++ primary template declaration that reconciles with its specializations"
        ),
        CppTemplateResolutionError::AmbiguousSpecialization { candidates } => {
            let contenders = candidates
                .iter()
                .map(|unit| {
                    let declaration = unit
                        .signature()
                        .map(str::to_string)
                        .unwrap_or_else(|| unit.fq_name());
                    format!("`{declaration}` ({})", unit.source())
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!("`{text}` is ambiguous between C++ template specializations: {contenders}")
        }
    }
}
pub(crate) fn declaration_at_offset(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    offset: usize,
) -> Option<(CodeUnit, Range, CppOccurrenceRole)> {
    if analyzer.indexed_source(file).as_deref() != Some(source) {
        return None;
    }
    let cpp = resolve_analyzer::<CppAnalyzer>(analyzer)?;
    let scope = AnalyzerQueryScope::new(analyzer);
    declaration_occurrence_at_offset_in_facts(cpp, scope.token(), file, offset)
}

fn declaration_occurrence_at_offset_in_facts(
    cpp: &CppAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    offset: usize,
) -> Option<(CodeUnit, Range, CppOccurrenceRole)> {
    let facts = CppSource::declaration_source_facts(cpp, token, file)?;
    let mut best: Option<(usize, CodeUnit, Range, CppOccurrenceRole)> = None;
    for (declaration_index, declaration) in facts.source.declarations().iter().enumerate() {
        let declaration_id = SourceDeclarationId::new(
            u32::try_from(declaration_index).expect("source declaration arena exceeds u32"),
        );
        let Some(name) = declaration.name else {
            continue;
        };
        let name_range = facts.source.occurrence(name).range;
        if offset < name_range.start_byte || offset >= name_range.end_byte {
            continue;
        }
        let Some(fact) = facts
            .facts
            .declarations
            .iter()
            .find(|fact| fact.declaration == declaration_id)
        else {
            continue;
        };
        let Some(units) = facts.declaration_units.get(&fact.declaration) else {
            continue;
        };
        let length = name_range.end_byte.saturating_sub(name_range.start_byte);
        for unit in units {
            let candidate = (length, unit.clone(), name_range, fact.occurrence_role);
            if best
                .as_ref()
                .is_none_or(|current| (candidate.0, &candidate.1) < (current.0, &current.1))
            {
                best = Some(candidate);
            }
        }
    }
    best.map(|(_, unit, range, role)| (unit, range, role))
}

pub(crate) fn select_navigation_targets(
    context: &mut DefinitionBatchContext<'_, '_>,
    token: QueryToken<'_>,
    reference_file: &ProjectFile,
    candidates: &[CodeUnit],
    operation: NavigationOperation,
) -> DefinitionNavigationSelection {
    let cpp = resolve_analyzer::<CppAnalyzer>(context.analyzer);
    let mut classified = Vec::new();
    let mut structure_unavailable = false;
    let mut source_ranges_truncated = false;
    for candidate in candidates {
        let occurrences = cpp.and_then(|cpp| {
            brokk_bifrost_cpp::graph_support::CppSource::declaration_navigation_occurrences(
                cpp, token, candidate,
            )
        });
        let Some(mut occurrences) = occurrences else {
            if operation == NavigationOperation::Declaration {
                classified.push((
                    candidate.clone(),
                    None,
                    CppOccurrenceRole::Unknown,
                    None,
                    false,
                ));
            }
            structure_unavailable = true;
            continue;
        };
        occurrences.sort_by_key(|occurrence| occurrence.range);
        occurrences.dedup();
        // Preserve the existing per-declaration navigation bound.
        source_ranges_truncated |= occurrences.len() > 257;
        occurrences.truncate(257);
        if occurrences.is_empty() && !candidate.is_callable() && !candidate.is_class() {
            classified.push((
                candidate.clone(),
                None,
                CppOccurrenceRole::Both,
                None,
                false,
            ));
        }
        classified.extend(occurrences.into_iter().map(|occurrence| {
            let pure_virtual = occurrence.role == CppOccurrenceRole::DeclarationOnly
                && candidate.is_callable()
                && cpp
                    .and_then(|cpp| cpp.prepared_syntax(token, candidate.source()))
                    .is_some_and(|prepared| {
                        cpp_range_is_pure_virtual_declaration(
                            prepared.tree().root_node(),
                            prepared.source(),
                            &occurrence.range,
                        )
                    });
            (
                candidate.clone(),
                Some(occurrence.range),
                occurrence.role,
                occurrence.conditional_family,
                pure_virtual,
            )
        }));
    }
    let has_declaration_only = classified
        .iter()
        .any(|(_, _, kind, _, _)| *kind == CppOccurrenceRole::DeclarationOnly);
    // A pure virtual has no body anywhere: `= 0` makes the declaration the
    // definition site, exactly as an abstract method's declaration is in the
    // JVM adapters, and its overrides are reached through the type hierarchy
    // rather than through this lookup. Definition navigation therefore answers
    // with the `= 0` declaration instead of reporting that the candidates hold
    // no implementation body (#2178). A real body still wins: a pure virtual
    // that also carries an out-of-line definition keeps that definition as the
    // only implementation target.
    let has_implementation_body = classified.iter().any(|(_, _, kind, _, _)| {
        matches!(
            *kind,
            CppOccurrenceRole::Definition | CppOccurrenceRole::Both
        )
    });
    // Body preference is a within-symbol rule (#2909): one logical callable
    // seen twice, once as a prototype and once as a body, navigates to the
    // body. It is not an overload-resolution rule, so a prototype whose own
    // body is not among the candidates must survive it. Collapsing such a
    // prototype onto an unrelated overload's body turns the ambiguity the
    // resolver reported into a confident answer about the wrong callable.
    let declarations_without_own_body = match (operation, cpp) {
        (NavigationOperation::Definition, Some(cpp)) if has_implementation_body => {
            let declarations = distinct_units(&classified, |candidate, kind| {
                kind == CppOccurrenceRole::DeclarationOnly && candidate.is_callable()
            });
            let bodies = distinct_units(&classified, |_, kind| {
                matches!(
                    kind,
                    CppOccurrenceRole::Definition | CppOccurrenceRole::Both
                )
            });
            cpp_declarations_without_own_body(
                context,
                cpp,
                token,
                reference_file,
                &declarations,
                &bodies,
            )
        }
        _ => HashSet::default(),
    };
    let mut selected: Vec<_> = classified
        .into_iter()
        .filter(|(candidate, _, kind, _, pure_virtual)| match operation {
            NavigationOperation::Declaration => {
                if has_declaration_only {
                    *kind == CppOccurrenceRole::DeclarationOnly
                } else {
                    true
                }
            }
            NavigationOperation::Definition => {
                matches!(
                    *kind,
                    CppOccurrenceRole::Definition | CppOccurrenceRole::Both
                ) || (*pure_virtual && !has_implementation_body)
                    || declarations_without_own_body.contains(candidate)
            }
        })
        .collect();
    selected.sort_by(|left, right| (&left.0, left.1).cmp(&(&right.0, right.1)));
    selected.dedup();
    // The branches of one #if/#elif/#else chain are alternate spellings of a
    // single declaration: at most one of them is compiled. Keep the first
    // branch so a completed conditional family answers with one target instead
    // of an ambiguity between build configurations. A callable's signature
    // keeps overloads apart. An alias's signature is only the type its branch
    // aliases, so alias branches of one chain stay one declaration (#2430);
    // an alias and a class in alternate branches stay apart.
    let mut seen_families = HashSet::default();
    selected.retain(|(candidate, _, _, family, _)| {
        family.is_none_or(|family| {
            let is_alias = cpp_unit_is_type_alias(context.analyzer, candidate);
            seen_families.insert((
                candidate.source().clone(),
                definition_symbol_key(candidate),
                is_alias,
                (!is_alias)
                    .then(|| candidate.signature().map(str::to_owned))
                    .flatten(),
                family,
            ))
        })
    });
    let mut selected: Vec<_> = selected
        .into_iter()
        .map(|(candidate, range, kind, _, _)| (candidate, range, kind))
        .collect();
    let unproven_link_unit = operation == NavigationOperation::Definition
        && selected
            .iter()
            .filter(|(_, _, kind)| *kind == CppOccurrenceRole::Definition)
            .count()
            > 1
        && selected
            .iter()
            .filter(|(_, _, kind)| *kind == CppOccurrenceRole::Definition)
            .map(|(candidate, _, _)| {
                (
                    definition_symbol_key(candidate),
                    candidate.signature().map(str::to_owned),
                )
            })
            .collect::<HashSet<_>>()
            .len()
            == 1;
    let truncated =
        source_ranges_truncated || selected.len() > brokk_bifrost_analysis::analyzer::usages::get_definition::MAX_NAVIGATION_TARGETS_PER_RESULT;
    selected.truncate(
        brokk_bifrost_analysis::analyzer::usages::get_definition::MAX_NAVIGATION_TARGETS_PER_RESULT,
    );
    DefinitionNavigationSelection {
        targets: selected
            .into_iter()
            .map(|(code_unit, declaration_range, _)| NavigationTarget {
                code_unit,
                declaration_range,
            })
            .collect(),
        structure_unavailable,
        unproven_link_unit,
        truncated,
    }
}

/// One classified occurrence of a navigation candidate: the candidate, the
/// declaration range it was seen at, that range's occurrence role, the
/// preprocessor conditional family the range sits in, and whether the range is
/// a pure virtual declaration.
type ClassifiedOccurrence = (
    CodeUnit,
    Option<Range>,
    CppOccurrenceRole,
    Option<(usize, usize)>,
    bool,
);

/// The distinct candidates of `classified` whose unit and occurrence role
/// satisfy `keep`, in a deterministic order.
fn distinct_units(
    classified: &[ClassifiedOccurrence],
    keep: impl Fn(&CodeUnit, CppOccurrenceRole) -> bool,
) -> Vec<CodeUnit> {
    let mut units: Vec<CodeUnit> = classified
        .iter()
        .filter(|(candidate, _, kind, _, _)| keep(candidate, *kind))
        .map(|(candidate, ..)| candidate.clone())
        .collect();
    sort_units(&mut units);
    units.dedup();
    units
}

/// Which of `declarations` no candidate body belongs to.
///
/// Two callables are one logical callable when they agree as declarations
/// ([`VisibilityIndex::same_logical_callable`], which resolves the written
/// parameter spellings rather than comparing the persisted strings) *and* the
/// cross-file identity evidence relates them: the same file, or external
/// linkage on both sides with the include graph relating the header to the
/// body. Neither half alone is the relation. The evidence alone admits two
/// genuine overloads declared in one file, and the declaration agreement alone
/// admits two like-signed `static` helpers in unrelated translation units.
fn cpp_declarations_without_own_body<'a>(
    context: &mut DefinitionBatchContext<'a, '_>,
    cpp: &'a CppAnalyzer,
    token: QueryToken<'_>,
    reference_file: &ProjectFile,
    declarations: &[CodeUnit],
    bodies: &[CodeUnit],
) -> HashSet<CodeUnit> {
    let analyzer = context.analyzer;
    let visibility = context
        .language_state::<CppDefinitionState>()
        .cpp_visibility(cpp, token, analyzer, reference_file);
    let dispatch = CppDispatch::new(analyzer, token);
    let graph = dispatch.source();
    declarations
        .iter()
        .filter(|declaration| {
            !bodies.iter().any(|body| {
                body.is_callable()
                    && visibility.same_logical_callable(&graph, declaration, body)
                    && cpp_callable_definitions_share_identity_evidence_with_visibility(
                        analyzer,
                        token,
                        &graph,
                        &visibility,
                        declaration,
                        body,
                    )
            })
        })
        .cloned()
        .collect()
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn resolve_cpp<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'a, '_>,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    exact_token_focus: bool,
    operation: Option<NavigationOperation>,
    evidence: &mut CallEvidence,
) -> DefinitionLookupOutcome {
    let Some(cpp) = resolve_analyzer::<CppAnalyzer>(analyzer) else {
        return no_definition("cpp_analyzer_unavailable", "C++ analyzer is unavailable");
    };
    let Some(tree) = tree else {
        return no_definition("cpp_parse_failed", "C++ source could not be parsed");
    };
    let report_stats = std::env::var_os("BIFROST_CPP_VISIBILITY_STATS").is_some();
    let visibility_started = Instant::now();
    if report_stats {
        eprintln!(
            "BIFROST_CPP_FORWARD_STATS phase=visibility status=started file={}",
            file.rel_path().display(),
        );
    }
    let visibility = context
        .language_state::<CppDefinitionState>()
        .cpp_visibility(cpp, token, analyzer, file);
    if report_stats {
        eprintln!(
            "BIFROST_CPP_FORWARD_STATS phase=visibility status=completed file={} elapsed_ms={}",
            file.rel_path().display(),
            visibility_started.elapsed().as_millis(),
        );
    }
    let class_ranges_started = Instant::now();
    if report_stats {
        eprintln!(
            "BIFROST_CPP_FORWARD_STATS phase=class_ranges status=started file={}",
            file.rel_path().display(),
        );
    }
    let class_ranges = context
        .language_state::<CppDefinitionState>()
        .cpp_class_ranges(analyzer, file);
    if report_stats {
        eprintln!(
            "BIFROST_CPP_FORWARD_STATS phase=class_ranges status=completed file={} elapsed_ms={}",
            file.rel_path().display(),
            class_ranges_started.elapsed().as_millis(),
        );
    }
    let root = tree.root_node();
    let node_select_started = Instant::now();
    if report_stats {
        eprintln!("BIFROST_CPP_FORWARD_PHASE phase=node_select status=started");
    }
    let Some(node) = smallest_named_node_covering(root, site.focus_start_byte, site.focus_end_byte)
    else {
        return no_definition(
            "no_indexed_definition",
            format!(
                "`{}` did not resolve to an indexed C++ definition",
                site.text
            ),
        );
    };
    if report_stats {
        eprintln!(
            "BIFROST_CPP_FORWARD_PHASE phase=node_select status=completed kind={} elapsed_ms={}",
            node.kind(),
            node_select_started.elapsed().as_millis(),
        );
    }
    if operation == Some(NavigationOperation::Definition)
        && cpp_is_non_reference_declaration_name(node)
        && let Some((declaration, _declaration_range, declaration_role)) =
            declaration_at_offset(analyzer, file, source, site.focus_start_byte)
        && declaration.is_callable()
        && declaration_role == CppOccurrenceRole::DeclarationOnly
    {
        // The exact prototype establishes the callable, but its body may be
        // indexed in another file. Expand only to declarations of that same
        // callable with source relationship evidence; navigation then selects
        // the body occurrences. Same-file evidence alone cannot distinguish
        // overloads, so signature agreement is required independently.
        let dispatch = CppDispatch::new(analyzer, token);
        let graph = dispatch.source();
        let mut candidates = analyzer
            .definitions_by_structured_name(declaration.fq(), Language::Cpp)
            .into_iter()
            .filter(|candidate| {
                visibility.same_logical_callable(&graph, &declaration, candidate)
                    && cpp_callable_definitions_share_identity_evidence_with_visibility(
                        analyzer,
                        token,
                        &graph,
                        &visibility,
                        &declaration,
                        candidate,
                    )
            })
            .collect::<Vec<_>>();
        candidates.push(declaration);
        return candidates_outcome(candidates);
    }
    if node.kind() == "this" && is_c_source_file(file) {
        let support = context.bounded_support();
        let ctx = CppLookupCtx {
            analyzer,
            support,
            file,
            visibility: visibility.as_ref(),
            source,
            root,
            class_ranges: Some(class_ranges.as_ref()),
        };
        let bindings = cpp_local_bindings_before(ctx, token, node, node.start_byte());
        return if bindings.is_shadowed("this") {
            no_definition("local_variable_reference", "`this` is a local C value")
        } else {
            no_definition(
                "no_indexed_definition",
                "C `this` has no visible local binding",
            )
        };
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let graph = dispatch.source();
    let macro_started = Instant::now();
    if report_stats {
        eprintln!("BIFROST_CPP_FORWARD_PHASE phase=macro status=started");
    }
    let macro_resolution = visibility.resolve_ordinary_macro_reference(&graph, file, node, source);
    if report_stats {
        eprintln!(
            "BIFROST_CPP_FORWARD_PHASE phase=macro status=completed elapsed_ms={}",
            macro_started.elapsed().as_millis(),
        );
    }
    match macro_resolution {
        OrdinaryMacroReferenceResolution::Resolved(macro_unit) => {
            return candidates_outcome(vec![macro_unit]);
        }
        OrdinaryMacroReferenceResolution::Ambiguous => {
            return no_definition(
                "ambiguous_cpp_macro_reference",
                format!(
                    "active C/C++ macro `{}` is ambiguous at this reference",
                    site.text
                ),
            );
        }
        OrdinaryMacroReferenceResolution::Missing => {}
    }
    if let Some(type_node) = visibility.function_macro_type_argument(file, node, source) {
        let support = context.bounded_support();
        let ctx = CppLookupCtx {
            analyzer,
            support,
            file,
            visibility: visibility.as_ref(),
            source,
            root,
            class_ranges: Some(class_ranges.as_ref()),
        };
        let type_name = cpp_node_text(type_node, source);
        if cpp_local_bindings_before(ctx, token, type_node, node.start_byte())
            .is_shadowed(type_name)
        {
            return no_definition(
                "local_variable_reference",
                format!("`{type_name}` is a local C value"),
            );
        }
        return resolve_cpp_type(
            analyzer,
            token,
            context,
            file,
            visibility.as_ref(),
            source,
            type_node,
            Some(class_ranges.as_ref()),
            exact_token_focus,
            operation,
        );
    }
    let recovered_c_value = recovered_c_new_expression_argument_at(
        node,
        site.focus_start_byte,
        site.focus_end_byte,
        graph.reference_uses_c_semantics(file),
    );
    let expression_role_type = recovered_c_value.is_none()
        && is_c_sizeof_expression_type_candidate(file, node)
        && cpp_type_node_resolves_lexically(analyzer, visibility.as_ref(), file, source, node);
    let reference = if let Some(value) = recovered_c_value {
        Some(CppReferenceNode::Identifier(value))
    } else if expression_role_type {
        Some(CppReferenceNode::Type(node))
    } else {
        cpp_reference_node(node)
    };
    if let Some(CppReferenceNode::Type(type_node)) = reference {
        if expression_role_type {
            let text = cpp_node_text(type_node, source);
            let support = context.bounded_support();
            let ctx = CppLookupCtx {
                analyzer,
                support,
                file,
                visibility: visibility.as_ref(),
                source,
                root,
                class_ranges: None,
            };
            let bindings = cpp_local_bindings_before(ctx, token, node, node.start_byte());
            if bindings.is_shadowed(text) {
                return no_definition(
                    "local_variable_reference",
                    format!("`{text}` is a local C value"),
                );
            }
        }
        if cpp_type_node_is_unqualified_name(type_node)
            && (cpp_type_node_is_local_constructor_argument(type_node)
                || (cpp_type_node_is_value_argument(type_node)
                    && !cpp_type_node_is_parameter_type(type_node)))
            && !cpp_type_node_resolves_lexically(
                analyzer,
                visibility.as_ref(),
                file,
                source,
                type_node,
            )
        {
            let text = cpp_node_text(type_node, source);
            let support = context.bounded_support();
            let ctx = CppLookupCtx {
                analyzer,
                support,
                file,
                visibility: visibility.as_ref(),
                source,
                root,
                class_ranges: None,
            };
            let bindings = cpp_local_bindings_before(ctx, token, node, node.start_byte());
            if bindings.is_shadowed(text) {
                return no_definition(
                    "local_variable_reference",
                    format!("`{text}` is a local C++ value"),
                );
            }
        }
        if cpp_is_non_reference_declaration_name(node) {
            return no_definition(
                "declaration_or_import_site",
                format!("`{}` is not a C++ reference site", site.text),
            );
        }
        let resolve_type_started = Instant::now();
        if report_stats {
            eprintln!("BIFROST_CPP_FORWARD_PHASE phase=resolve_cpp_type status=started");
        }
        let outcome = resolve_cpp_type(
            analyzer,
            token,
            context,
            file,
            visibility.as_ref(),
            source,
            type_node,
            Some(class_ranges.as_ref()),
            exact_token_focus,
            operation,
        );
        if report_stats {
            eprintln!(
                "BIFROST_CPP_FORWARD_PHASE phase=resolve_cpp_type status=completed elapsed_ms={}",
                resolve_type_started.elapsed().as_millis(),
            );
        }
        // A non-type template argument carries type syntax, so `N` in
        // `std::array<W, N>` arrives spelled exactly like the type argument `W`
        // beside it. When no type explains the leaf, the value namespace owns
        // it: a class's own `static constexpr` member, a namespace constant, or
        // an active local shadow (#2556). A template parameter is neither a
        // type nor a value, and a leaf the value namespace cannot explain
        // either keeps the type answer, whose import-boundary claim stays the
        // honest report for a template argument from an unindexed header.
        if outcome.definitions.is_empty()
            && is_type_shaped_template_argument_name(type_node)
            && !cpp_active_template_parameter_reference(type_node, source)
        {
            let text = cpp_node_text(type_node, source);
            let support = context.bounded_support();
            let ctx = CppLookupCtx {
                analyzer,
                support,
                file,
                visibility: visibility.as_ref(),
                source,
                root,
                class_ranges: Some(class_ranges.as_ref()),
            };
            let bindings = cpp_local_bindings_before(ctx, token, type_node, type_node.start_byte());
            if bindings.is_shadowed(text) {
                return no_definition(
                    "local_variable_reference",
                    format!("`{text}` is a local C++ value"),
                );
            }
            let candidates = cpp_visible_value_candidates(ctx, token, type_node, text);
            if !candidates.is_empty() {
                return cpp_guarded_field_candidates_outcome(
                    ctx.analyzer,
                    token,
                    ctx.visibility,
                    ctx.file,
                    type_node,
                    candidates,
                );
            }
        }
        return outcome;
    }

    let support = context.bounded_support();
    let ctx = CppLookupCtx {
        analyzer,
        support,
        file,
        visibility: visibility.as_ref(),
        source,
        root,
        class_ranges: Some(class_ranges.as_ref()),
    };
    match reference {
        Some(CppReferenceNode::Type(_)) => unreachable!("type references returned above"),
        Some(CppReferenceNode::Construction(construction)) => resolve_cpp_construction_type(
            ctx,
            token,
            construction,
            operation == Some(NavigationOperation::Declaration),
        ),
        Some(CppReferenceNode::Call(call)) => resolve_cpp_call(ctx, token, call, evidence),
        Some(CppReferenceNode::Field(field)) => resolve_cpp_field(ctx, token, field, None, None),
        Some(CppReferenceNode::Identifier(identifier)) => {
            if let Some((type_reference, member_node)) = c_offsetof_member_parts(identifier) {
                let dispatch = CppDispatch::new(ctx.analyzer, ctx.visibility.token());
                let CppLexicalScopeResolution::Resolved(scope) =
                    cpp_enclosing_lexical_scope_components(
                        type_reference,
                        &dispatch.source(),
                        ctx.visibility,
                        ctx.file,
                        ctx.source,
                    )
                else {
                    return no_definition(
                        "unresolved_offsetof_owner",
                        "the C offsetof aggregate owner is not lexically resolvable",
                    );
                };
                let Some(components) = cpp_type_name_components(type_reference, ctx.source) else {
                    return no_definition(
                        "unresolved_offsetof_owner",
                        "the C offsetof aggregate owner has no structured type path",
                    );
                };
                let visible_complete_owners = components.last().map_or_else(Vec::new, |terminal| {
                    ctx.visibility
                        .type_name_candidates(ctx.file, terminal)
                        .into_iter()
                        .filter(|candidate| {
                            candidate.is_class()
                                && ctx.visibility.external_type_candidate_visible_in_context(
                                    &dispatch.source(),
                                    ctx.file,
                                    candidate,
                                    type_reference,
                                )
                        })
                        .collect::<Vec<_>>()
                });
                if visible_complete_owners.len() > 1
                    && !visible_complete_owners
                        .iter()
                        .skip(1)
                        .all(|candidate| same_visible_symbol(visible_complete_owners[0], candidate))
                {
                    return no_definition(
                        "ambiguous_offsetof_owner",
                        "the C offsetof aggregate owner names competing visible definitions",
                    );
                }
                let CppLexicalTypeResolution::Resolved { unit: owner, .. } = ctx
                    .visibility
                    .resolve_type_components_lexically_for_forward(
                        &dispatch.source(),
                        ctx.file,
                        &components,
                        false,
                        &scope,
                    )
                else {
                    return no_definition(
                        "unresolved_offsetof_owner",
                        "the C offsetof aggregate owner is missing or ambiguous",
                    );
                };
                let member = cpp_node_text(member_node, ctx.source);
                let candidates = cpp_member_candidates(ctx, token, vec![owner], member, None, None)
                    .into_iter()
                    .filter(CodeUnit::is_field)
                    .collect::<Vec<_>>();
                return if candidates.is_empty() {
                    no_definition(
                        "no_indexed_definition",
                        format!("`{member}` did not resolve to a field of the C offsetof owner"),
                    )
                } else {
                    candidates_outcome(candidates)
                };
            }
            if is_c_offsetof_member_node(identifier) {
                return no_definition(
                    "malformed_offsetof_member",
                    "the C offsetof expression has no complete structured owner and member",
                );
            }
            let dispatch = CppDispatch::new(ctx.analyzer, ctx.visibility.token());
            let graph = dispatch.source();
            if let Some(designator_owner) = cpp_designated_initializer_owner(
                &graph,
                ctx.visibility,
                ctx.file,
                ctx.source,
                identifier,
            ) {
                let member = cpp_node_text(identifier, ctx.source);
                let CppDesignatedInitializerOwner::Resolved(owner) = designator_owner else {
                    return no_definition(
                        "unresolved_designated_initializer_owner",
                        format!("aggregate owner for designated field `{member}` is unresolved"),
                    );
                };
                let candidates = cpp_member_candidates(ctx, token, vec![owner], member, None, None)
                    .into_iter()
                    .filter(CodeUnit::is_field)
                    .collect::<Vec<_>>();
                return if candidates.is_empty() {
                    no_definition(
                        "no_indexed_definition",
                        format!("`{member}` did not resolve to an indexed C++ field"),
                    )
                } else {
                    candidates_outcome(candidates)
                };
            }
            if cpp_is_non_reference_declaration_name(identifier)
                || cpp_is_non_reference_preprocessor_token(identifier)
            {
                return no_definition(
                    "declaration_or_import_site",
                    format!("`{}` is not a C++ reference site", site.text),
                );
            }
            let text = cpp_node_text(identifier, ctx.source);
            if text.is_empty() {
                return no_definition("no_reference_text", "C++ identifier is blank");
            }
            if cpp_active_template_parameter_reference(identifier, ctx.source) {
                return no_definition(
                    "unresolved_template_parameter",
                    format!(
                        "`{text}` is an active C++ template parameter without an indexed definition"
                    ),
                );
            }
            let bindings =
                cpp_local_bindings_before(ctx, token, identifier, identifier.start_byte());
            if bindings.is_shadowed(text) {
                return no_definition(
                    "local_variable_reference",
                    format!("`{text}` is a local C++ value"),
                );
            }
            if let Some(initializer) = identifier
                .parent()
                .filter(|parent| parent.kind() == "field_initializer")
                && initializer
                    .child_by_field_name("name")
                    .or_else(|| initializer.named_child(0))
                    == Some(identifier)
                && let Some(enclosing_owner) = cpp_enclosing_class(
                    ctx.analyzer,
                    ctx.support,
                    ctx.visibility,
                    ctx.file,
                    ctx.source,
                    ctx.root,
                    identifier.start_byte(),
                )
            {
                if let Some(base_owner) = ctx.visibility.inherited_injected_class_owner(
                    &graph,
                    ctx.file,
                    &enclosing_owner,
                    text,
                ) {
                    let arity = ctx
                        .visibility
                        .call_arity_evidence(ctx.file, initializer, ctx.source)
                        .exact();
                    let constructors =
                        cpp_member_candidates(ctx, token, vec![base_owner], text, arity, None)
                            .into_iter()
                            .filter(|unit| unit.is_function() && unit.identifier() == text)
                            .collect::<Vec<_>>();
                    if !constructors.is_empty() {
                        return candidates_outcome(constructors);
                    }
                }
                // A member initializer `member(args)` on a field that holds a
                // class by value runs that class's constructor: the usage scan
                // proves the site as a constructor usage, so navigation must
                // name the selected constructors too, not only the field
                // (#3390). A pointer/reference member holds no subobject and
                // stays a plain field reference (#3286).
                let arity = ctx
                    .visibility
                    .call_arity_evidence(ctx.file, initializer, ctx.source)
                    .exact();
                let fields =
                    cpp_member_candidates(ctx, token, vec![enclosing_owner], text, None, None)
                        .into_iter()
                        .filter(|unit| unit.is_field() && unit.identifier() == text)
                        .collect::<Vec<_>>();
                let mut constructors = Vec::new();
                for field in &fields {
                    if !field_initializer_holds_subobject(&graph, ctx.visibility, field) {
                        continue;
                    }
                    let Some(type_owner) =
                        field_declared_binding(&graph, ctx.visibility, ctx.file, field)
                            .and_then(|binding| binding.unit)
                            .filter(|unit| unit.is_class())
                    else {
                        continue;
                    };
                    let constructor_name = type_owner.identifier().to_string();
                    constructors.extend(
                        cpp_member_candidates(
                            ctx,
                            token,
                            vec![type_owner],
                            &constructor_name,
                            arity,
                            None,
                        )
                        .into_iter()
                        .filter(|unit| unit.is_function() && unit.identifier() == constructor_name),
                    );
                }
                sort_units(&mut constructors);
                constructors.dedup();
                if !constructors.is_empty() {
                    return candidates_outcome(constructors);
                }
            }
            let candidates = cpp_visible_value_candidates(ctx, token, identifier, text);
            if !candidates.is_empty() {
                return cpp_guarded_field_candidates_outcome(
                    ctx.analyzer,
                    token,
                    ctx.visibility,
                    ctx.file,
                    identifier,
                    candidates,
                );
            }
            // A function used as a value (`pthread_create(..., worker, ...)`,
            // an initializer, or an assignment RHS) is an Identifier, not a
            // Call. Field lookup above is empty for that spelling.
            let candidates = ctx
                .support
                .file_identifier(ctx.file, text)
                .into_iter()
                .filter(|unit| {
                    cpp_unit_matches_kind(
                        ctx.analyzer,
                        ctx.support,
                        unit,
                        CppTargetKind::FreeFunction,
                    )
                })
                .collect::<Vec<_>>();
            if !candidates.is_empty() {
                return candidates_outcome(candidates);
            }
            let candidates = cpp_visible_name_candidates(
                ctx.analyzer,
                token,
                ctx.visibility,
                ctx.file,
                ctx.support,
                text,
                Some(CppTargetKind::FreeFunction),
                cpp_lexical_namespace(identifier, ctx.source).as_deref(),
            );
            if !candidates.is_empty() {
                return candidates_outcome(candidates);
            }
            no_definition(
                "no_indexed_definition",
                format!("`{text}` did not resolve to an indexed C++ definition"),
            )
        }
        None => no_definition(
            "unsupported_cpp_reference_shape",
            format!(
                "`{}` is a C++ `{}` reference shape that get_definition does not resolve yet",
                site.text,
                node.kind()
            ),
        ),
    }
}

pub(crate) struct CppBoundedTypeResolution {
    pub(crate) fqn: String,
    pub(crate) candidates: Vec<CodeUnit>,
    pub(crate) target_kind: TypeLookupTargetKind,
    pub(crate) ambiguous: bool,
}

#[derive(Clone, Copy)]
struct CppBoundedLocalBinding<'tree> {
    scope_start: usize,
    scope_end: usize,
    declaration_start: usize,
    type_node: Node<'tree>,
}

pub(crate) struct CppBoundedLocalBindingIndex<'tree> {
    bindings: HashMap<Box<str>, Vec<CppBoundedLocalBinding<'tree>>>,
}

impl<'tree> CppBoundedLocalBindingIndex<'tree> {
    fn binding_type_node(&self, source: &str, reference: Node<'tree>) -> Option<Node<'tree>> {
        let name = cpp_node_text(reference, source);
        let bindings = self.bindings.get(name)?;
        bindings
            .iter()
            .filter(|binding| {
                binding.declaration_start <= reference.start_byte()
                    && binding.scope_start <= reference.start_byte()
                    && reference.start_byte() < binding.scope_end
            })
            .min_by_key(|binding| {
                (
                    binding.scope_end.saturating_sub(binding.scope_start),
                    usize::MAX.saturating_sub(binding.declaration_start),
                )
            })
            .map(|binding| binding.type_node)
    }
}

/// Build the declaration/type candidates used by bounded C++ receiver lookup.
///
/// The ordinary resolver discovers these by walking the enclosing callable for
/// every reference. Semantic call resolution already has one callable-local
/// batch, so retain the same structured candidates in a short-lived index and
/// select among them by lexical scope at each reference.
pub(crate) fn cpp_bounded_local_binding_index<'tree>(
    callable: Node<'tree>,
    source: &str,
) -> CppBoundedLocalBindingIndex<'tree> {
    let mut bindings: HashMap<Box<str>, Vec<CppBoundedLocalBinding<'tree>>> = HashMap::default();
    let mut stack = vec![callable];
    while let Some(node) = stack.pop() {
        if node.id() != callable.id() && cpp_bounded_callable_declaration(node) {
            continue;
        }
        let type_node = node.child_by_field_name("type");
        if matches!(
            node.kind(),
            "parameter_declaration" | "optional_parameter_declaration"
        ) {
            if let Some(type_node) = type_node
                && let Some(declarator) = node.child_by_field_name("declarator")
                && let Some(name_node) =
                    brokk_bifrost_cpp::structural::declarator_name_node(declarator)
                && let Some(name) = source.get(name_node.byte_range())
            {
                let binding = CppBoundedLocalBinding {
                    scope_start: callable.start_byte(),
                    scope_end: callable.end_byte(),
                    declaration_start: node.start_byte(),
                    type_node,
                };
                bindings
                    .entry(Box::<str>::from(name))
                    .or_default()
                    .push(binding);
            }
        } else if node.kind() == "declaration"
            && let Some(type_node) = type_node
        {
            let mut cursor = node.walk();
            let mut declarators = node
                .children_by_field_name("declarator", &mut cursor)
                .collect::<Vec<_>>();
            if declarators.is_empty() {
                declarators.extend(
                    node.named_children(&mut cursor)
                        .filter(|child| child.kind() == "init_declarator"),
                );
            }
            for declarator in declarators {
                let Some(name_node) =
                    brokk_bifrost_cpp::structural::declarator_name_node(declarator)
                else {
                    continue;
                };
                let Some(name) = source.get(name_node.byte_range()) else {
                    continue;
                };
                let (scope_start, scope_end) = cpp_bounded_local_scope_range(node, callable);
                let binding = CppBoundedLocalBinding {
                    scope_start,
                    scope_end,
                    declaration_start: node.start_byte(),
                    type_node,
                };
                bindings
                    .entry(Box::<str>::from(name))
                    .or_default()
                    .push(binding);
            }
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev());
    }
    CppBoundedLocalBindingIndex { bindings }
}

fn cpp_bounded_local_scope_range(node: Node<'_>, fallback: Node<'_>) -> (usize, usize) {
    let mut current = node.parent();
    while let Some(candidate) = current {
        if candidate.kind() == "compound_statement" {
            return (candidate.start_byte(), candidate.end_byte());
        }
        if candidate.id() == fallback.id() {
            break;
        }
        current = candidate.parent();
    }
    (fallback.start_byte(), fallback.end_byte())
}

struct CppBoundedProvider<'a, 'tree> {
    analyzer: &'a dyn IAnalyzer,
    cpp: &'a CppAnalyzer,
    session: &'a ResolutionSession,
    known_local_names: Option<&'a HashSet<Box<str>>>,
    local_bindings: Option<&'a CppBoundedLocalBindingIndex<'tree>>,
    known_macro_names: Option<&'a HashSet<Box<str>>>,
}

impl<'a, 'tree> CppBoundedProvider<'a, 'tree> {
    fn binding_type_node(
        &self,
        file: &ProjectFile,
        source: &str,
        root: Node<'tree>,
        reference: Node<'tree>,
    ) -> Option<Node<'tree>> {
        let name = cpp_node_text(reference, source);
        if self
            .known_local_names
            .is_some_and(|names| !names.contains(name))
        {
            return None;
        }
        if let Some(bindings) = self.local_bindings
            && bindings.bindings.contains_key(name)
        {
            return bindings.binding_type_node(source, reference);
        }
        cpp_bounded_binding_type_node(file, source, root, reference, self.session)
    }

    fn limited_identifier_candidates(&self, identifier: &str) -> Vec<CodeUnit> {
        let memo = self.analyzer.definition_lookup_memo();
        if let Some(cached) = memo
            .as_ref()
            .and_then(|memo| memo.limited_identifier(self.analyzer, Language::Cpp, identifier))
        {
            return self.session.query_limited_rows(|limit| {
                if cached.len() >= limit {
                    LimitedQueryRows::incomplete(cached.into_iter().take(limit).collect(), limit)
                } else {
                    let inspected = cached.len();
                    LimitedQueryRows::complete(cached, inspected)
                }
            });
        }
        let rows = self.session.query_limited_rows(|limit| {
            self.cpp
                .identifier_candidates_limited(identifier, limit, || {
                    self.session.observe_cancellation()
                })
        });
        if self.session.observe_cancellation()
            && let Some(memo) = memo
        {
            memo.remember_limited_identifier(Language::Cpp, identifier, rows.clone());
        }
        rows
    }

    fn limited_fqn_candidates(&self, fqn: &str, normalized: bool) -> Vec<CodeUnit> {
        let memo = self.analyzer.definition_lookup_memo();
        if let Some(cached) = memo
            .as_ref()
            .and_then(|memo| memo.limited_fqn(self.analyzer, Language::Cpp, normalized, fqn))
        {
            return self.session.query_limited_rows(|limit| {
                if cached.len() >= limit {
                    LimitedQueryRows::incomplete(cached.into_iter().take(limit).collect(), limit)
                } else {
                    let inspected = cached.len();
                    LimitedQueryRows::complete(cached, inspected)
                }
            });
        }
        let rows = self.session.query_limited_rows(|limit| {
            self.cpp.fqn_candidates_limited(fqn, normalized, limit, || {
                self.session.observe_cancellation()
            })
        });
        if self.session.observe_cancellation()
            && let Some(memo) = memo
        {
            memo.remember_limited_fqn(Language::Cpp, normalized, fqn, rows.clone());
        }
        rows
    }

    fn definitions_named(&self, fqn: &str, terminal_name: &str) -> Vec<CodeUnit> {
        let relational = AnalyzerDefinitionLookup::new(self.analyzer, Language::Cpp);
        // The bounded physical index is cheap and already keyed by the
        // terminal identifier. Probe it before the relational FQN projections:
        // unresolved built-in spellings such as `unsigned` otherwise make a
        // large projection scan before the index can prove there is no target.
        // Keep the exact FQN filter as the resolution criterion, including for
        // live and overlay rows; a miss falls through to the relational paths.
        let raw_candidates = self.limited_identifier_candidates(terminal_name);
        let raw_matches = raw_candidates
            .iter()
            .filter(|candidate| candidate.fq_name() == fqn)
            .cloned()
            .collect::<Vec<_>>();
        if !raw_matches.is_empty() {
            return raw_matches;
        }
        let exact = self.limited_fqn_candidates(fqn, false);
        if !exact.is_empty() {
            return exact;
        }
        let normalized = self.limited_fqn_candidates(fqn, true);
        if !normalized.is_empty() {
            return normalized;
        }

        // Some live C++ declarations are held in the identifier projection
        // rather than the persisted-FQN projection. Keep this as the final
        // retrieval fallback after the exact paths, preserving the historical
        // exact-FQN filter for rekeyed rows.
        let reconciled_matches = self
            .session
            .query_limited_rows(|limit| {
                let mut rows = relational.identifier(terminal_name);
                let inspected = rows.len();
                if inspected > limit {
                    rows.truncate(limit);
                    LimitedQueryRows::incomplete(rows, inspected)
                } else {
                    LimitedQueryRows::complete(rows, inspected)
                }
            })
            .into_iter()
            .filter(|candidate| candidate.fq_name() == fqn)
            .collect::<Vec<_>>();
        if !reconciled_matches.is_empty() {
            return reconciled_matches;
        }
        Vec::new()
    }

    fn members_named(&self, owner: &CodeUnit, member: &str) -> Vec<CodeUnit> {
        let projected = self.session.query_limited_rows(|limit| {
            self.cpp
                .member_candidates_for_owner_limited(&owner.fq_name(), member, limit, || {
                    self.session.observe_cancellation()
                })
        });
        if !projected.is_empty() {
            return projected;
        }
        let member_fqn = format!("{}.{}", owner.fq_name(), member);
        self.definitions_named(&member_fqn, member)
            .into_iter()
            .filter(|candidate| candidate.identifier() == member)
            .collect()
    }

    fn signature_metadata(&self, unit: &CodeUnit) -> Vec<SignatureMetadata> {
        self.session
            .query_limited_rows(|limit| self.cpp.signature_metadata_limited(unit, limit))
    }
}

fn cpp_bounded_canonical_type_candidates(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    reference: Node<'_>,
    candidates: Vec<CodeUnit>,
) -> Vec<CodeUnit> {
    if !candidates
        .iter()
        .any(|candidate| cpp_unit_is_type_alias(provider.analyzer, candidate))
    {
        return candidates.into_iter().filter(CodeUnit::is_class).collect();
    }

    let scope = AnalyzerQueryScope::new(provider.analyzer);
    let token = scope.token();
    let dispatch = CppDispatch::new(provider.analyzer, token);
    let mut roots = HashSet::default();
    roots.insert(file.clone());
    let visibility = CppVisibilityIndex::build(
        provider.cpp.read_capability(),
        provider.cpp,
        token,
        &dispatch.source(),
        &roots,
    );
    candidates
        .into_iter()
        .filter_map(|candidate| {
            if cpp_unit_is_type_alias(provider.analyzer, &candidate) {
                visibility.canonical_type_unit_in_context(
                    &dispatch.source(),
                    file,
                    reference,
                    &candidate,
                )
            } else if candidate.is_class() {
                Some(candidate)
            } else {
                None
            }
        })
        .collect()
}

#[doc(hidden)]
pub fn resolve_cpp_bounded(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    resolve_cpp_bounded_impl(
        analyzer,
        file,
        source,
        tree,
        site,
        budget,
        cancellation,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_cpp_bounded_with_known_local_names(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
    known_local_names: &HashSet<Box<str>>,
    local_bindings: Option<&CppBoundedLocalBindingIndex<'_>>,
    known_macro_names: Option<&HashSet<Box<str>>>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    resolve_cpp_bounded_impl(
        analyzer,
        file,
        source,
        tree,
        site,
        budget,
        cancellation,
        Some(known_local_names),
        local_bindings,
        known_macro_names,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_cpp_bounded_impl(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
    budget: ReceiverAnalysisBudget,
    cancellation: Option<&CancellationToken>,
    known_local_names: Option<&HashSet<Box<str>>>,
    local_bindings: Option<&CppBoundedLocalBindingIndex<'_>>,
    known_macro_names: Option<&HashSet<Box<str>>>,
) -> BoundedResolution<DefinitionLookupOutcome> {
    let session = ResolutionSession::bounded(budget, cancellation);
    let Some(cpp) = resolve_analyzer::<CppAnalyzer>(analyzer) else {
        return session.finish(no_definition(
            "cpp_analyzer_unavailable",
            "C++ analyzer is unavailable",
        ));
    };
    if !brokk_bifrost_cpp::imports::receiver_query_supported(file) {
        return session.finish(no_definition(
            "cpp_c_receiver_unsupported",
            "bounded receiver traversal is intentionally unsupported for plain C",
        ));
    }
    let Some(tree) = tree else {
        return session.finish(no_definition(
            "cpp_parse_failed",
            "C++ source could not be parsed",
        ));
    };
    let provider = CppBoundedProvider {
        analyzer,
        cpp,
        session: &session,
        known_local_names,
        local_bindings,
        known_macro_names,
    };
    let outcome = resolve_cpp_bounded_in_session(&provider, file, source, tree.root_node(), site);
    session.finish(outcome)
}

fn resolve_cpp_bounded_in_session(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    site: &ResolvedReferenceSite,
) -> DefinitionLookupOutcome {
    let Some(node) = cpp_bounded_smallest_node(
        root,
        site.focus_start_byte,
        site.focus_end_byte,
        provider.session,
    ) else {
        return no_definition(
            "no_indexed_definition",
            format!(
                "`{}` did not resolve to an indexed C++ definition",
                site.text
            ),
        );
    };
    if cpp_bounded_preprocessing_boundary(node, provider.session) {
        return no_definition(
            "cpp_preprocessing_receiver_boundary",
            "C++ receiver resolution cannot prove the active preprocessing branch",
        );
    }
    if let Some(field) = cpp_bounded_enclosing_member_field(node, provider.session) {
        return resolve_cpp_bounded_member(provider, file, source, root, field);
    }

    match cpp_bounded_reference_node(node, provider.session) {
        Some(CppReferenceNode::Field(field)) => {
            resolve_cpp_bounded_member(provider, file, source, root, field)
        }
        Some(CppReferenceNode::Call(call)) => {
            let Some(function) = call
                .child_by_field_name("function")
                .or_else(|| call.child_by_field_name("declarator"))
            else {
                return no_definition(
                    "unsupported_cpp_reference_shape",
                    "C++ call expression has no structured function",
                );
            };
            resolve_cpp_bounded_call_target(provider, file, source, root, function)
        }
        Some(CppReferenceNode::Construction(construction)) => {
            let Some(type_node) = construction
                .child_by_field_name("type")
                .or_else(|| cpp_constructor_type_node(construction))
            else {
                return no_definition(
                    "unsupported_cpp_reference_shape",
                    "C++ construction has no structured type",
                );
            };
            cpp_bounded_type_candidates(provider, file, source, type_node).map_or_else(
                || {
                    no_definition(
                        "no_indexed_definition",
                        "C++ construction type is not indexed",
                    )
                },
                |resolution| candidates_outcome(resolution.candidates),
            )
        }
        Some(CppReferenceNode::Type(type_node)) => {
            cpp_bounded_type_candidates(provider, file, source, type_node).map_or_else(
                || {
                    no_definition(
                        "no_indexed_definition",
                        format!("`{}` did not resolve to an indexed C++ type", site.text),
                    )
                },
                |resolution| candidates_outcome(resolution.candidates),
            )
        }
        Some(CppReferenceNode::Identifier(identifier)) => {
            resolve_cpp_bounded_callable(provider, file, source, root, identifier)
        }
        None => no_definition(
            "unsupported_cpp_reference_shape",
            format!(
                "`{}` is a C++ `{}` reference shape that bounded receiver resolution does not support",
                site.text,
                node.kind()
            ),
        ),
    }
}

fn cpp_bounded_enclosing_member_field<'tree>(
    node: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if !session.scope_step() {
            return None;
        }
        if candidate.kind() == "field_expression" {
            return Some(candidate);
        }
        if matches!(
            candidate.kind(),
            "compound_statement"
                | "expression_statement"
                | "declaration"
                | "return_statement"
                | "co_return_statement"
        ) {
            return None;
        }
        current = candidate.parent();
    }
    None
}

fn cpp_bounded_reference_node<'tree>(
    node: Node<'tree>,
    session: &ResolutionSession,
) -> Option<CppReferenceNode<'tree>> {
    let mut current = node;
    loop {
        if !session.scope_step() {
            return None;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        let extends_reference = (matches!(
            parent.kind(),
            "qualified_identifier" | "scoped_identifier" | "scoped_type_identifier"
        ) && parent.child_by_field_name("name") == Some(current))
            || (matches!(
                parent.kind(),
                "dependent_name" | "template_function" | "template_method" | "template_type"
            ) && parent.child_by_field_name("name") == Some(current))
            || (parent.kind() == "field_expression"
                && parent.child_by_field_name("field") == Some(current))
            || (current.kind() != "call_expression"
                && parent.kind() == "call_expression"
                && parent.child_by_field_name("function") == Some(current))
            || (parent.kind() == "new_expression"
                && parent.start_byte() <= current.start_byte()
                && parent.end_byte() >= current.end_byte())
            || (parent.kind() == "compound_literal_expression"
                && parent.child_by_field_name("type") == Some(current));
        if !extends_reference {
            break;
        }
        current = parent;
    }

    // A C call with a Clang block literal argument parses under the
    // macro-declaration grammar as a bogus `function_definition` whose
    // declarator holds the callee and the argument prefix. The declarator plays
    // the call's role; its parameter list is the argument list.
    if current.kind() == "identifier"
        && let Some(declarator) = current.parent()
        && declarator.child_by_field_name("declarator") == Some(current)
        && recovered_c_block_call_envelope(declarator).is_some()
    {
        return Some(CppReferenceNode::Call(declarator));
    }

    match current.kind() {
        "new_expression" | "compound_literal_expression" => {
            Some(CppReferenceNode::Construction(current))
        }
        "call_expression" => Some(CppReferenceNode::Call(current)),
        "field_expression" => Some(CppReferenceNode::Field(current)),
        "type_identifier"
        | "namespace_identifier"
        | "qualified_identifier"
        | "template_type"
        | "scoped_type_identifier" => Some(CppReferenceNode::Type(current)),
        "identifier"
        | "field_identifier"
        | "preproc_arg"
        | "operator_name"
        | "operator_cast"
        | "destructor_name"
        | "literal_operator_name" => Some(CppReferenceNode::Identifier(current)),
        _ => None,
    }
}

fn resolve_cpp_bounded_member(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    field: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(member_node) = field
        .child_by_field_name("field")
        .and_then(|node| cpp_bounded_callable_name_node(node, provider.session))
    else {
        return no_definition(
            "no_member_name",
            "C++ field expression has no supported member name",
        );
    };
    let Some(receiver) = cpp_field_expression_receiver(field) else {
        return no_definition("no_member_receiver", "C++ field expression has no receiver");
    };
    let member = cpp_node_text(member_node, source);
    if member.is_empty() {
        return no_definition("no_member_name", "C++ member name is blank");
    }
    let external_owner_name = cpp_external_receiver_type_name_from_bounded_provider(
        provider, file, source, root, receiver,
    );
    let Some(resolution) =
        cpp_bounded_type_resolution_for_node(provider, file, source, root, receiver)
    else {
        if let Some(owner_name) = external_owner_name
            && matches!(
                crate::analyzer::cpp::external::external_member_resolution(
                provider.cpp,
                provider.analyzer.semantic_model_overlay_read().published().as_deref(),
                file,
                &owner_name,
                member,
                ),
                crate::analyzer::cpp::external::CppExternalMemberResolution::Indexed
                    | crate::analyzer::cpp::external::CppExternalMemberResolution::DeclaredUnindexed
            )
        {
            // gated upstream: the structured receiver type and exact activated
            // owner/member fact prove that this route leaves the workspace.
            brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_named_boundary(
                member.to_owned(),
            );
            return boundary_unchecked(
                format!("C++ member `{owner_name}::{member}` routes through an external header"),
                UnindexedClaim::external_boundary(
                    format!("{owner_name}::{member}"),
                    ClaimSubjectRole::Member,
                ),
            );
        }
        return no_definition(
            "unsupported_cpp_receiver",
            format!("receiver for C++ member `{member}` is not resolved"),
        );
    };

    let mut candidates = Vec::new();
    let mut ambiguous_base_subobject = false;
    for owner in resolution.candidates {
        if !provider.session.scope_step() {
            return no_definition(
                "cpp_receiver_budget_exhausted",
                "C++ member resolution exhausted its bounded owner traversal",
            );
        }
        let root_key = CppBoundedBaseSubobjectKey {
            virtual_root: None,
            non_virtual_path: vec![owner.clone()],
        };
        let mut subobjects = vec![CppBoundedBaseSubobject {
            owner,
            key: root_key,
            parent: None,
        }];
        let mut seen = HashSet::default();
        let mut level = vec![0];
        while !level.is_empty() {
            if !provider.session.scope_step() {
                return no_definition(
                    "cpp_receiver_budget_exhausted",
                    "C++ member resolution exhausted its bounded hierarchy traversal",
                );
            }
            let mut level_candidates = Vec::new();
            let mut candidate_subobjects = HashMap::default();
            let mut level_subobjects = Vec::new();
            for subobject_index in level {
                if !provider.session.scope_step() {
                    return no_definition(
                        "cpp_receiver_budget_exhausted",
                        "C++ member resolution exhausted its bounded hierarchy traversal",
                    );
                }
                let subobject = &subobjects[subobject_index];
                if !seen.insert(subobject.key.clone()) {
                    continue;
                }
                // Member lookup stops at the first declaring class. A field can
                // itself be callable, and hides same-named base methods.
                for candidate in provider.members_named(&subobject.owner, member) {
                    if candidate_subobjects
                        .insert(candidate.clone(), subobject.key.clone())
                        .is_some_and(|existing| existing != subobject.key)
                    {
                        ambiguous_base_subobject = true;
                    }
                    level_candidates.push(candidate);
                }
                level_subobjects.push(subobject_index);
            }
            if !level_candidates.is_empty() {
                candidates.extend(level_candidates);
                break;
            }
            let mut next_level = Vec::new();
            for subobject_index in level_subobjects {
                if !provider.session.scope_step() {
                    return no_definition(
                        "cpp_receiver_budget_exhausted",
                        "C++ member resolution exhausted its bounded hierarchy traversal",
                    );
                }
                let current_owner = subobjects[subobject_index].owner.clone();
                let current_key = subobjects[subobject_index].key.clone();
                for edge in cpp_bounded_direct_ancestor_edges(provider, &current_owner) {
                    let mut ancestor = Some(subobject_index);
                    let mut cycle = false;
                    while let Some(ancestor_index) = ancestor {
                        if !provider.session.scope_step() {
                            return no_definition(
                                "cpp_receiver_budget_exhausted",
                                "C++ member resolution exhausted its bounded hierarchy traversal",
                            );
                        }
                        let ancestor_subobject = &subobjects[ancestor_index];
                        if ancestor_subobject.owner == edge.target {
                            cycle = true;
                            break;
                        }
                        ancestor = ancestor_subobject.parent;
                    }
                    if cycle {
                        continue;
                    }
                    let key = if edge.is_virtual {
                        CppBoundedBaseSubobjectKey {
                            virtual_root: Some(edge.target.clone()),
                            non_virtual_path: Vec::new(),
                        }
                    } else {
                        let mut key = current_key.clone();
                        key.non_virtual_path.push(edge.target.clone());
                        key
                    };
                    let next_index = subobjects.len();
                    subobjects.push(CppBoundedBaseSubobject {
                        owner: edge.target,
                        key,
                        parent: Some(subobject_index),
                    });
                    next_level.push(next_index);
                }
            }
            level = next_level;
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    if candidates.is_empty() {
        return no_definition(
            "no_indexed_definition",
            format!("C++ member `{member}` is not indexed for the resolved receiver"),
        );
    }
    let mut outcome = candidates_outcome(candidates);
    if ambiguous_base_subobject && outcome.status == DefinitionLookupStatus::Resolved {
        outcome.status = DefinitionLookupStatus::Ambiguous;
        outcome.diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "cpp_ambiguous_base_subobject".to_string(),
            message: "C++ member is inherited through multiple non-virtual base subobjects"
                .to_string(),
        });
    }
    if resolution.ambiguous && outcome.status == DefinitionLookupStatus::Resolved {
        outcome.status = DefinitionLookupStatus::Ambiguous;
        outcome.diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "cpp_open_receiver_type".to_string(),
            message:
                "C++ receiver type crosses a template or otherwise incomplete structured boundary"
                    .to_string(),
        });
    }
    outcome
}

fn cpp_external_receiver_type_name_from_bounded_provider(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    receiver: Node<'_>,
) -> Option<String> {
    let type_node = match receiver.kind() {
        "identifier" | "field_identifier" => {
            provider.binding_type_node(file, source, root, receiver)?
        }
        "new_expression" | "compound_literal_expression" => receiver
            .child_by_field_name("type")
            .or_else(|| cpp_constructor_type_node(receiver))?,
        _ => return None,
    };
    let type_name = cpp_bounded_structured_type_path(type_node, source, provider.session)
        .map(|path| path.fqn)
        .or_else(|| {
            cpp_bounded_type_name_node(type_node, provider.session)
                .map(|name| cpp_node_text(name, source).to_owned())
        })?;
    (!type_name.is_empty()).then_some(type_name)
}

fn cpp_external_receiver_type_name_from_ast(
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    receiver: Node<'_>,
    known_local_names: Option<&HashSet<Box<str>>>,
    session: &ResolutionSession,
) -> Option<String> {
    let type_node = match receiver.kind() {
        "identifier" | "field_identifier" => {
            if known_local_names
                .is_some_and(|names| !names.contains(cpp_node_text(receiver, source)))
            {
                return None;
            }
            cpp_bounded_binding_type_node(file, source, root, receiver, session)?
        }
        "new_expression" | "compound_literal_expression" => receiver
            .child_by_field_name("type")
            .or_else(|| cpp_constructor_type_node(receiver))?,
        _ => return None,
    };
    let type_name = cpp_bounded_structured_type_path(type_node, source, session)
        .map(|path| path.fqn)
        .or_else(|| {
            cpp_bounded_type_name_node(type_node, session)
                .map(|name| cpp_node_text(name, source).to_owned())
        })?;
    (!type_name.is_empty()).then_some(type_name)
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct CppBoundedBaseSubobjectKey {
    virtual_root: Option<CodeUnit>,
    non_virtual_path: Vec<CodeUnit>,
}

struct CppBoundedBaseSubobject {
    owner: CodeUnit,
    key: CppBoundedBaseSubobjectKey,
    parent: Option<usize>,
}

#[derive(Clone, PartialEq, Eq)]
struct CppBoundedBaseEdge {
    target: CodeUnit,
    is_virtual: bool,
}

fn cpp_bounded_direct_ancestor_edges(
    provider: &CppBoundedProvider<'_, '_>,
    owner: &CodeUnit,
) -> Vec<CppBoundedBaseEdge> {
    if !owner.is_class() {
        return Vec::new();
    }
    let scope = AnalyzerQueryScope::new(provider.cpp);
    let dispatch = CppDispatch::new(provider.cpp, scope.token());
    let Some(facts) = dispatch.source().declaration_source_properties(owner) else {
        return Vec::new();
    };
    let mut edges = Vec::new();
    for fact in facts {
        for base in fact.bases {
            if !provider.session.scope_step() {
                return Vec::new();
            }
            let Some(name) =
                StructuredTypeName::new(base.components, fact.lexical_path.clone(), base.absolute)
            else {
                continue;
            };
            if let Some(resolution) = cpp_bounded_type_candidates_for_name(provider, &name) {
                edges.extend(
                    resolution
                        .candidates
                        .into_iter()
                        .map(|target| CppBoundedBaseEdge {
                            target,
                            is_virtual: base.is_virtual,
                        }),
                );
            }
        }
    }
    edges.sort_by(|left, right| {
        left.target
            .cmp(&right.target)
            .then(left.is_virtual.cmp(&right.is_virtual))
    });
    edges.dedup();
    edges
}

fn resolve_cpp_bounded_callable(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    let Some(name_node) = cpp_bounded_callable_name_node(node, provider.session) else {
        return no_definition(
            "unsupported_cpp_reference_shape",
            format!(
                "C++ callable `{}` is not an exact named callable",
                cpp_node_text(node, source)
            ),
        );
    };
    let name = cpp_node_text(name_node, source);
    if name_node.kind() == "primitive_type"
        || matches!(
            name,
            "bool"
                | "char"
                | "char8_t"
                | "char16_t"
                | "char32_t"
                | "double"
                | "float"
                | "int"
                | "long"
                | "short"
                | "signed"
                | "static_cast"
                | "dynamic_cast"
                | "const_cast"
                | "sizeof"
                | "alignof"
                | "decltype"
                | "noexcept"
                | "reinterpret_cast"
                | "typeid"
                | "unsigned"
                | "void"
                | "wchar_t"
        )
    {
        return no_definition(
            "no_indexed_definition",
            format!("C++ callable `{name}` is not indexed"),
        );
    }
    if provider
        .known_macro_names
        .is_some_and(|names| names.contains(name))
    {
        return no_definition(
            "no_indexed_definition",
            format!("C++ callable `{name}` is not indexed"),
        );
    }
    if node.id() == name_node.id()
        && provider
            .binding_type_node(file, source, root, name_node)
            .is_some()
    {
        return no_definition(
            "local_callable_reference",
            format!("C++ callable `{name}` is shadowed by a visible local binding"),
        );
    }
    let structured_path = cpp_bounded_structured_type_path(node, source, provider.session);
    let relative_fqn = structured_path
        .as_ref()
        .map(|path| path.fqn.as_str())
        .unwrap_or(name);
    let Some(lexical_scopes) = cpp_bounded_lexical_scope_fqns(node, source, provider.session)
    else {
        return no_definition(
            "cpp_receiver_budget_exhausted",
            "C++ callable resolution exhausted its bounded lexical traversal",
        );
    };
    let mut lookup_fqns = Vec::with_capacity(lexical_scopes.len() + 1);
    if !structured_path
        .as_ref()
        .is_some_and(|path| path.is_absolute)
    {
        lookup_fqns.extend(
            lexical_scopes
                .iter()
                .rev()
                .map(|scope| format!("{scope}.{relative_fqn}")),
        );
    }
    lookup_fqns.push(relative_fqn.to_owned());
    let mut candidates = Vec::new();
    if !structured_path
        .as_ref()
        .is_some_and(|path| path.is_absolute)
    {
        for scope in lexical_scopes.iter().rev() {
            if !provider.session.scope_step() {
                return no_definition(
                    "cpp_receiver_budget_exhausted",
                    "C++ callable resolution exhausted its bounded lexical traversal",
                );
            }
            let candidate_fqn = format!("{scope}.{relative_fqn}");
            candidates = provider
                .definitions_named(&candidate_fqn, name)
                .into_iter()
                .filter(CodeUnit::is_callable)
                .collect();
            if !candidates.is_empty() {
                break;
            }
        }
    }
    if candidates.is_empty() {
        candidates = provider
            .definitions_named(relative_fqn, name)
            .into_iter()
            .filter(CodeUnit::is_callable)
            .collect();
    }
    if candidates.is_empty() {
        no_definition(
            "no_indexed_definition",
            format!("C++ callable `{name}` is not indexed"),
        )
    } else {
        candidates_outcome(candidates)
    }
}

fn resolve_cpp_bounded_call_target(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    function: Node<'_>,
) -> DefinitionLookupOutcome {
    let function = cpp_member_call_callee(function);
    if function.kind() == "field_expression" {
        resolve_cpp_bounded_member(provider, file, source, root, function)
    } else {
        resolve_cpp_bounded_callable(provider, file, source, root, function)
    }
}

pub(crate) fn cpp_type_lookup_resolution_in_session(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    site: &ResolvedReferenceSite,
    session: &ResolutionSession,
) -> Option<CppBoundedTypeResolution> {
    let cpp = resolve_analyzer::<CppAnalyzer>(analyzer)?;
    if !brokk_bifrost_cpp::imports::receiver_query_supported(file) {
        return None;
    }
    let provider = CppBoundedProvider {
        analyzer,
        cpp,
        session,
        known_local_names: None,
        local_bindings: None,
        known_macro_names: None,
    };
    let node = cpp_bounded_smallest_node(
        tree.root_node(),
        site.focus_start_byte,
        site.focus_end_byte,
        session,
    )?;
    if cpp_bounded_preprocessing_boundary(node, session) {
        return None;
    }
    cpp_bounded_type_resolution_for_node(&provider, file, source, tree.root_node(), node)
}

fn cpp_bounded_type_resolution_for_node(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    mut node: Node<'_>,
) -> Option<CppBoundedTypeResolution> {
    loop {
        if !provider.session.scope_step() {
            return None;
        }
        node = match node.kind() {
            "parenthesized_expression" => node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))?,
            "pointer_expression" => node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))?,
            "cast_expression" => {
                let type_node = node.child_by_field_name("type")?;
                return cpp_bounded_type_candidates(provider, file, source, type_node);
            }
            _ => break,
        };
    }

    while let Some(parent) = node.parent() {
        if !provider.session.scope_step() {
            return None;
        }
        if matches!(
            parent.kind(),
            "qualified_identifier" | "scoped_type_identifier"
        ) && parent.child_by_field_name("name") == Some(node)
        {
            node = parent;
        } else {
            break;
        }
    }

    match node.kind() {
        "this" => cpp_bounded_current_receiver_type(provider, file, source, node),
        "identifier" | "field_identifier" => {
            let type_node = provider.binding_type_node(file, source, root, node)?;
            cpp_bounded_type_candidates(provider, file, source, type_node)
        }
        "new_expression" | "compound_literal_expression" => {
            let type_node = node
                .child_by_field_name("type")
                .or_else(|| cpp_constructor_type_node(node))?;
            cpp_bounded_type_candidates(provider, file, source, type_node)
        }
        "call_expression" => {
            let function = node.child_by_field_name("function")?;
            if let Some(construction) =
                cpp_bounded_type_candidates(provider, file, source, function)
            {
                return Some(CppBoundedTypeResolution {
                    target_kind: TypeLookupTargetKind::ValueExpression,
                    ..construction
                });
            }
            let definitions =
                resolve_cpp_bounded_call_target(provider, file, source, root, function);
            if definitions.status != DefinitionLookupStatus::Resolved {
                return None;
            }
            cpp_bounded_callable_return_type(provider, definitions.definitions.as_slice())
        }
        "field_expression" => {
            let definitions = resolve_cpp_bounded_member(provider, file, source, root, node);
            if definitions.status != DefinitionLookupStatus::Resolved {
                return None;
            }
            if definitions.definitions.iter().all(CodeUnit::is_field) {
                return cpp_bounded_field_type(provider, file, definitions.definitions.as_slice());
            }
            cpp_bounded_callable_return_type(provider, definitions.definitions.as_slice())
        }
        "type_identifier"
        | "namespace_identifier"
        | "qualified_identifier"
        | "scoped_type_identifier"
        | "template_type" => cpp_bounded_type_candidates(provider, file, source, node),
        _ => None,
    }
}

fn cpp_bounded_field_type(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    definitions: &[CodeUnit],
) -> Option<CppBoundedTypeResolution> {
    if definitions.is_empty() {
        return None;
    }
    let scope = AnalyzerQueryScope::new(provider.analyzer);
    let token = scope.token();
    let dispatch = CppDispatch::new(provider.analyzer, token);
    let mut roots = HashSet::default();
    roots.insert(file.clone());
    let visibility = CppVisibilityIndex::build(
        provider.cpp.read_capability(),
        provider.cpp,
        token,
        &dispatch.source(),
        &roots,
    );
    let field_type =
        cpp_unanimous_field_type(provider.analyzer, &visibility, file, definitions.iter())?;
    let unit = field_type.unit?;
    Some(CppBoundedTypeResolution {
        fqn: unit.fq_name(),
        candidates: vec![unit],
        target_kind: TypeLookupTargetKind::ValueExpression,
        ambiguous: false,
    })
}

fn cpp_bounded_callable_return_type(
    provider: &CppBoundedProvider<'_, '_>,
    definitions: &[CodeUnit],
) -> Option<CppBoundedTypeResolution> {
    if definitions.is_empty() {
        return None;
    }

    let mut resolved = Vec::new();
    for definition in definitions {
        if !provider.session.scope_step() {
            return None;
        }
        let metadata = provider.signature_metadata(definition);
        let mut definition_resolved = Vec::new();
        for identity in metadata
            .iter()
            .filter_map(SignatureMetadata::return_type_identity)
        {
            let name = identity.nominal_name_with(|| provider.session.scope_step())?;
            definition_resolved.push(cpp_bounded_type_candidates_for_name(provider, name)?);
        }

        if definition_resolved.is_empty() {
            return None;
        }
        resolved.extend(definition_resolved);
    }

    let first_fqn = resolved.first()?.fqn.clone();
    if resolved
        .iter()
        .any(|resolution| resolution.fqn != first_fqn)
    {
        return None;
    }
    let ambiguous = resolved.iter().any(|resolution| resolution.ambiguous);
    let mut candidates = resolved
        .into_iter()
        .flat_map(|resolution| resolution.candidates)
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    Some(CppBoundedTypeResolution {
        fqn: first_fqn,
        candidates,
        target_kind: TypeLookupTargetKind::ValueExpression,
        ambiguous,
    })
}

fn cpp_bounded_first_type_candidates(
    provider: &CppBoundedProvider<'_, '_>,
    scope_candidates: impl Iterator<Item = String>,
    mut candidates_for: impl FnMut(&str) -> Vec<CodeUnit>,
) -> Option<Vec<CodeUnit>> {
    for candidate_fqn in scope_candidates {
        if !provider.session.scope_step() {
            return None;
        }
        let candidates = candidates_for(&candidate_fqn);
        if !candidates.is_empty() {
            return Some(candidates);
        }
    }
    Some(Vec::new())
}

fn cpp_bounded_type_candidates_for_name(
    provider: &CppBoundedProvider<'_, '_>,
    name: &StructuredTypeName,
) -> Option<CppBoundedTypeResolution> {
    let terminal = name.path().last()?;
    let first_scope_depth = if name.is_absolute() {
        0
    } else {
        name.lexical_scope().len()
    };
    let scope_candidates = (0..=first_scope_depth).rev().map(|scope_depth| {
        let mut components = Vec::with_capacity(scope_depth.saturating_add(name.path().len()));
        components.extend_from_slice(&name.lexical_scope()[..scope_depth]);
        components.extend_from_slice(name.path());
        components.join(".")
    });
    let mut candidates = cpp_bounded_first_type_candidates(provider, scope_candidates, |fqn| {
        provider
            .definitions_named(fqn, terminal)
            .into_iter()
            .filter(CodeUnit::is_class)
            .collect()
    })?;
    sort_units(&mut candidates);
    candidates.dedup();
    if candidates.is_empty() {
        return None;
    }
    let distinct_fqns = candidates
        .iter()
        .map(CodeUnit::fq_name)
        .collect::<HashSet<_>>();
    Some(CppBoundedTypeResolution {
        fqn: if distinct_fqns.len() == 1 {
            candidates[0].fq_name()
        } else {
            name.path().join(".")
        },
        candidates,
        target_kind: TypeLookupTargetKind::ValueExpression,
        ambiguous: distinct_fqns.len() != 1,
    })
}

fn cpp_bounded_name_has_any_declaration(
    provider: &CppBoundedProvider<'_, '_>,
    lexical_scopes: &[String],
    relative_fqn: &str,
    name: &str,
) -> bool {
    for scope in lexical_scopes.iter().rev() {
        if !provider.session.scope_step() {
            return true;
        }
        if !provider
            .definitions_named(&format!("{scope}.{relative_fqn}"), name)
            .is_empty()
        {
            return true;
        }
    }
    !provider.definitions_named(relative_fqn, name).is_empty()
}

fn cpp_bounded_type_candidates(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<CppBoundedTypeResolution> {
    let node = cpp_c_autoptr_pointee_type_node(file, source, node).unwrap_or(node);
    if is_c_source_file(file)
        && matches!(node.kind(), "struct_specifier" | "union_specifier")
        && node.child_by_field_name("name").is_none()
    {
        let scope = AnalyzerQueryScope::new(provider.analyzer);
        let dispatch = CppDispatch::new(provider.analyzer, scope.token());
        let unit = anonymous_aggregate_owner(&dispatch.source(), file, node)?;
        return Some(CppBoundedTypeResolution {
            fqn: unit.fq_name(),
            candidates: vec![unit],
            target_kind: TypeLookupTargetKind::ValueExpression,
            ambiguous: false,
        });
    }
    // Block scope precedes every lexical tier below: a local class hides the
    // outer types of its spelling, and a name a block declares without a
    // minted class resolves to nothing rather than to an outer type.
    if !brokk_bifrost_cpp::graph::resolver::is_globally_qualified_cpp_name(node)
        && let Some(components) =
            brokk_bifrost_cpp::graph::resolver::cpp_type_name_components(node, source)
    {
        let scope = AnalyzerQueryScope::new(provider.analyzer);
        let dispatch = CppDispatch::new(provider.analyzer, scope.token());
        if let Some(resolution) = brokk_bifrost_cpp::graph::resolver::function_local_type_resolution(
            &dispatch.source(),
            file,
            node,
            &components,
            source,
        ) {
            let CppLexicalTypeResolution::Resolved { unit, .. } = resolution else {
                return None;
            };
            return Some(CppBoundedTypeResolution {
                fqn: unit.fq_name(),
                candidates: vec![unit],
                target_kind: if cpp_bounded_type_reference(node, provider.session) {
                    TypeLookupTargetKind::TypeReference
                } else {
                    TypeLookupTargetKind::ValueExpression
                },
                ambiguous: false,
            });
        }
    }
    let name_node = cpp_bounded_type_name_node(node, provider.session)?;
    let name = cpp_node_text(name_node, source);
    if name.is_empty() || matches!(name, "auto" | "decltype") {
        return None;
    }
    let structured_path = cpp_bounded_structured_type_path(node, source, provider.session);
    let relative_fqn = structured_path
        .as_ref()
        .map(|path| path.fqn.as_str())
        .unwrap_or(name);
    let lexical_scopes = cpp_bounded_lexical_scope_fqns(node, source, provider.session)?;
    let mut candidates = if structured_path
        .as_ref()
        .is_some_and(|path| path.is_absolute)
    {
        Vec::new()
    } else {
        cpp_bounded_first_type_candidates(
            provider,
            lexical_scopes
                .iter()
                .rev()
                .map(|scope| format!("{scope}.{relative_fqn}")),
            |candidate_fqn| {
                cpp_bounded_canonical_type_candidates(
                    provider,
                    file,
                    node,
                    provider.definitions_named(candidate_fqn, name),
                )
            },
        )?
    };
    if candidates.is_empty() {
        candidates = cpp_bounded_canonical_type_candidates(
            provider,
            file,
            node,
            provider.definitions_named(relative_fqn, name),
        );
    }
    // GLib `G_DECLARE_*` and the same token-paste idiom mint `typedef struct _T T`
    // without leaving an indexed `T`. When no declaration named `T` exists, the
    // unique file-scope tag `_T` is that type (#2370).
    if candidates.is_empty()
        && is_c_source_file(file)
        && !name.starts_with('_')
        && !name.contains("::")
        && !cpp_bounded_name_has_any_declaration(provider, &lexical_scopes, relative_fqn, name)
    {
        let tag = format!("_{name}");
        if !structured_path
            .as_ref()
            .is_some_and(|path| path.is_absolute)
        {
            for scope in lexical_scopes.iter().rev() {
                if !provider.session.scope_step() {
                    return None;
                }
                let candidate_fqn = format!("{scope}.{tag}");
                candidates = provider
                    .definitions_named(&candidate_fqn, &tag)
                    .into_iter()
                    .filter(CodeUnit::is_class)
                    .collect();
                if !candidates.is_empty() {
                    break;
                }
            }
        }
        if candidates.is_empty() {
            candidates = provider
                .definitions_named(&tag, &tag)
                .into_iter()
                .filter(CodeUnit::is_class)
                .collect();
        }
    }
    sort_units(&mut candidates);
    candidates.dedup();
    if candidates.is_empty() {
        return None;
    }
    let ambiguous = candidates
        .iter()
        .map(CodeUnit::fq_name)
        .collect::<HashSet<_>>()
        .len()
        != 1
        || cpp_bounded_template_boundary(node, provider.session);
    let fqn = if candidates.len() == 1 {
        candidates[0].fq_name()
    } else {
        structured_path
            .map(|path| path.fqn)
            .unwrap_or_else(|| name.to_string())
    };
    Some(CppBoundedTypeResolution {
        fqn,
        candidates,
        target_kind: if cpp_bounded_type_reference(node, provider.session) {
            TypeLookupTargetKind::TypeReference
        } else {
            TypeLookupTargetKind::ValueExpression
        },
        ambiguous,
    })
}

fn cpp_bounded_current_receiver_type(
    provider: &CppBoundedProvider<'_, '_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<CppBoundedTypeResolution> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if !provider.session.scope_step() {
            return None;
        }
        if matches!(
            parent.kind(),
            "class_specifier" | "struct_specifier" | "union_specifier"
        ) && let Some(name) = parent.child_by_field_name("name")
        {
            let mut resolution = cpp_bounded_type_candidates(provider, file, source, name)?;
            resolution.target_kind = TypeLookupTargetKind::ValueExpression;
            return Some(resolution);
        }
        current = parent.parent();
    }
    None
}

fn cpp_bounded_binding_type_node<'tree>(
    file: &ProjectFile,
    source: &str,
    root: Node<'tree>,
    reference: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    let name = cpp_node_text(reference, source);
    let callable = cpp_bounded_enclosing_callable(reference, session)?;
    let mut best: Option<(usize, usize, Node<'tree>)> = None;
    let mut stack = vec![callable];
    while let Some(node) = stack.pop() {
        if !session.scope_step() {
            return None;
        }
        if node.start_byte() > reference.start_byte() {
            continue;
        }
        if node.id() != callable.id() && cpp_bounded_callable_declaration(node) {
            continue;
        }
        if let Some(binding) = cpp_c_autoptr_statement_binding(file, source, node)
            && cpp_node_text(binding.name_node, source) == name
        {
            let scope = cpp_bounded_enclosing_scope(node, callable, session)?;
            if scope.start_byte() <= reference.start_byte()
                && reference.start_byte() < scope.end_byte()
            {
                let candidate = (
                    scope.end_byte().saturating_sub(scope.start_byte()),
                    usize::MAX.saturating_sub(node.start_byte()),
                    binding.type_node,
                );
                if best
                    .as_ref()
                    .is_none_or(|current| (candidate.0, candidate.1) < (current.0, current.1))
                {
                    best = Some(candidate);
                }
            }
        }
        if matches!(node.kind(), "parameter_declaration" | "declaration")
            && let Some(type_node) = node.child_by_field_name("type")
        {
            let scope = if node.kind() == "parameter_declaration" {
                callable
            } else {
                cpp_bounded_enclosing_scope(node, callable, session)?
            };
            if scope.start_byte() <= reference.start_byte()
                && reference.start_byte() < scope.end_byte()
            {
                let mut declarators = Vec::new();
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    declarators.push(declarator);
                }
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if !session.scope_step() {
                        return None;
                    }
                    if child.kind() == "init_declarator" {
                        declarators.push(child);
                    }
                }
                if declarators.into_iter().any(|declarator| {
                    cpp_bounded_declarator_name_node(declarator, session)
                        .is_some_and(|name_node| cpp_node_text(name_node, source) == name)
                }) {
                    let candidate = (
                        scope.end_byte().saturating_sub(scope.start_byte()),
                        usize::MAX.saturating_sub(node.start_byte()),
                        type_node,
                    );
                    if best
                        .as_ref()
                        .is_none_or(|current| (candidate.0, candidate.1) < (current.0, current.1))
                    {
                        best = Some(candidate);
                    }
                }
            }
        }
        let mut cursor = node.walk();
        let mut children = Vec::new();
        for child in node.named_children(&mut cursor) {
            if !session.scope_step() {
                return None;
            }
            children.push(child);
        }
        stack.extend(children.into_iter().rev());
    }
    let _ = root;
    best.map(|(_, _, type_node)| type_node)
}

fn cpp_bounded_enclosing_callable<'tree>(
    node: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if !session.scope_step() {
            return None;
        }
        if cpp_bounded_callable_declaration(candidate) {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

fn cpp_bounded_callable_declaration(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_definition" | "lambda_expression" | "operator_cast_definition"
    )
}

fn cpp_bounded_enclosing_scope<'tree>(
    node: Node<'tree>,
    fallback: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    let mut current = node.parent();
    while let Some(candidate) = current {
        if !session.scope_step() {
            return None;
        }
        if candidate.kind() == "compound_statement" {
            return Some(candidate);
        }
        if candidate.id() == fallback.id() {
            break;
        }
        current = candidate.parent();
    }
    Some(fallback)
}

fn cpp_bounded_declarator_name_node<'tree>(
    mut node: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    loop {
        if !session.scope_step() {
            return None;
        }
        match node.kind() {
            "identifier" | "field_identifier" => return Some(node),
            "qualified_identifier" => node = node.child_by_field_name("name")?,
            "function_declarator"
            | "pointer_declarator"
            | "array_declarator"
            | "init_declarator"
            | "attributed_declarator" => node = node.child_by_field_name("declarator")?,
            "reference_declarator" | "parenthesized_declarator" => node = node.named_child(0)?,
            _ => return None,
        }
    }
}

fn cpp_bounded_callable_name_node<'tree>(
    mut node: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    loop {
        if !session.scope_step() {
            return None;
        }
        node = match node.kind() {
            "identifier"
            | "field_identifier"
            | "type_identifier"
            | "namespace_identifier"
            | "operator_name"
            | "operator_cast"
            | "destructor_name"
            | "literal_operator_name"
            | "primitive_type" => return Some(node),
            "dependent_name" | "template_function" | "template_method" | "template_type" => {
                node.child_by_field_name("name")?
            }
            "qualified_identifier" | "scoped_identifier" | "scoped_type_identifier" => {
                let mut cursor = node.walk();
                let mut selected = None;
                for child in node.children_by_field_name("name", &mut cursor) {
                    if !session.scope_step() {
                        return None;
                    }
                    if child.is_named() {
                        selected = Some(child);
                    }
                }
                selected?
            }
            "field_expression" => node.child_by_field_name("field")?,
            "parenthesized_expression" => {
                let mut cursor = node.walk();
                let mut children = node.named_children(&mut cursor);
                let child = children.next()?;
                if !session.scope_step() || children.next().is_some() {
                    return None;
                }
                child
            }
            _ => return None,
        };
    }
}

fn cpp_bounded_type_name_node<'tree>(
    mut node: Node<'tree>,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    loop {
        if !session.scope_step() {
            return None;
        }
        match node.kind() {
            "type_identifier" | "namespace_identifier" | "identifier" => return Some(node),
            "qualified_identifier" | "scoped_type_identifier" => {
                node = node.child_by_field_name("name")?
            }
            "template_type" | "dependent_type" => {
                node = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0))?
            }
            "type_descriptor" | "sized_type_specifier" | "placeholder_type_specifier" => {
                node = node
                    .child_by_field_name("type")
                    .or_else(|| node.named_child(0))?
            }
            _ => return None,
        }
    }
}

struct CppBoundedStructuredPath {
    fqn: String,
    is_absolute: bool,
}

fn cpp_bounded_structured_type_path(
    node: Node<'_>,
    source: &str,
    session: &ResolutionSession,
) -> Option<CppBoundedStructuredPath> {
    let mut components = Vec::new();
    let mut pending = vec![node];
    let mut is_absolute = false;
    while let Some(candidate) = pending.pop() {
        if !session.scope_step() {
            return None;
        }
        is_absolute |= candidate.child_by_field_name("scope").is_none()
            && candidate.child(0).is_some_and(|child| child.kind() == "::");
        match candidate.kind() {
            "namespace_identifier"
            | "type_identifier"
            | "identifier"
            | "field_identifier"
            | "operator_name"
            | "destructor_name" => {
                let component = cpp_node_text(candidate, source);
                if !component.is_empty() {
                    components.push(component.to_string());
                }
            }
            "qualified_identifier" | "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(name) = candidate.child_by_field_name("name") {
                    pending.push(name);
                }
                if let Some(scope) = candidate.child_by_field_name("scope") {
                    pending.push(scope);
                }
            }
            "template_type" | "template_function" | "template_method" | "dependent_type"
            | "dependent_name" => {
                if let Some(name) = candidate.child_by_field_name("name") {
                    pending.push(name);
                }
            }
            _ => {}
        }
    }
    (components.len() > 1 || is_absolute).then(|| CppBoundedStructuredPath {
        fqn: components.join("."),
        is_absolute,
    })
}

fn cpp_bounded_lexical_scope_fqns(
    node: Node<'_>,
    source: &str,
    session: &ResolutionSession,
) -> Option<Vec<String>> {
    let mut scopes = Vec::new();
    let mut current = node.parent();
    while let Some(candidate) = current {
        if !session.scope_step() {
            return None;
        }
        if matches!(
            candidate.kind(),
            "namespace_definition" | "class_specifier" | "struct_specifier" | "union_specifier"
        ) && let Some(name_node) = candidate.child_by_field_name("name")
            && !(name_node.start_byte() <= node.start_byte()
                && node.end_byte() <= name_node.end_byte())
        {
            let scope = cpp_bounded_structured_type_path(name_node, source, session)
                .map(|path| path.fqn)
                .unwrap_or_else(|| cpp_node_text(name_node, source).to_string());
            if !scope.is_empty() {
                scopes.push(scope);
            }
        }
        current = candidate.parent();
    }
    scopes.reverse();
    let mut fqns = Vec::with_capacity(scopes.len());
    let mut prefix = String::new();
    for scope in scopes {
        if !session.scope_step() {
            return None;
        }
        if !prefix.is_empty() {
            prefix.push('.');
        }
        prefix.push_str(&scope);
        fqns.push(prefix.clone());
    }
    Some(fqns)
}

fn cpp_bounded_type_reference(node: Node<'_>, session: &ResolutionSession) -> bool {
    if matches!(
        node.kind(),
        "type_identifier"
            | "namespace_identifier"
            | "qualified_identifier"
            | "scoped_type_identifier"
            | "template_type"
    ) {
        if !session.scope_step() {
            return false;
        }
        return node.parent().is_some_and(|parent| {
            matches!(
                parent.kind(),
                "field_expression" | "qualified_identifier" | "scoped_identifier"
            )
        });
    }
    false
}

fn cpp_bounded_template_boundary(node: Node<'_>, session: &ResolutionSession) -> bool {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if !session.scope_step() {
            return true;
        }
        if matches!(
            candidate.kind(),
            "template_type"
                | "template_method"
                | "template_function"
                | "dependent_type"
                | "dependent_name"
        ) {
            return true;
        }
        if matches!(
            candidate.kind(),
            "statement" | "declaration" | "function_definition" | "translation_unit"
        ) {
            return false;
        }
        current = candidate.parent();
    }
    false
}

fn cpp_bounded_preprocessing_boundary(node: Node<'_>, session: &ResolutionSession) -> bool {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if !session.scope_step() {
            return true;
        }
        if candidate.kind().starts_with("preproc_") || candidate.kind() == "ERROR" {
            return true;
        }
        current = candidate.parent();
    }
    false
}

fn cpp_bounded_smallest_node<'tree>(
    root: Node<'tree>,
    start: usize,
    end: usize,
    session: &ResolutionSession,
) -> Option<Node<'tree>> {
    if start >= end {
        return None;
    }
    brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        root,
        start,
        end,
        || session.scope_step(),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn parse_cpp_tree(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_cpp::LANGUAGE.into())
        .ok()?;
    parser.parse(source, None)
}

#[derive(Clone, Copy)]
#[doc(hidden)]
pub enum CppReferenceNode<'tree> {
    Type(Node<'tree>),
    Construction(Node<'tree>),
    Call(Node<'tree>),
    Field(Node<'tree>),
    Identifier(Node<'tree>),
}

#[derive(Clone, Copy)]
struct CppLookupCtx<'a, 'tree> {
    analyzer: &'a dyn IAnalyzer,
    support: &'a dyn BoundedDefinitionLookup,
    file: &'a ProjectFile,
    visibility: &'a CppVisibilityIndex<'a>,
    source: &'a str,
    root: Node<'tree>,
    class_ranges: Option<&'a ClassRangeIndex>,
}

#[doc(hidden)]
pub fn cpp_reference_node(node: Node<'_>) -> Option<CppReferenceNode<'_>> {
    // In an out-of-line destructor definition, the terminal identifier in
    // `owner::~owner` names the same type as the structured qualifier.  It is
    // not a declaration of a separate callable named `owner`.
    if node.kind() == "identifier"
        && let Some(destructor) = node
            .parent()
            .filter(|parent| parent.kind() == "destructor_name")
        && let Some(qualified) = destructor.parent().filter(|parent| {
            parent.kind() == "qualified_identifier"
                && parent.child_by_field_name("name") == Some(destructor)
        })
        && let Some(scope) = qualified.child_by_field_name("scope")
    {
        return Some(CppReferenceNode::Type(scope));
    }

    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "ERROR"
            && parent.parent().is_some_and(|call| {
                call.kind() == "call_expression"
                    && cpp_explicit_operator_name(call) == Some(current)
            })
        {
            current = parent.parent()?;
            continue;
        }
        // A qualified template-id can be represented as a `template_type`
        // nested in the `name` field of its `qualified_identifier` (for
        // example `std::remove_reference_t<C>`).  Keep that explicit scope
        // on the reference.  Template-types used as the `scope` of a
        // qualified access (for example `Vector<T>::value`) remain focused on
        // the template itself and must not climb into the outer member path.
        if (current.kind() != "template_type"
            || parent
                .child_by_field_name("name")
                .is_some_and(|name| cpp_same_node(name, current)))
            && matches!(
                parent.kind(),
                "qualified_identifier" | "scoped_identifier" | "scoped_type_identifier"
            )
            && qualified_access_focus(current, parent, &["scope"], &["name"])
                == Some(QualifiedAccessFocus::Member)
        {
            current = parent;
            continue;
        }
        if matches!(
            parent.kind(),
            "dependent_name" | "template_function" | "template_method" | "template_type"
        ) && parent.child_by_field_name("name") == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "field_expression"
            && parent.child_by_field_name("field") == Some(current)
        {
            current = parent;
            continue;
        }
        if current.kind() == "field_expression" && parent.kind() == "parenthesized_expression" {
            let mut group = parent;
            while let Some(outer) = group.parent() {
                if outer.kind() != "parenthesized_expression" {
                    break;
                }
                let mut cursor = outer.walk();
                let mut children = outer
                    .named_children(&mut cursor)
                    .filter(|node| node.kind() != "comment");
                if children.next() != Some(group) || children.next().is_some() {
                    break;
                }
                group = outer;
            }
            if cpp_member_call_callee(group) == current
                && group.parent().is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call.child_by_field_name("function") == Some(group)
                })
            {
                current = group;
                continue;
            }
        }
        // Keep the call whose callee contains the focused token.  In
        // `factory()(arg)`, the inner call is itself the outer call's callee,
        // but lookup at `factory` must not move to the outer invocation.
        if current.kind() != "call_expression"
            && parent.kind() == "call_expression"
            && parent.child_by_field_name("function") == Some(current)
        {
            current = parent;
            continue;
        }
        if parent.kind() == "new_expression"
            && parent.start_byte() <= current.start_byte()
            && parent.end_byte() >= current.end_byte()
        {
            current = parent;
            continue;
        }
        if parent.kind() == "compound_literal_expression"
            && parent.child_by_field_name("type") == Some(current)
        {
            current = parent;
            continue;
        }
        break;
    }

    // A C call with a Clang block literal argument parses under the
    // macro-declaration grammar as a bogus `function_definition` whose
    // declarator holds the callee and the argument prefix. The declarator plays
    // the call's role; its parameter list is the argument list.
    if current.kind() == "identifier"
        && let Some(declarator) = current.parent()
        && declarator.child_by_field_name("declarator") == Some(current)
        && recovered_c_block_call_envelope(declarator).is_some()
    {
        return Some(CppReferenceNode::Call(declarator));
    }

    match current.kind() {
        "new_expression" | "compound_literal_expression" => {
            Some(CppReferenceNode::Construction(current))
        }
        "call_expression" => Some(CppReferenceNode::Call(current)),
        "field_expression" => Some(CppReferenceNode::Field(current)),
        "type_identifier"
        | "namespace_identifier"
        | "qualified_identifier"
        | "template_type"
        | "scoped_type_identifier" => Some(CppReferenceNode::Type(current)),
        // ABI 15 can recover the nested template-id in the issue #1537
        // return type as a `template_function` directly in the outer
        // template argument list.  Admit this shape only when that list is
        // owned by a template type and the owner reaches a type descriptor
        // through real AST fields. The type resolver must still prove a
        // visible type binding; this syntax path alone establishes no identity.
        // Expression-shaped template functions
        // stop before this path at their call/pointer expression.
        "template_function" if cpp_template_function_has_type_owner(current) => {
            Some(CppReferenceNode::Type(current))
        }
        "identifier"
        | "field_identifier"
        | "preproc_arg"
        | "operator_name"
        | "operator_cast"
        | "destructor_name"
        | "literal_operator_name" => Some(CppReferenceNode::Identifier(current)),
        _ => None,
    }
}

fn cpp_type_node_is_value_argument(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if matches!(parent.kind(), "argument_list" | "initializer_list") {
            return true;
        }
        if matches!(
            parent.kind(),
            "declaration"
                | "field_declaration"
                | "parameter_declaration"
                | "optional_parameter_declaration"
                | "function_definition"
                | "lambda_expression"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

fn cpp_type_node_is_unqualified_name(node: Node<'_>) -> bool {
    cpp_unqualified_type_name_node(node).is_some()
}

fn cpp_unqualified_type_name_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "type_identifier" | "namespace_identifier" => Some(node),
        "template_type" => node
            .child_by_field_name("name")
            .filter(|name| matches!(name.kind(), "type_identifier" | "namespace_identifier")),
        _ => None,
    }
}

fn cpp_type_node_is_parameter_type(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "parameter_declaration" | "optional_parameter_declaration"
        ) {
            return brokk_bifrost_cpp::declarations::cpp_type_field_contains_node(parent, node);
        }
        if matches!(
            parent.kind(),
            "function_definition" | "lambda_expression" | "compound_statement"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

fn cpp_type_node_is_declaration_type(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "parameter_declaration"
                | "optional_parameter_declaration"
                | "declaration"
                | "field_declaration"
                | "function_definition"
        ) {
            return brokk_bifrost_cpp::declarations::cpp_type_field_contains_node(parent, node);
        }
        if matches!(
            parent.kind(),
            "compound_statement"
                | "return_statement"
                | "expression_statement"
                | "argument_list"
                | "initializer_list"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

fn cpp_type_node_resolves_lexically(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> bool {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let name = normalize_cpp_type_text(cpp_node_text(node, source));
    if name.is_empty() {
        return false;
    }
    let CppLexicalScopeResolution::Resolved(scope) =
        cpp_enclosing_lexical_scope_components(node, &dispatch.source(), visibility, file, source)
    else {
        return false;
    };
    matches!(
        visibility.resolve_type_components_lexically_for_forward(
            &dispatch.source(),
            file,
            &[name],
            false,
            &scope,
        ),
        CppLexicalTypeResolution::Resolved { unit, .. }
            if visibility.external_type_candidate_visible_in_context(&dispatch.source(), file, &unit, node)
    )
}

fn cpp_type_node_is_local_constructor_argument(mut node: Node<'_>) -> bool {
    let mut inside_parameter = false;
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "parameter_declaration" | "optional_parameter_declaration" => {
                inside_parameter = true;
            }
            "function_declarator" if inside_parameter => {
                let mut declaration = parent.parent();
                while let Some(current) = declaration {
                    if current.kind() == "declaration" {
                        return cpp_enclosing_local_scope(current).is_some();
                    }
                    if matches!(current.kind(), "function_definition" | "field_declaration") {
                        return false;
                    }
                    declaration = current.parent();
                }
                return false;
            }
            "function_definition" | "lambda_expression" => return false,
            _ => {}
        }
        node = parent;
    }
    false
}

/// Resolve a `::`-qualified C++ type reference against the *enclosing namespaces*
/// of the reference site, trying each namespace prefix from innermost to the
/// global scope. This is the sibling-namespace shape (issue #1163): `inner::Gizmo`
/// referenced from inside `namespace outer { namespace deep { ... } }` resolves to
/// `outer::inner::Gizmo`.
///
/// With interned segments authoritative end-to-end (M4), C++'s mixed-separator
/// store no longer blocks this. The reference is re-interned with C++
/// namespace-qualified kinds — interior segments are namespaces
/// ([`SegmentKind::Package`]), the leaf is the referenced type
/// ([`SegmentKind::Type`]) — so composing it onto a namespace prefix renders in
/// the exact `::`-headed / `.`-terminated spelling the store keys nested-namespace
/// types by (`outer::inner.Gizmo`), and the walk descends the scope's `::`-joined
/// namespace head, which the shared dot-only enclosing-scope walk deliberately
/// never does. Each composed candidate is matched against the string-keyed
/// `definitions` index, so a hit is a real indexed declaration — never a guess;
/// the interior-namespace interpretation is the common `::`-qualified shape (a
/// `Class::Nested` nested-type reference is `$`-spelled in the store and is left
/// to the owner/member paths above).
fn cpp_resolve_qualified_via_enclosing_namespaces(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    reference: &str,
    byte: usize,
    accept: impl Fn(&CodeUnit) -> bool,
) -> Option<CodeUnit> {
    let parts =
        brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Cpp, reference);
    if parts.len() < 2 {
        // A bare name has no `::` head to re-anchor; the ordinary lexical and
        // enclosing-scope resolvers already cover it.
        return None;
    }
    let interner = brokk_bifrost_core::analyzer::fq_name::segment_interner();
    let mut reference_fq = brokk_bifrost_core::analyzer::fq_name::FqName::new();
    for (index, part) in parts.iter().enumerate() {
        let kind = if index + 1 == parts.len() {
            brokk_bifrost_core::analyzer::fq_name::SegmentKind::Type
        } else {
            brokk_bifrost_core::analyzer::fq_name::SegmentKind::Package
        };
        reference_fq.push(interner.intern(part, kind));
    }

    let range = Range {
        start_byte: byte,
        end_byte: byte + 1,
        start_line: 0,
        end_line: 0,
    };
    let scope_unit = analyzer.enclosing_code_unit(file, &range)?;
    let scope = scope_unit.fq();
    if scope.is_empty() {
        return None;
    }
    // The scope's namespace prefix is its leading run of `Package` (namespace)
    // segments; the owner/type/member tail below it is not a namespace we may
    // re-anchor a sibling namespace onto.
    let namespace_len = scope
        .segments()
        .iter()
        .take_while(|&&id| {
            interner.resolve(id).1 == brokk_bifrost_core::analyzer::fq_name::SegmentKind::Package
        })
        .count();

    brokk_bifrost_analysis::analyzer::usages::get_definition::resolve_qualified_name_in_fq_prefixes(
        Language::Cpp,
        scope,
        &reference_fq,
        interner,
        (0..=namespace_len).rev(),
        || true,
        |candidate| analyzer.definitions(candidate).collect(),
        accept,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_cpp_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    context: &mut DefinitionBatchContext<'_, '_>,
    file: &ProjectFile,
    visibility: &CppVisibilityIndex,
    source: &str,
    node: Node<'_>,
    class_ranges: Option<&ClassRangeIndex>,
    exact_token_focus: bool,
    operation: Option<NavigationOperation>,
) -> DefinitionLookupOutcome {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let text = normalize_cpp_type_text(cpp_node_text(node, source));
    let recovered_declarator_type = recovered_macro_decorated_declarator_type(node).is_some();
    if text.is_empty() {
        return no_definition("no_reference_text", "C++ type reference is blank");
    }
    if cpp_is_non_reference_type_declaration_site(node)
        || cpp_is_non_reference_preprocessor_token(node)
    {
        return no_definition(
            "declaration_or_import_site",
            format!("`{text}` is not a C++ reference site"),
        );
    }
    if operation == Some(NavigationOperation::Declaration)
        && let declarations = cpp_resolve_type_declaration_units(analyzer, visibility, file, &text)
        && !declarations.is_empty()
    {
        return candidates_outcome(declarations);
    }
    if is_type_shaped_template_argument_name(node)
        && cpp_active_block_type_alias_node(node, &text, source).is_none()
        && !cpp_active_template_parameter_reference(node, source)
    {
        let candidates = cpp_enclosing_class_member_candidates(
            analyzer,
            context.bounded_support(),
            visibility,
            file,
            node,
            class_ranges,
            &text,
        );
        if !candidates.is_empty() {
            return cpp_guarded_field_candidates_outcome(
                analyzer, token, visibility, file, node, candidates,
            );
        }
    }
    // A template-id used as the scope of a qualified access denotes the
    // qualifier, not an independent unqualified template.  Resolve the full
    // structured qualifier below (for example `std::map<K,T>` in an inherited
    // constructor using-declaration).
    if cpp_focused_type_qualifier(node, source).is_none()
        && let Some(template_node) = cpp_template_application_node(node)
    {
        let qualified_template = matches!(
            template_node.kind(),
            "qualified_identifier" | "scoped_type_identifier"
        );
        if qualified_template
            && !visibility
                .resolve_type_node_primary(file, template_node, source)
                .is_some_and(|primary| {
                    cpp_qualified_type_candidate_matches_reference(template_node, source, &primary)
                })
        {
            let reference = cpp_callable_reference_text(template_node, source);
            // #1163 (was pinned at cpp.rs:2107): a `::`-qualified template-id whose
            // qualifier names a *sibling* nested namespace now resolves through the
            // segment-based namespace-outward net — C++'s mixed-separator store no
            // longer blocks it (M4). A hit is a real indexed declaration.
            if let Some(unit) = cpp_resolve_qualified_via_enclosing_namespaces(
                analyzer,
                file,
                &reference,
                node.start_byte(),
                |unit| {
                    unit.is_class()
                        && visibility.external_type_candidate_visible_at(
                            file,
                            unit,
                            node.start_byte(),
                        )
                },
            ) {
                return candidates_outcome(cpp_type_definition_candidates(
                    analyzer,
                    visibility,
                    file,
                    context.bounded_support(),
                    node,
                    unit,
                ));
            }
            // Only a genuinely-external template-id reaches the include boundary.
            // `gated_boundary` makes the workspace-internal check structural: if the
            // namespace-outward net finds a *visible* indexed declaration for the
            // qualifier, the honest outcome is no_definition, never a boundary.
            if let Some(outcome) =
                cpp_indexed_same_file_outcome(context.bounded_support(), file, &reference, "type")
            {
                return outcome;
            }
            return gated_boundary(
                || {
                    cpp_resolve_qualified_via_enclosing_namespaces(
                        analyzer,
                        file,
                        &reference,
                        node.start_byte(),
                        |unit| {
                            visibility.external_type_candidate_visible_at(
                                file,
                                unit,
                                node.start_byte(),
                            )
                        },
                    )
                    .is_some()
                        || !cpp_unresolved_include_boundary(visibility, file, &reference, node)
                },
                format!(
                    "`{reference}` appears to cross a C++ include boundary not indexed in this workspace"
                ),
                UnindexedClaim::external_boundary(reference.clone(), ClaimSubjectRole::Type),
                "no_indexed_definition",
                format!("`{reference}` did not resolve to an indexed C++ type"),
            );
        }
        if !qualified_template {
            match cpp_enclosing_lexical_scope_components(
                node,
                &dispatch.source(),
                visibility,
                file,
                source,
            ) {
                CppLexicalScopeResolution::Resolved(scope) => {
                    let lexical =
                        cpp_type_name_components(template_node, source).map(|components| {
                            visibility.resolve_type_components_lexically_for_forward(
                                &dispatch.source(),
                                file,
                                &components,
                                false,
                                &scope,
                            )
                        });
                    match lexical {
                        Some(CppLexicalTypeResolution::Resolved { unit, .. })
                            if visibility.external_type_candidate_visible_at(
                                file,
                                &unit,
                                node.start_byte(),
                            ) =>
                        {
                            if cpp_unit_is_type_alias(analyzer, &unit) {
                                return candidates_outcome(vec![unit]);
                            }
                            let Some(arguments) =
                                cpp_template_reference_arguments(template_node, source)
                            else {
                                unreachable!("a template application has template arguments");
                            };
                            match visibility.resolve_template_arguments(file, unit, &arguments) {
                                Ok(unit) => {
                                    return candidates_outcome(cpp_type_definition_candidates(
                                        analyzer,
                                        visibility,
                                        file,
                                        context.bounded_support(),
                                        node,
                                        unit,
                                    ));
                                }
                                Err(error) => {
                                    // no candidates: the contenders are template
                                    // specialization patterns, not indexed units;
                                    // the message names every one of them.
                                    return ambiguous_without_candidates(
                                        cpp_template_resolution_message(&text, &error),
                                    );
                                }
                            }
                        }
                        Some(CppLexicalTypeResolution::Ambiguous) => {
                            // no candidates: `LexicalTypeResolution::Ambiguous`
                            // reports the fail-closed verdict without the units.
                            return ambiguous_without_candidates(format!(
                                "`{text}` resolves ambiguously in its enclosing C++ class or namespace"
                            ));
                        }
                        Some(CppLexicalTypeResolution::Resolved { .. })
                        | Some(CppLexicalTypeResolution::Missing)
                        | None => {}
                    }
                }
                CppLexicalScopeResolution::Ambiguous => {
                    // no candidates: the ambiguity is in the enclosing scope, so
                    // no member candidate was ever collected.
                    return ambiguous_without_candidates(format!(
                        "the enclosing C++ owner of `{text}` resolves ambiguously"
                    ));
                }
                CppLexicalScopeResolution::Missing => {}
            }
        }
        match visibility.resolve_type_node_result(file, template_node, source) {
            Ok(Some(unit))
                if visibility.external_type_candidate_visible_at(
                    file,
                    &unit,
                    node.start_byte(),
                ) =>
            {
                return candidates_outcome(cpp_type_definition_candidates(
                    analyzer,
                    visibility,
                    file,
                    context.bounded_support(),
                    node,
                    unit,
                ));
            }
            Err(error) => {
                // no candidates: the contenders are template specialization
                // patterns, not indexed units; the message names every one.
                return ambiguous_without_candidates(cpp_template_resolution_message(
                    &text, &error,
                ));
            }
            Ok(Some(_)) | Ok(None) => {}
        }
    }
    if !recovered_declarator_type && let Some(qualifier) = cpp_focused_type_qualifier(node, source)
    {
        // A lexical template parameter shadows every same-named workspace type.
        // Prefer its indexed stand-in when one exists; otherwise report the
        // same adjudicated local boundary as an unqualified parameter use.
        if cpp_active_template_parameter_reference(node, source) {
            if let Some(parameter) = resolve_in_enclosing_scopes(
                analyzer,
                file,
                &qualifier.reference,
                node.start_byte(),
                |unit| unit.source() == file && unit.is_field(),
            ) {
                return candidates_outcome(vec![parameter]);
            }
            return no_definition(
                "unresolved_template_parameter",
                format!(
                    "`{}` is an active C++ template parameter without an indexed definition",
                    qualifier.reference
                ),
            );
        }
        let namespace = cpp_lexical_namespace(node, source);
        let mut root = node;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        let enclosing_owner = {
            let class_ranges = context
                .language_state::<CppDefinitionState>()
                .cpp_class_ranges(analyzer, file);
            let support = context.bounded_support();
            cpp_enclosing_class_with_ranges(
                analyzer,
                support,
                visibility,
                file,
                source,
                root,
                node.start_byte(),
                &class_ranges,
            )
        };
        let enclosing_class_tiers =
            cpp_focused_type_enclosing_class_tiers(analyzer, context, enclosing_owner);
        let candidates = cpp_focused_type_qualifier_candidates(
            analyzer,
            context,
            visibility,
            file,
            &qualifier,
            namespace.as_deref(),
            &enclosing_class_tiers,
        )
        .into_iter()
        .filter(|candidate| {
            visibility.external_type_declaration_visible_at(file, candidate, node.start_byte())
        })
        .collect::<Vec<_>>();
        if !candidates.is_empty() {
            let support = context.bounded_support();
            let candidates = candidates
                .into_iter()
                .flat_map(|unit| {
                    cpp_selected_type_definition_candidates(
                        analyzer, visibility, file, support, unit,
                    )
                })
                .collect();
            return candidates_outcome(candidates);
        }
        // A point-based editor lookup on the leading namespace of a qualified
        // type historically resolves the complete type because namespaces are
        // not indexed CodeUnits. Preserve that location-navigation contract,
        // but never apply it to an explicit byte-range request: callers such
        // as get_definitions_by_reference use that range to demand an exact
        // token answer (#2429).
        if !exact_token_focus
            && let Some(unit) = cpp_resolve_qualified_via_enclosing_namespaces(
                analyzer,
                file,
                &qualifier.qualified_reference,
                node.start_byte(),
                |unit| {
                    cpp_unit_matches_kind(
                        analyzer,
                        context.bounded_support(),
                        unit,
                        CppTargetKind::Type,
                    ) && visibility.external_type_declaration_visible_at(
                        file,
                        unit,
                        node.start_byte(),
                    )
                },
            )
        {
            let unit = if unit.is_class() && !cpp_unit_is_type_alias(analyzer, &unit) {
                let Some(unit) =
                    visibility.canonical_visible_full_type_unit(&dispatch.source(), file, &unit)
                else {
                    return ambiguous_without_candidates(format!(
                        "`{}` does not have a unique visible canonical C++ type declaration",
                        qualifier.qualified_reference
                    ));
                };
                unit
            } else {
                unit
            };
            return candidates_outcome(cpp_selected_type_definition_candidates(
                analyzer,
                visibility,
                file,
                context.bounded_support(),
                unit,
            ));
        }
        if cpp_unresolved_include_boundary(visibility, file, &qualifier.reference, node) {
            if let Some(outcome) = cpp_indexed_same_file_outcome(
                context.bounded_support(),
                file,
                &qualifier.reference,
                "type qualifier",
            ) {
                return outcome;
            }
            // gated upstream: the enclosing-scope parameter probe above returned
            // early for any workspace-declared qualifier, and the same-file
            // honesty probe above rules out an indexed name of its own
            // spelling; only an external one (with an unresolved include)
            // reaches here.
            return boundary_unchecked(
                format!(
                    "`{}` appears to cross a C++ include boundary not indexed in this workspace",
                    qualifier.reference
                ),
                UnindexedClaim::external_boundary(
                    qualifier.reference.clone(),
                    ClaimSubjectRole::Type,
                ),
            );
        }
        return no_definition(
            "no_indexed_definition",
            format!(
                "`{}` did not resolve to an indexed C++ type qualifier",
                qualifier.reference
            ),
        );
    }
    let candidates = resolve_cpp_type_without_focused_qualifier(
        analyzer,
        token,
        context.bounded_support(),
        &context.read_scope,
        file,
        visibility,
        source,
        node,
        &text,
        class_ranges,
    );
    cpp_type_candidates_outcome(
        candidates,
        context.bounded_support(),
        &context.read_scope,
        visibility,
        file,
        &text,
        node,
    )
}

fn cpp_type_candidates_outcome(
    candidates: Result<
        CppTypeCandidates,
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete,
    >,
    support: &dyn BoundedDefinitionLookup,
    read_scope: &AnalyzerQueryScope<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    text: &str,
    node: Node<'_>,
) -> DefinitionLookupOutcome {
    match candidates {
        Ok(CppTypeCandidates::Outcome(outcome)) => *outcome,
        Ok(CppTypeCandidates::Empty) => {
            let boundary = cpp_unresolved_include_boundary(visibility, file, text, node);
            if let Err(reason) = read_scope.read_completion() {
                return cpp_incomplete_type_outcome(reason);
            }
            if boundary {
                // gated upstream: the candidate resolution above is exhausted,
                // and the same-file honesty probe keeps the claim off a name
                // this very file declares (#3285).
                if let Some(outcome) = cpp_indexed_same_file_outcome(support, file, text, "type") {
                    return outcome;
                }
                boundary_unchecked(
                    format!(
                        "`{text}` appears to cross a C++ include boundary not indexed in this workspace"
                    ),
                    UnindexedClaim::external_boundary(text, ClaimSubjectRole::Type),
                )
            } else {
                no_definition(
                    "no_indexed_definition",
                    format!("`{text}` did not resolve to an indexed C++ type"),
                )
            }
        }
        Err(reason) => cpp_incomplete_type_outcome(reason),
    }
}

fn cpp_incomplete_type_outcome(
    reason: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete,
) -> DefinitionLookupOutcome {
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete;
    match reason.base_cause() {
        QueryReadIncomplete::Attributed(_) => unreachable!("base cause has no provenance layer"),
        QueryReadIncomplete::ProofStopped { stop, .. } => {
            no_definition("analysis_incomplete", stop.reason())
        }
        QueryReadIncomplete::InternalInvariant(detail) => no_definition(
            "analysis_incomplete",
            format!("internal invariant: {detail}"),
        ),
        QueryReadIncomplete::ProviderNotPrepared => {
            no_definition("analysis_incomplete", "external provider is not prepared")
        }
        QueryReadIncomplete::SemanticModelsPending => no_definition(
            "analysis_incomplete",
            "semantic models selected but not published",
        ),
        QueryReadIncomplete::BudgetRefusal => no_definition(
            "analysis_incomplete",
            "C++ type candidate resolution stopped at an execution budget",
        ),
        QueryReadIncomplete::Cancelled => no_definition(
            "cancelled",
            "C++ type candidate resolution was cancelled; results are incomplete",
        ),
        QueryReadIncomplete::StructureUnavailable(file) => no_definition(
            CPP_NAVIGATION_STRUCTURE_UNAVAILABLE_DIAGNOSTIC,
            format!(
                "C++ type candidate resolution could not read indexed syntax for {file}; results are incomplete"
            ),
        ),
        QueryReadIncomplete::SemanticEvidenceUnavailable(detail) => no_definition(
            "analysis_incomplete",
            format!("C++ type candidate resolution lacked structured semantic evidence: {detail}"),
        ),
        QueryReadIncomplete::ArtifactUnavailable(detail) => no_definition(
            "analysis_incomplete",
            format!("C++ type candidate resolution lacked structured semantic evidence: {detail}"),
        ),
        QueryReadIncomplete::SemanticEvidenceGap(detail) => no_definition(
            "analysis_incomplete",
            format!("C++ type candidate resolution lacked structured semantic evidence: {detail}"),
        ),
        QueryReadIncomplete::RouteEvidenceGap(gap) => no_definition(
            "analysis_incomplete",
            format!(
                "C++ type candidate resolution lacked structured semantic evidence: {}",
                gap.render()
            ),
        ),
        QueryReadIncomplete::StoreFailure(error) => no_definition(
            "analysis_incomplete",
            format!("C++ type candidate resolution could not finish its indexed reads: {error}"),
        ),
        QueryReadIncomplete::GapOrigin(origin) => no_definition(
            "analysis_incomplete",
            format!("C++ type candidate resolution met a stored resolution gap: {origin:?}"),
        ),
    }
}

fn cpp_qualified_type_candidate_matches_reference(
    node: Node<'_>,
    source: &str,
    candidate: &CodeUnit,
) -> bool {
    if !matches!(
        node.kind(),
        "qualified_identifier" | "scoped_type_identifier"
    ) {
        return true;
    }
    let Some(reference) = cpp_type_name_components(node, source) else {
        return false;
    };
    let reference = reference.join("::");
    let candidate_name = cpp_name_for(candidate);
    if candidate_name == reference {
        return true;
    }
    cpp_lexical_namespace(node, source)
        .is_some_and(|namespace| candidate_name == format!("{namespace}::{reference}"))
}

fn cpp_template_application_node(mut node: Node<'_>) -> Option<Node<'_>> {
    let mut application =
        matches!(node.kind(), "template_type" | "template_function").then_some(node);
    while let Some(parent) = node.parent() {
        if parent.kind() == "template_type" && parent.child_by_field_name("name") == Some(node) {
            node = parent;
            application = Some(node);
            continue;
        }
        if application.is_some()
            && matches!(
                parent.kind(),
                "qualified_identifier" | "scoped_type_identifier"
            )
            && parent.child_by_field_name("name") == Some(node)
        {
            node = parent;
            application = Some(node);
            continue;
        }
        break;
    }
    application
}

/// Macros are indexed as bare-named `CodeUnitType::Macro` units, but the
/// type and callable resolvers never consult them: an annotation macro
/// (`XXH_ALIGN_MEMBER(64, ...)`, `UNITY_PTR_ATTRIBUTE`) parses as the
/// declaration's type, and a function-like macro call parses as a call, so
/// every structured path missed and the include-boundary heuristic then
/// claimed the name was not indexed — while the `#define` sat in the very
/// file being probed (#1122). Resolve visible macro units: definitions in
/// the referencing file itself, plus definitions in headers the file
/// includes directly (structured include-target resolution, the same
/// information the boundary heuristic uses).
fn cpp_macro_candidates(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    name: &str,
    before_byte: usize,
) -> Vec<CodeUnit> {
    if name.is_empty() || name.contains(':') {
        return Vec::new();
    }
    let include_targets =
        resolve_analyzer::<CppAnalyzer>(analyzer).map(|cpp| cpp.include_target_index());
    let scope = AnalyzerQueryScope::new(analyzer);
    let include_targets = include_targets.as_deref();
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let source = dispatch.source();
    let includes = source.canonical_include_paths(file).unwrap_or_default();
    analyzer
        .definitions(name)
        .filter(CodeUnit::is_macro)
        .filter(|unit| {
            unit.source() == file
                || includes.iter().any(|include| {
                    let targets = match include_targets {
                        Some(index) => resolve_include_targets_with_index(file, include, index),
                        None => resolve_include_targets(analyzer.project(), file, include),
                    };
                    targets.iter().any(|target| target == unit.source())
                })
        })
        .filter(|unit| {
            unit.source() != file
                || analyzer
                    .ranges(unit)
                    .iter()
                    .any(|range| range.start_byte < before_byte)
        })
        .filter(|unit| {
            visibility.macro_binding_matches_target_at(&source, file, name, before_byte, unit)
                || (visibility.macro_name_may_be_bound_at(file, name, before_byte)
                    && visibility.macro_target_is_visible_candidate(file, unit))
        })
        .collect()
}

// An empty candidate set proves absence only after every input read completed.
// The Result carries interruptions independently of the candidate cardinality.
enum CppTypeCandidates {
    Outcome(Box<DefinitionLookupOutcome>),
    Empty,
}

impl CppTypeCandidates {
    fn outcome(outcome: DefinitionLookupOutcome) -> Self {
        Self::Outcome(Box::new(outcome))
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_cpp_type_without_focused_qualifier(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    read_scope: &AnalyzerQueryScope<'_>,
    file: &ProjectFile,
    visibility: &CppVisibilityIndex,
    source: &str,
    node: Node<'_>,
    text: &str,
    class_ranges: Option<&ClassRangeIndex>,
) -> Result<CppTypeCandidates, brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete> {
    read_scope.read_completion()?;
    let candidates = cpp_type_candidates_without_focused_qualifier(
        analyzer,
        token,
        support,
        file,
        visibility,
        source,
        node,
        text,
        class_ranges,
    );
    read_scope.read_completion()?;
    Ok(candidates)
}

/// The owner a qualified name's scope components select under C++ lookup
/// from the reference site. A leading `::` anchors lookup at global scope,
/// and a qualifier's template arguments or alias select the owner before its
/// member is looked up (#6902).
enum CppLexicalQualifiedOwner {
    Resolved(CodeUnit),
    // no candidates: the lexical resolver reports the fail-closed verdict
    // without the units, so only the reason survives.
    Ambiguous(String),
    Missing,
}

fn cpp_lexical_qualified_owner(
    dispatch: &CppDispatch<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    owner_components: &[String],
    globally_qualified: bool,
) -> CppLexicalQualifiedOwner {
    let owner_reference = owner_components.join("::");
    // `Owner<int>::Alias` names the explicit specialization's alias, never
    // the primary template's: the plain components below lose the arguments.
    match select_qualifier_owner(
        node,
        globally_qualified,
        &dispatch.source(),
        visibility,
        &visibility.ordinary_type_import_cell(file),
        file,
        source,
    ) {
        QualifierOwnerSelection::Unchanged => {}
        QualifierOwnerSelection::Selected(mut path) => {
            path.pop();
            return match visibility.resolve_type_components_lexically_for_forward(
                &dispatch.source(),
                file,
                &path,
                true,
                &[],
            ) {
                CppLexicalTypeResolution::Resolved { unit, .. } => {
                    CppLexicalQualifiedOwner::Resolved(unit)
                }
                CppLexicalTypeResolution::Ambiguous | CppLexicalTypeResolution::Missing => {
                    CppLexicalQualifiedOwner::Ambiguous(format!(
                        "the owner `{owner_reference}` selects is not uniquely indexed"
                    ))
                }
            };
        }
        QualifierOwnerSelection::Ambiguous => {
            return CppLexicalQualifiedOwner::Ambiguous(format!(
                "`{owner_reference}` does not select one C++ owner: its template arguments or \
                 alias arms are undecided"
            ));
        }
    }
    let lexical_scope = match cpp_enclosing_lexical_scope_components(
        node,
        &dispatch.source(),
        visibility,
        file,
        source,
    ) {
        CppLexicalScopeResolution::Resolved(lexical_scope) => lexical_scope,
        CppLexicalScopeResolution::Ambiguous => {
            return CppLexicalQualifiedOwner::Ambiguous(format!(
                "enclosing C++ scope for `{owner_reference}` is ambiguous"
            ));
        }
        CppLexicalScopeResolution::Missing => return CppLexicalQualifiedOwner::Missing,
    };
    match visibility.resolve_type_components_lexically_for_forward(
        &dispatch.source(),
        file,
        owner_components,
        globally_qualified,
        &lexical_scope,
    ) {
        CppLexicalTypeResolution::Resolved { unit, .. } => CppLexicalQualifiedOwner::Resolved(unit),
        CppLexicalTypeResolution::Ambiguous => CppLexicalQualifiedOwner::Ambiguous(format!(
            "`{owner_reference}` resolves ambiguously in its enclosing C++ class or namespace"
        )),
        CppLexicalTypeResolution::Missing => CppLexicalQualifiedOwner::Missing,
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_type_candidates_without_focused_qualifier(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    visibility: &CppVisibilityIndex,
    source: &str,
    node: Node<'_>,
    text: &str,
    class_ranges: Option<&ClassRangeIndex>,
) -> CppTypeCandidates {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let declaration_type_context = cpp_type_node_is_declaration_type(node);
    if node.kind() == "type_identifier"
        && let Some(alias_node) = cpp_active_block_type_alias_node(node, text, source)
    {
        if let Some(alias) =
            cpp_indexed_type_alias_for_node(analyzer, support, file, alias_node, text)
        {
            return CppTypeCandidates::outcome(candidates_outcome(vec![alias]));
        }
        return CppTypeCandidates::outcome(no_definition(
            "unresolved_local_type",
            format!("`{text}` names a local C++ type alias without a resolved definition"),
        ));
    }
    if cpp_active_template_parameter_reference(node, source) {
        return CppTypeCandidates::outcome(no_definition(
            "unresolved_template_parameter",
            format!("`{text}` is an active C++ template parameter without an indexed definition"),
        ));
    }
    if declaration_type_context
        && matches!(
            node.kind(),
            "qualified_identifier" | "scoped_type_identifier"
        )
        && is_globally_qualified_cpp_name(node)
        && !cpp_contains_template_id(node)
        && let Some(components) = cpp_type_name_components(node, source)
        && components.len() == 1
    {
        // #5868: `::Type` has no named owner to pop. Resolve the complete
        // structured type before the qualified-name fallback drops its root
        // marker and pools unrelated same-terminal-name declarations.
        return match cpp_resolve_type_components_lexically_at_preserving_alias(
            node,
            &components,
            is_globally_qualified_cpp_name(node),
            &dispatch.source(),
            visibility,
            file,
            source,
        ) {
            CppLexicalTypeResolution::Resolved { unit, .. } => {
                CppTypeCandidates::outcome(candidates_outcome(cpp_type_definition_candidates(
                    analyzer, visibility, file, support, node, unit,
                )))
            }
            CppLexicalTypeResolution::Ambiguous => {
                CppTypeCandidates::outcome(ambiguous_without_candidates(format!(
                    "`{text}` resolves ambiguously in the global C++ scope"
                )))
            }
            // Preserve the ordinary completion/missing-include diagnostics,
            // but never retry this global miss against the pooled name list.
            CppLexicalTypeResolution::Missing => CppTypeCandidates::Empty,
        };
    }
    if node.kind() == "type_identifier"
        && let Some(alias) = cpp_malformed_class_alias_candidate(
            analyzer,
            support,
            visibility,
            file,
            source,
            node,
            class_ranges,
            text,
        )
    {
        // Sentinel recovery re-owns the malformed class body and records an
        // exact class range even though the original tree leaves its members
        // under a sibling compound_statement. Prefer that recovered owner for
        // aliases in the body; retain the unresolved outcome when no indexed
        // class range proves the ownership.
        return CppTypeCandidates::outcome(candidates_outcome(vec![alias]));
    }
    if node.kind() == "type_identifier"
        && let Some(owner) = cpp_out_of_line_function_owner_for_type(
            analyzer, support, visibility, file, source, node,
        )
    {
        let candidates = cpp_direct_type_member_candidates(analyzer, support, &owner, text)
            .into_iter()
            .filter(|candidate| {
                !declaration_type_context
                    || cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
            })
            .collect::<Vec<_>>();
        if !candidates.is_empty() {
            return CppTypeCandidates::outcome(candidates_outcome(candidates));
        }
    }
    let mut qualified_owner_lookup_attempted = false;
    if node.kind() == "qualified_identifier"
        && let Some(mut components) = cpp_type_name_components(node, source)
        && let Some(member) = components.pop()
        && !components.is_empty()
    {
        qualified_owner_lookup_attempted = declaration_type_context;
        let globally_qualified = is_globally_qualified_cpp_name(node);
        let owner_reference = components.join("::");
        let fallback_owner = || {
            let rendered = if globally_qualified {
                format!("::{owner_reference}")
            } else {
                owner_reference.clone()
            };
            cpp_resolve_type_unit_in_namespace(
                analyzer,
                visibility,
                file,
                &rendered,
                cpp_lexical_namespace(node, source).as_deref(),
            )
        };
        let owner = match cpp_lexical_qualified_owner(
            &dispatch,
            visibility,
            file,
            source,
            node,
            &components,
            globally_qualified,
        ) {
            CppLexicalQualifiedOwner::Resolved(unit) => Some(unit),
            CppLexicalQualifiedOwner::Ambiguous(reason) => {
                return CppTypeCandidates::outcome(ambiguous_without_candidates(reason));
            }
            CppLexicalQualifiedOwner::Missing => fallback_owner(),
        }
        .filter(|owner| {
            visibility.external_type_candidate_visible_at(file, owner, node.start_byte())
        })
        .and_then(|owner| {
            visibility.canonical_visible_full_type_unit(&dispatch.source(), file, &owner)
        });
        if let Some(owner) = owner {
            let type_candidates =
                cpp_direct_type_member_candidates(analyzer, support, &owner, &member);
            // The scope-qualified member seam. The owner is the type the
            // qualifier named and the member is declared on it directly, which
            // is the whole of what this lookup proves: it never inspects a
            // `static` specifier, so the attribution below claims a direct
            // member and never the static/companion bucket.
            let mut member_trace = trace::recording().then(CppMemberTrace::default);
            let candidates = if declaration_type_context {
                type_candidates
            } else {
                let member_candidates = cpp_direct_member_candidates_traced(
                    analyzer,
                    token,
                    visibility,
                    std::slice::from_ref(&owner),
                    &member,
                    member_trace.as_mut(),
                    0,
                );
                if member_candidates.is_empty() {
                    type_candidates
                } else {
                    member_candidates
                }
            }
            .into_iter()
            .filter(|candidate| {
                !declaration_type_context
                    || cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
            })
            .collect::<Vec<_>>();
            let mut specialization_failure = None;
            let candidates = match cpp_template_reference_arguments(node, source) {
                Some(arguments) if declaration_type_context => candidates
                    .into_iter()
                    .flat_map(|candidate| {
                        match visibility.resolve_template_arguments(file, candidate, &arguments) {
                            Ok(resolved) => cpp_type_definition_candidates(
                                analyzer, visibility, file, support, node, resolved,
                            ),
                            Err(error) => {
                                specialization_failure = Some(error);
                                Vec::new()
                            }
                        }
                    })
                    .collect(),
                _ => candidates,
            };
            if !candidates.is_empty() {
                if let Some(state) = member_trace.as_ref() {
                    // No call shape reaches this seam, so nothing here can
                    // decide applicability.
                    state.stage_winners(visibility, &candidates, None);
                }
                return CppTypeCandidates::outcome(candidates_outcome(candidates));
            }
            if let Some(error) = specialization_failure {
                // no candidates: the contenders are template specialization
                // patterns, not indexed units; the message names every one.
                return CppTypeCandidates::outcome(ambiguous_without_candidates(
                    cpp_template_resolution_message(text, &error),
                ));
            }
        } else {
            // A template type parameter names no indexed type but is
            // lexically visible inside its own template (cutlass's
            // `OperandLayout::packed` inside OperandSharedStorage). The
            // enclosing-scope walk finds the parameter's declaration when
            // it is indexed; without it the qualifier fell through to a
            // dishonest include-boundary claim (tier-4 DeepSpeed).
            if cpp_active_template_parameter_reference(node, source)
                && let Some(parameter) = resolve_in_enclosing_scopes(
                    analyzer,
                    file,
                    &owner_reference,
                    node.start_byte(),
                    |unit| unit.source() == file,
                )
            {
                let candidates = cpp_direct_member_candidates(
                    analyzer,
                    token,
                    visibility,
                    std::slice::from_ref(&parameter),
                    &member,
                )
                .into_iter()
                .filter(|candidate| {
                    !declaration_type_context
                        || cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
                })
                .collect::<Vec<_>>();
                if !candidates.is_empty() {
                    return CppTypeCandidates::outcome(candidates_outcome(candidates));
                }
                // Only a parameter-like scope hit (a field, not a real
                // type) may stand in for the qualified reference: its
                // members are unknowable statically. A class scope with no
                // such member is an ordinary no-definition, not evidence
                // the owner resolves (cpp_macro_decorated_out_of_line
                // regression).
                if parameter.is_field() {
                    return CppTypeCandidates::outcome(candidates_outcome(vec![parameter]));
                }
            }
        }
    }
    if matches!(
        node.kind(),
        "qualified_identifier" | "scoped_type_identifier"
    ) {
        // Preserve a qualified template-id's arguments while re-opening the
        // visible-name fallback.  The owner/member probe above intentionally
        // handles nested types, but a namespace-qualified template alias (for
        // example `base::android::ScopedJavaGlobalRef<int>`) has no type owner
        // to resolve.  Falling back on the terminal spelling alone would let an
        // unrelated visible alias win (`std::remove_reference_t` ->
        // `absl::remove_reference_t`), so derive the lookup spelling from the
        // structured components and require an exact qualified-path match.
        let qualified_reference = cpp_type_name_components(node, source)
            .map(|components| components.join("::"))
            .unwrap_or_else(|| text.to_string());
        let template_arguments = cpp_template_reference_arguments(node, source);
        let mut specialization_failure = None;
        let candidates = cpp_visible_name_candidates(
            analyzer,
            token,
            visibility,
            file,
            support,
            &qualified_reference,
            Some(CppTargetKind::Type),
            cpp_lexical_namespace(node, source).as_deref(),
        )
        .into_iter()
        .filter(|candidate| {
            (!qualified_owner_lookup_attempted
                || cpp_qualified_type_candidate_matches_reference(node, source, candidate))
                && visibility.external_type_candidate_visible_at(file, candidate, node.start_byte())
        })
        .flat_map(|unit| {
            let resolved = match template_arguments.as_deref() {
                Some(arguments) => {
                    match visibility.resolve_template_arguments(file, unit, arguments) {
                        Ok(unit) => Some(unit),
                        Err(error) => {
                            specialization_failure = Some(error);
                            None
                        }
                    }
                }
                None => Some(unit),
            };
            resolved.into_iter().flat_map(|unit| {
                cpp_type_definition_candidates(analyzer, visibility, file, support, node, unit)
            })
        })
        .collect::<Vec<_>>();
        if !candidates.is_empty() {
            return CppTypeCandidates::outcome(candidates_outcome(candidates));
        }
        if let Some(error) = specialization_failure {
            // no candidates: the contenders are template specialization
            // patterns, not indexed units; the message names every one.
            return CppTypeCandidates::outcome(ambiguous_without_candidates(
                cpp_template_resolution_message(text, &error),
            ));
        }
        // #1163 (was pinned at cpp.rs:2402): a `::`-qualified/scoped identifier
        // whose qualifier names a *sibling* nested namespace now resolves through
        // the segment-based namespace-outward net. Nested-namespace declarations
        // are keyed `outer::inner.Gizmo`; the net re-interns the reference with
        // namespace-aware kinds and descends the scope's `::`-joined namespace
        // head, composing `outer::inner.Gizmo` exactly — which C++'s
        // mixed-separator store no longer obstructs now segments are authoritative
        // (M4). A hit is a real indexed declaration.
        if let Some(unit) = cpp_resolve_qualified_via_enclosing_namespaces(
            analyzer,
            file,
            text,
            node.start_byte(),
            |unit| {
                unit.is_class()
                    && visibility.external_type_candidate_visible_at(file, unit, node.start_byte())
            },
        ) {
            return CppTypeCandidates::outcome(candidates_outcome(cpp_type_definition_candidates(
                analyzer, visibility, file, support, node, unit,
            )));
        }
        // Only a genuinely-external qualified identifier reaches the include
        // boundary. `gated_boundary` makes the workspace-internal check structural:
        // if the namespace-outward net finds a *visible* indexed declaration for the
        // qualifier, the honest outcome is no_definition, never a boundary.
        if let Some(outcome) = cpp_indexed_same_file_outcome(support, file, text, "type") {
            return CppTypeCandidates::outcome(outcome);
        }
        return CppTypeCandidates::outcome(gated_boundary(
            || {
                cpp_resolve_qualified_via_enclosing_namespaces(
                    analyzer,
                    file,
                    text,
                    node.start_byte(),
                    |unit| {
                        visibility.external_type_candidate_visible_at(file, unit, node.start_byte())
                    },
                )
                .is_some()
                    || !cpp_unresolved_include_boundary(visibility, file, text, node)
            },
            format!(
                "`{text}` appears to cross a C++ include boundary not indexed in this workspace"
            ),
            UnindexedClaim::external_boundary(text, ClaimSubjectRole::Type),
            "no_indexed_definition",
            format!("`{text}` did not resolve to an indexed C++ type"),
        ));
    }
    // Prefer a type declared in the lexically enclosing scope (namespace/class)
    // over the scope-blind visibility index, so a bare `Config` inside `namespace B`
    // resolves to `B::Config` rather than a same-named sibling namespace's (#431).
    if node.kind() == "type_identifier" || recovered_macro_decorated_declarator_type(node).is_some()
    {
        let graph_source = dispatch.source();
        let lexical_resolution = cpp_resolve_type_components_lexically_at_preserving_alias(
            node,
            &[text.to_string()],
            false,
            &graph_source,
            visibility,
            file,
            source,
        );
        match lexical_resolution {
            CppLexicalTypeResolution::Resolved { unit, .. }
                if visibility.external_type_candidate_visible_in_context(
                    &graph_source,
                    file,
                    &unit,
                    node,
                ) =>
            {
                return CppTypeCandidates::outcome(candidates_outcome(
                    cpp_type_definition_candidates(analyzer, visibility, file, support, node, unit),
                ));
            }
            CppLexicalTypeResolution::Ambiguous => {
                let candidates = cpp_ambiguous_type_definition_candidates(
                    analyzer, support, visibility, file, source, node, text,
                );
                if !candidates.is_empty() {
                    return CppTypeCandidates::outcome(ambiguous_candidates_outcome(
                        candidates,
                        format!(
                            "`{text}` resolves ambiguously in its enclosing C++ class or namespace"
                        ),
                    ));
                }
                // no candidates: `LexicalTypeResolution::Ambiguous` reports
                // the fail-closed verdict without the units.
                return CppTypeCandidates::outcome(ambiguous_without_candidates(format!(
                    "`{text}` resolves ambiguously in its enclosing C++ class or namespace"
                )));
            }
            CppLexicalTypeResolution::Missing => {
                if cpp_active_block_tag_type_node(node, text, source).is_some() {
                    return CppTypeCandidates::outcome(no_definition(
                        "unresolved_local_type",
                        format!(
                            "`{text}` names a local C++ tag type without an indexed definition"
                        ),
                    ));
                }
                // A file-scope definition such as
                // `bool ValueFlow::isLifetimeBorrowed()` has a qualified
                // namespace owner, but no namespace AST ancestor. The normal
                // scope reconstruction resolves only type owners, so it
                // reports Missing for this valid namespace path. Recover the
                // indexed namespace owner before the terminal-name fallback;
                // otherwise a nested same-named type can win by index order.
                if let Some(scope) = cpp_out_of_line_namespace_scope(support, source, node) {
                    match visibility.resolve_type_components_lexically_for_forward(
                        &graph_source,
                        file,
                        &[text.to_string()],
                        false,
                        &scope,
                    ) {
                        CppLexicalTypeResolution::Resolved { unit, .. }
                            if visibility.external_type_candidate_visible_at(
                                file,
                                &unit,
                                node.start_byte(),
                            ) =>
                        {
                            return CppTypeCandidates::outcome(candidates_outcome(
                                cpp_type_definition_candidates(
                                    analyzer, visibility, file, support, node, unit,
                                ),
                            ));
                        }
                        CppLexicalTypeResolution::Ambiguous => {
                            // no candidates: `LexicalTypeResolution::Ambiguous`
                            // reports the fail-closed verdict without the units.
                            return CppTypeCandidates::outcome(ambiguous_without_candidates(
                                format!(
                                    "`{text}` resolves ambiguously in its enclosing C++ namespace"
                                ),
                            ));
                        }
                        CppLexicalTypeResolution::Resolved { .. }
                        | CppLexicalTypeResolution::Missing => {}
                    }
                }
            }
            CppLexicalTypeResolution::Resolved { .. } => {}
        }
        // This walk composes the reference onto each enclosing scope prefix and
        // answers the *first* indexed declaration of the composed name. When one
        // name has several declarations that is a pick by index order, with no
        // reachability test at all: log4cxx declares `LevelPtr` in both
        // `level.h` and `helpers/optionconverter.h`, `helpers/optionconverter.h`
        // sorts first, and `logger.cpp` - which includes only `level.h` - was
        // sent to a file its include closure never reaches (#1844).
        //
        // Ask for a declaration the closure reaches first. A file only ever
        // names declarations its own translation unit supplies, so a reachable
        // one is the better answer wherever the walk finds it. Keep the
        // scope-blind answer when the closure reaches none: an out-of-closure
        // target beats no target.
        let accepts_type =
            |unit: &CodeUnit| unit.is_class() || cpp_unit_is_type_alias(analyzer, unit);
        if let Some(unit) =
            resolve_in_enclosing_scopes(analyzer, file, text, node.start_byte(), |unit| {
                accepts_type(unit)
                    && visibility.external_type_candidate_visible_in_context(
                        &graph_source,
                        file,
                        unit,
                        node,
                    )
            })
            .or_else(|| {
                resolve_in_enclosing_scopes(analyzer, file, text, node.start_byte(), accepts_type)
            })
        {
            let candidates =
                cpp_type_definition_candidates(analyzer, visibility, file, support, node, unit);
            return CppTypeCandidates::outcome(candidates_outcome(candidates));
        }
    }
    // A bare type_identifier has already exhausted lexical tiers, block/class
    // aliases, inheritance, and using/import bindings above. Falling through
    // to a short-name-only workspace bucket can only erase that lexical
    // evidence: an unindexed local/global declaration then borrows an
    // unrelated same-spelled namespace type (#2503). Keep the coarse fallback
    // for recovered/non-terminal type shapes, where no structured lexical
    // identifier was available.
    if node.kind() != "type_identifier" {
        if let Some(unit) = visibility.resolve_type(file, text)
            && visibility.external_type_candidate_visible_at(file, &unit, node.start_byte())
        {
            return CppTypeCandidates::outcome(candidates_outcome(cpp_type_definition_candidates(
                analyzer, visibility, file, support, node, unit,
            )));
        }
        let namespace = cpp_lexical_namespace(node, source);
        let candidates = cpp_visible_name_candidates(
            analyzer,
            token,
            visibility,
            file,
            support,
            text,
            Some(CppTargetKind::Type),
            namespace.as_deref(),
        )
        .into_iter()
        .filter(|candidate| {
            visibility.external_type_candidate_visible_at(file, candidate, node.start_byte())
        })
        .collect::<Vec<_>>();
        if !candidates.is_empty() {
            let candidates = candidates
                .into_iter()
                .flat_map(|unit| {
                    cpp_type_definition_candidates(analyzer, visibility, file, support, node, unit)
                })
                .collect();
            return CppTypeCandidates::outcome(candidates_outcome(candidates));
        }
    }
    let macros = cpp_macro_candidates(analyzer, visibility, file, text, node.start_byte());
    if !macros.is_empty() {
        return CppTypeCandidates::outcome(candidates_outcome(macros));
    }
    CppTypeCandidates::Empty
}

#[doc(hidden)]
pub fn cpp_type_alias_declaration_contains_node(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    node: Node<'_>,
) -> bool {
    cpp_unit_is_type_alias(analyzer, candidate)
        && cpp_unit_range_contains_node(analyzer, candidate, node)
}

fn cpp_unit_range_contains_node(analyzer: &dyn IAnalyzer, unit: &CodeUnit, node: Node<'_>) -> bool {
    analyzer
        .ranges(unit)
        .into_iter()
        .any(|range| range.start_byte <= node.start_byte() && node.end_byte() <= range.end_byte)
}

fn cpp_active_template_parameter_reference(node: Node<'_>, source: &str) -> bool {
    let Some(components) = cpp_type_name_components(node, source) else {
        return false;
    };
    let Some(name) = components.first() else {
        return false;
    };
    if node.child(0).is_some_and(|child| child.kind() == "::") {
        return false;
    }
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "template_declaration"
            && parent
                .child_by_field_name("parameters")
                .is_some_and(|parameters| {
                    brokk_bifrost_cpp::declarations::cpp_template_parameter_name_matches(
                        parameters,
                        name,
                        |parameter| cpp_template_parameter_name(parameter, source),
                    )
                    .any_parameter
                })
        {
            return true;
        }
        current = parent.parent();
    }
    cpp_fragmented_class_template_parameter_reference(node, source, name)
        || cpp_fragmented_function_template_parameter_reference(node, source, name)
}

/// Recover a class-template binder when an unmatched namespace-closing macro
/// makes tree-sitter detach a qualified class specialization from its
/// `template <...>` head. The head's `template` and `<` tokens stay together
/// in an `ERROR` node, which takes one of two positions:
///
/// - the immediately preceding sibling of the class specifier, when the class
///   still parses as its own declaration-sequence item;
/// - a preceding sibling inside the same enclosing construct, when the macro
///   is read as a `macro_modifier` that absorbs the whole specialization into
///   one recovered declaration. The parameter tokens then follow the `ERROR`
///   node as siblings and descendants of the declaration's other children.
///
/// Tree-sitter keeps every head token, so the binders are read as the CST
/// tokens between `<` and the first `>`, without parsing source text.
fn cpp_fragmented_class_template_parameter_reference(
    node: Node<'_>,
    source: &str,
    name: &str,
) -> bool {
    let mut item = node;
    while let Some(parent) = item.parent() {
        let item_is_sequence_entry = matches!(
            parent.kind(),
            "translation_unit"
                | "declaration_list"
                | "field_declaration_list"
                | "compound_statement"
        );
        let mut preceding = item.prev_named_sibling();
        while let Some(sibling) = preceding {
            if let Some(open) = cpp_recovered_template_head_open(sibling)
                && cpp_recovered_template_head_binds(open, node, source, name)
            {
                return true;
            }
            if item_is_sequence_entry {
                break;
            }
            preceding = sibling.prev_named_sibling();
        }
        if item_is_sequence_entry {
            return false;
        }
        item = parent;
    }
    false
}

/// The `<` that opens a recovered template head: the first `<` child after the
/// last `template` child of an `ERROR` node.
fn cpp_recovered_template_head_open(error: Node<'_>) -> Option<Node<'_>> {
    if error.kind() != "ERROR" {
        return None;
    }
    let children = (0..error.child_count())
        .filter_map(|index| error.child(index))
        .collect::<Vec<_>>();
    let template_index = children
        .iter()
        .rposition(|child| child.kind() == "template")?;
    children[template_index + 1..]
        .iter()
        .find(|child| child.kind() == "<")
        .copied()
}

/// Whether the tokens after a recovered head's `<`, up to its first `>` and
/// before `reference`, bind `name` with a `typename`/`class` keyword or a
/// parameter type immediately before it. Tokens are CST leaves in document
/// order, except that a `placeholder_type_specifier` is one token.
fn cpp_recovered_template_head_binds(
    open: Node<'_>,
    reference: Node<'_>,
    source: &str,
    name: &str,
) -> bool {
    let mut previous: Option<Node<'_>> = None;
    let mut current = cpp_next_token_after(open);
    while let Some(token) = current {
        if token.start_byte() >= reference.start_byte() {
            return false;
        }
        if token.kind() == ">" {
            return false;
        }
        if let Some(binder_head) = previous
            && (matches!(
                binder_head.kind(),
                "primitive_type" | "type_identifier" | "placeholder_type_specifier"
            ) || matches!(cpp_node_text(binder_head, source), "typename" | "class"))
            && matches!(token.kind(), "identifier" | "type_identifier")
            && cpp_node_text(token, source) == name
        {
            return true;
        }
        previous = Some(token);
        current = cpp_next_token_after(token);
    }
    false
}

fn cpp_next_token_after(token: Node<'_>) -> Option<Node<'_>> {
    let mut ancestor = token;
    let mut next = loop {
        if let Some(sibling) = ancestor.next_sibling() {
            break sibling;
        }
        ancestor = ancestor.parent()?;
    };
    while next.kind() != "placeholder_type_specifier"
        && let Some(child) = next.child(0)
    {
        next = child;
    }
    Some(next)
}

/// Recover the lexical template binder when preprocessing inside an out-of-line
/// parameter list makes tree-sitter close the enclosing namespace at the
/// function body's `}`. In that recovery shape, the function-template head and
/// its body statements are siblings in the namespace declaration list, while
/// the namespace's real close is an `ERROR` sibling after the namespace node.
/// Those three CST facts bound the recovery without interpreting source text.
fn cpp_fragmented_function_template_parameter_reference(
    node: Node<'_>,
    source: &str,
    name: &str,
) -> bool {
    let mut item = node;
    let declaration_list = loop {
        let Some(parent) = item.parent() else {
            return false;
        };
        if parent.kind() == "declaration_list" {
            break parent;
        }
        item = parent;
    };
    let Some(namespace) = declaration_list.parent() else {
        return false;
    };
    if namespace.kind() != "namespace_definition"
        || namespace.child_by_field_name("body") != Some(declaration_list)
    {
        return false;
    }

    let mut following = namespace.next_named_sibling();
    let displaced_namespace_close = loop {
        let Some(candidate) = following else {
            break false;
        };
        if candidate.kind() == "ERROR"
            && candidate.child_count() == 1
            && candidate.child(0).is_some_and(|child| child.kind() == "}")
        {
            break true;
        }
        following = candidate.next_named_sibling();
    };
    if !displaced_namespace_close {
        return false;
    }

    let mut preceding = item.prev_named_sibling();
    while let Some(candidate) = preceding {
        if candidate.kind() == "template_declaration" {
            if !candidate.has_error() {
                return false;
            }
            let parameter_matches =
                candidate
                    .child_by_field_name("parameters")
                    .is_some_and(|parameters| {
                        parameters
                            .named_children(&mut parameters.walk())
                            .filter_map(|parameter| cpp_template_parameter_name(parameter, source))
                            .any(|parameter| parameter == name)
                    });
            if !parameter_matches {
                return false;
            }

            let mut pending = vec![candidate];
            while let Some(current) = pending.pop() {
                if current.kind() == "function_declarator" {
                    return true;
                }
                let mut cursor = current.walk();
                pending.extend(current.named_children(&mut cursor));
            }
            return false;
        }
        preceding = candidate.prev_named_sibling();
    }
    false
}

fn cpp_template_parameter_name(node: Node<'_>, source: &str) -> Option<String> {
    let candidate = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("declarator"))
        .or_else(|| brokk_bifrost_cpp::declarations::cpp_recovered_type_parameter_name(node))
        .or_else(|| {
            node.named_children(&mut node.walk()).find(|child| {
                matches!(
                    child.kind(),
                    "identifier" | "type_identifier" | "field_identifier"
                )
            })
        })?;
    if matches!(
        candidate.kind(),
        "identifier" | "type_identifier" | "field_identifier"
    ) {
        return brokk_bifrost_cpp::declarations::direct_identifier_name(candidate, source);
    }
    extract_variable_name(candidate, source)
}

fn cpp_active_block_type_alias_node<'tree>(
    node: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "compound_statement" | "function_definition") {
            for child in parent.named_children(&mut parent.walk()) {
                if child.end_byte() > node.start_byte() {
                    continue;
                }
                if cpp_type_alias_declaration_name(child, source).as_deref() == Some(name) {
                    return Some(child);
                }
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }
    None
}

fn cpp_active_block_tag_type_node<'tree>(
    node: Node<'tree>,
    name: &str,
    source: &str,
) -> Option<Node<'tree>> {
    let mut ancestor = node.parent();
    while let Some(candidate) = ancestor {
        let matching_tag = matches!(
            candidate.kind(),
            "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
        ) && candidate
            .child_by_field_name("name")
            .is_some_and(|name_node| cpp_node_text(name_node, source).trim() == name);
        if matching_tag {
            for parent in cpp_tag_specifier_ancestors_before_type_reference_context(candidate) {
                if parent.kind() == "compound_statement" {
                    return Some(candidate);
                }
            }
        }
        ancestor = candidate.parent();
    }

    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "compound_statement" | "function_definition") {
            for child in parent.named_children(&mut parent.walk()) {
                if child.end_byte() > node.start_byte() {
                    continue;
                }
                let specifier = if matches!(
                    child.kind(),
                    "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
                ) {
                    Some(child)
                } else if matches!(child.kind(), "declaration" | "field_declaration") {
                    child.child_by_field_name("type").filter(|type_node| {
                        matches!(
                            type_node.kind(),
                            "class_specifier"
                                | "struct_specifier"
                                | "union_specifier"
                                | "enum_specifier"
                        )
                    })
                } else {
                    None
                };
                if specifier
                    .and_then(|specifier| specifier.child_by_field_name("name"))
                    .is_some_and(|name_node| cpp_node_text(name_node, source).trim() == name)
                {
                    return specifier;
                }
            }
        }
        if parent.kind() == "function_definition" {
            break;
        }
        current = parent;
    }
    None
}

fn cpp_indexed_type_alias_for_node(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    alias_node: Node<'_>,
    name: &str,
) -> Option<CodeUnit> {
    support
        .file_identifier(file, name)
        .into_iter()
        .filter(|candidate| {
            candidate.source() == file && cpp_unit_is_type_alias(analyzer, candidate)
        })
        .find(|candidate| cpp_unit_range_contains_node(analyzer, candidate, alias_node))
}

fn cpp_type_alias_declaration_name(node: Node<'_>, source: &str) -> Option<String> {
    if !matches!(node.kind(), "alias_declaration" | "type_definition") {
        return None;
    }
    let candidate = node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("declarator"))?;
    if matches!(
        candidate.kind(),
        "identifier" | "type_identifier" | "field_identifier"
    ) {
        return brokk_bifrost_cpp::declarations::direct_identifier_name(candidate, source);
    }
    extract_variable_name(candidate, source)
}

#[allow(clippy::too_many_arguments)]
fn cpp_malformed_class_alias_candidate(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    class_ranges: Option<&ClassRangeIndex>,
    name: &str,
) -> Option<CodeUnit> {
    let mut function = node;
    loop {
        let parent = function.parent()?;
        if parent.kind() == "function_definition" {
            if !brokk_bifrost_cpp::declarations::cpp_type_field_contains_node(parent, node) {
                return None;
            }
            function = parent;
            break;
        }
        if matches!(
            parent.kind(),
            "compound_statement" | "parameter_list" | "parameter_declaration"
        ) {
            return None;
        }
        function = parent;
    }

    let mut class_body = function;
    while let Some(parent) = class_body.parent() {
        if parent.kind() == "compound_statement"
            && parent
                .parent()
                .is_some_and(|owner| owner.kind() == "declaration_list")
            && parent.start_byte() <= function.start_byte()
        {
            class_body = parent;
            break;
        }
        class_body = parent;
    }
    if class_body.kind() != "compound_statement" {
        return None;
    }
    let header = class_body.prev_named_sibling()?;
    if header.kind() != "ERROR"
        || header.end_byte() > class_body.start_byte()
        || class_body.child(0).is_none_or(|child| child.kind() != "{")
        || !cpp_error_contains_class_header(header)
    {
        return None;
    }

    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let owner = class_ranges.map_or_else(
        || {
            cpp_enclosing_class(
                analyzer,
                support,
                visibility,
                file,
                source,
                root,
                node.start_byte(),
            )
        },
        |ranges| {
            cpp_enclosing_class_with_ranges(
                analyzer,
                support,
                visibility,
                file,
                source,
                root,
                node.start_byte(),
                ranges,
            )
        },
    )?;
    cpp_direct_type_member_candidates(analyzer, support, &owner, name)
        .into_iter()
        .find(|candidate| {
            analyzer.ranges(candidate).into_iter().any(|range| {
                range.start_byte < node.start_byte() && range.end_byte <= node.start_byte()
            })
        })
}

fn cpp_out_of_line_function_owner_for_type(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> Option<CodeUnit> {
    let mut current = node.parent();
    while let Some(candidate) = current {
        if candidate.kind() == "function_definition" {
            return cpp_function_definition_owner(
                analyzer,
                support,
                visibility,
                file,
                source,
                candidate,
                node.start_byte(),
            );
        }
        current = candidate.parent();
    }
    None
}

fn cpp_direct_type_member_candidates(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    owner: &CodeUnit,
    member: &str,
) -> Vec<CodeUnit> {
    let mut candidates = support
        .members_for_owner(owner, member)
        .into_iter()
        .filter(|candidate| {
            candidate.identifier() == member
                && candidate.source() == owner.source()
                && cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
        })
        .collect::<Vec<_>>();
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

struct CppFocusedQualifier {
    reference: String,
    qualified_reference: String,
    identifier: String,
    components: Vec<String>,
    globally_qualified: bool,
}

/// Returns the type path denoted by a focused `::` qualifier. Tree-sitter nests
/// the components after the first one through successive `name` fields, so walk
/// those structural parents and prepend each preceding `scope` field. A terminal
/// member is deliberately excluded from the returned path.
fn cpp_focused_type_qualifier(node: Node<'_>, source: &str) -> Option<CppFocusedQualifier> {
    let mut current = node.parent();
    let access = loop {
        let parent = current?;
        if parent.kind() == "qualified_identifier"
            && qualified_access_focus(node, parent, &["scope"], &["name"])
                == Some(QualifiedAccessFocus::Qualifier)
        {
            break parent;
        }
        current = parent.parent();
    };

    let focused = cpp_qualifier_scope_component(node, source)?;
    let mut scopes = Vec::new();
    let mut nested_access = access;
    let mut globally_qualified = false;
    while let Some(parent) = nested_access.parent() {
        if parent.kind() != "qualified_identifier"
            || qualified_access_focus(nested_access, parent, &["scope"], &["name"])
                != Some(QualifiedAccessFocus::Member)
        {
            break;
        }
        if let Some(scope) = parent.child_by_field_name("scope") {
            scopes.push(cpp_qualifier_scope_component(scope, source)?);
        } else {
            globally_qualified = true;
        }
        nested_access = parent;
    }
    scopes.reverse();
    scopes.push(focused);
    let components = scopes.iter().map(|scope| (*scope).to_string()).collect();
    let qualified_reference = cpp_type_name_components(nested_access, source)?.join("::");
    Some(CppFocusedQualifier {
        reference: scopes.join("::"),
        qualified_reference,
        identifier: focused.to_string(),
        components,
        globally_qualified,
    })
}

fn cpp_qualifier_scope_component<'a>(scope: Node<'_>, source: &'a str) -> Option<&'a str> {
    let scope = if scope.kind() == "template_type" {
        scope.child_by_field_name("name")?
    } else {
        scope
    };
    let component = cpp_node_text(scope, source).trim();
    (!component.is_empty()).then_some(component)
}

fn cpp_focused_type_qualifier_candidates(
    analyzer: &dyn IAnalyzer,
    context: &mut DefinitionBatchContext<'_, '_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    qualifier: &CppFocusedQualifier,
    lexical_namespace: Option<&str>,
    enclosing_class_tiers: &[Vec<CodeUnit>],
) -> Vec<CodeUnit> {
    let candidates = visibility
        .visible_identifier_candidates(file, &qualifier.identifier)
        .filter(|unit| unit.is_class() || cpp_unit_is_type_alias(analyzer, unit))
        .cloned()
        .collect::<Vec<_>>();
    for lookup_paths in
        cpp_qualifier_lookup_tiers(qualifier, lexical_namespace, enclosing_class_tiers)
    {
        let mut tier = candidates
            .iter()
            .filter(|unit| {
                lookup_paths.iter().any(|lookup_path| {
                    cpp_type_qualifier_matches_exact_path(analyzer, context, unit, lookup_path)
                })
            })
            .cloned()
            .collect::<Vec<_>>();
        if !tier.is_empty() {
            sort_units(&mut tier);
            tier.dedup();
            return tier;
        }
    }
    Vec::new()
}

fn cpp_focused_type_enclosing_class_tiers(
    analyzer: &dyn IAnalyzer,
    context: &mut DefinitionBatchContext<'_, '_>,
    enclosing_owner: Option<CodeUnit>,
) -> Vec<Vec<CodeUnit>> {
    let Some(owner) = enclosing_owner else {
        return Vec::new();
    };
    let lexical_owners = context
        .enclosing_owner_chain(owner, CodeUnit::is_class)
        .as_ref()
        .clone();
    let hierarchy = analyzer.type_hierarchy_provider();
    let mut tiers = Vec::new();
    for lexical_owner in lexical_owners {
        tiers.push(vec![lexical_owner.clone()]);
        let Some(hierarchy) = hierarchy else {
            continue;
        };
        let mut seen = HashSet::default();
        seen.insert(lexical_owner.clone());
        let mut frontier = hierarchy
            .get_direct_ancestors(&lexical_owner)
            .definite()
            .to_vec();
        loop {
            frontier.retain(|base| seen.insert(base.clone()));
            sort_units(&mut frontier);
            frontier.dedup();
            if frontier.is_empty() {
                break;
            }
            let next = frontier
                .iter()
                .flat_map(|base| hierarchy.get_direct_ancestors(base).definite().to_vec())
                .collect();
            tiers.push(frontier);
            frontier = next;
        }
    }
    tiers
}

fn cpp_qualifier_lookup_tiers(
    qualifier: &CppFocusedQualifier,
    lexical_namespace: Option<&str>,
    enclosing_class_tiers: &[Vec<CodeUnit>],
) -> Vec<Vec<String>> {
    if qualifier.globally_qualified {
        return vec![vec![qualifier.reference.clone()]];
    }

    let mut tiers = Vec::new();
    for owner_tier in enclosing_class_tiers {
        let mut paths = Vec::new();
        for owner in owner_tier {
            let owner_name = cpp_name_for(owner);
            let path = if qualifier
                .components
                .first()
                .is_some_and(|component| component == owner.identifier())
            {
                let suffix = qualifier.components[1..].join("::");
                if suffix.is_empty() {
                    owner_name
                } else {
                    format!("{owner_name}::{suffix}")
                }
            } else {
                format!("{owner_name}::{}", qualifier.reference)
            };
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        if !paths.is_empty() {
            tiers.push(paths);
        }
    }
    let mut namespace = lexical_namespace.map(str::to_string);
    while let Some(current) = namespace {
        let path = format!("{current}::{}", qualifier.reference);
        if !tiers.iter().flatten().any(|existing| existing == &path) {
            tiers.push(vec![path]);
        }
        // A C++ namespace chain is `::`-joined with no embedded delimiters in any
        // single component, so re-tokenizing it with the shared structured
        // splitter and dropping the innermost component reproduces
        // `rsplit_once("::")`'s outward walk exactly.
        let mut parts =
            brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Cpp, &current);
        namespace = if parts.len() > 1 {
            parts.pop();
            Some(parts.join("::"))
        } else {
            None
        };
    }
    if !tiers
        .iter()
        .flatten()
        .any(|existing| existing == &qualifier.reference)
    {
        tiers.push(vec![qualifier.reference.clone()]);
    }
    tiers
}

fn cpp_type_qualifier_matches_exact_path(
    analyzer: &dyn IAnalyzer,
    context: &mut DefinitionBatchContext<'_, '_>,
    unit: &CodeUnit,
    lookup_path: &str,
) -> bool {
    if cpp_name_for(unit) == lookup_path {
        return true;
    }
    if !cpp_unit_is_type_alias(analyzer, unit) {
        return false;
    }
    cpp_structural_alias_paths(context, analyzer, unit)
        .iter()
        .any(|path| path == lookup_path)
}

fn cpp_structural_alias_paths(
    context: &mut DefinitionBatchContext<'_, '_>,
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> Vec<String> {
    definition_memo_value(
        &mut context
            .language_state::<CppDefinitionState>()
            .cpp_structural_alias_paths,
        analyzer,
        unit.clone(),
        || {
            let mut paths: Vec<_> = cpp_canonical_declaration_properties(analyzer, unit)
                .into_iter()
                .flatten()
                .map(|fact| fact.lexical_path.join("::"))
                .collect();
            paths.sort();
            paths.dedup();
            paths
        },
    )
}

fn cpp_type_definition_candidates(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    support: &dyn BoundedDefinitionLookup,
    reference: Node<'_>,
    unit: CodeUnit,
) -> Vec<CodeUnit> {
    let spellings = cpp_reachable_identical_alias(analyzer, visibility, file, support, &unit)
        .unwrap_or_else(|| vec![unit]);
    spellings
        .into_iter()
        .flat_map(|spelling| {
            cpp_type_definition_candidates_for_spelling(
                analyzer, visibility, file, support, reference, spelling,
            )
        })
        .collect()
}

fn cpp_type_definition_candidates_for_spelling(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    support: &dyn BoundedDefinitionLookup,
    reference: Node<'_>,
    unit: CodeUnit,
) -> Vec<CodeUnit> {
    // Navigation stops at the type the reference spells: a typedef or using
    // alias navigates to the alias declaration the resolver bound, not to the
    // type it names (#2430), and not to same-named aliases in other headers.
    // Type resolution, receiver typing and member lookup follow the alias
    // through their own resolver.
    if cpp_unit_is_type_alias(analyzer, &unit) {
        return vec![unit];
    }
    let reference_byte = reference.start_byte();
    let target = unit;
    let dispatch = CppDispatch::new(analyzer, visibility.token());
    let graph_source = dispatch.source();
    let is_complete_class = |candidate: &CodeUnit| {
        candidate.is_class()
            && cpp_class_declaration_strength(&graph_source, candidate)
                == CppClassDeclarationStrength::Full
    };
    let mut indexed = visibility
        .visible_identifier_candidates(file, target.identifier())
        .filter(|candidate| candidate.fq_name() == target.fq_name())
        .filter(|candidate| {
            cpp_unit_is_type_alias(analyzer, candidate) || is_complete_class(candidate)
        })
        .cloned()
        .collect::<Vec<_>>();
    if indexed.is_empty() {
        let report_stats = std::env::var_os("BIFROST_CPP_VISIBILITY_STATS").is_some();
        let started = Instant::now();
        if report_stats {
            eprintln!(
                "BIFROST_CPP_FORWARD_FQN_FALLBACK_STATS status=started fqn={}",
                target.fq_name(),
            );
        }
        indexed = support
            .fqn(&target.fq_name())
            .into_iter()
            .filter(|candidate| {
                cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
            })
            .filter(|candidate| {
                is_complete_class(candidate)
                    || visibility.external_type_declaration_visible_at(
                        file,
                        candidate,
                        reference_byte,
                    )
            })
            .collect::<Vec<_>>();
        indexed.extend(
            visibility
                .visible_identifier_candidates(file, target.identifier())
                .filter(|candidate| candidate.fq_name() == target.fq_name())
                .filter(|candidate| {
                    is_complete_class(candidate)
                        || visibility.external_type_declaration_visible_at(
                            file,
                            candidate,
                            reference_byte,
                        )
                })
                .filter(|candidate| {
                    cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
                })
                .cloned(),
        );
        if report_stats {
            eprintln!(
                "BIFROST_CPP_FORWARD_FQN_FALLBACK_STATS status=completed fqn={} candidates={} elapsed_ms={}",
                target.fq_name(),
                indexed.len(),
                started.elapsed().as_millis(),
            );
        }
    }
    sort_units(&mut indexed);
    indexed.dedup();
    collapse_same_fqn_alias_spellings(analyzer, visibility, file, &mut indexed);
    if indexed.is_empty() {
        vec![target]
    } else {
        indexed
    }
}

/// Recover the indexed contenders when lexical type resolution reports an
/// ambiguity. The lexical resolver has to expose a compact verdict for its
/// many callers, but forward navigation still needs the actual declarations
/// so it can present every target to the caller. Re-run only the bounded
/// visible-name lookup for the nearest lexical tier; do not fall back to the
/// workspace-wide FQN index, which would both erase the ambiguity and defeat
/// the complete-definition fast path.
fn cpp_ambiguous_type_definition_candidates(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    text: &str,
) -> Vec<CodeUnit> {
    let dispatch = CppDispatch::new(analyzer, visibility.token());
    let CppLexicalScopeResolution::Resolved(lexical_scope) =
        cpp_enclosing_lexical_scope_components(node, &dispatch.source(), visibility, file, source)
    else {
        return Vec::new();
    };
    let components = [text.to_string()];
    let qualified =
        lexical_component_tiers(&components, false, &lexical_scope).find_map(|components| {
            let name = components.join("::");
            let candidates = visibility
                .type_name_candidates(file, &name)
                .into_iter()
                .filter(|candidate| {
                    visibility.external_type_candidate_visible_in_context(
                        &dispatch.source(),
                        file,
                        candidate,
                        node,
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            (!candidates.is_empty()).then_some(candidates)
        });
    let Some(candidates) = qualified else {
        return Vec::new();
    };
    let mut definitions = candidates
        .into_iter()
        .flat_map(|candidate| {
            cpp_type_definition_candidates(analyzer, visibility, file, support, node, candidate)
        })
        .collect::<Vec<_>>();
    sort_units(&mut definitions);
    definitions.dedup();
    definitions
}

/// Select the reachable physical spelling from an identical alias family.
///
/// Navigation on an alias name answers with the alias declaration (#2430).
/// When the same alias is copied into multiple headers, the copies are one
/// logical declaration, but some can sit outside the reference's include
/// closure, so select the copy the reference can reach.
///
/// Aliases with different signatures are deliberately not handled here. They
/// can name different targets and must continue through canonical resolution,
/// where they remain a real ambiguity.
fn cpp_reachable_identical_alias(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    support: &dyn BoundedDefinitionLookup,
    unit: &CodeUnit,
) -> Option<Vec<CodeUnit>> {
    if !cpp_unit_is_type_alias(analyzer, unit) {
        return None;
    }
    let mut aliases = visibility
        .visible_identifier_candidates(file, unit.identifier())
        .filter(|candidate| {
            candidate.fq_name() == unit.fq_name() && cpp_unit_is_type_alias(analyzer, candidate)
        })
        .cloned()
        .collect::<Vec<_>>();
    if aliases.is_empty() {
        aliases = support
            .fqn(&unit.fq_name())
            .into_iter()
            .filter(|candidate| cpp_unit_is_type_alias(analyzer, candidate))
            .collect();
    }
    sort_units(&mut aliases);
    aliases.dedup();
    if aliases.len() < 2
        || !aliases
            .iter()
            .all(|candidate| same_logical_symbol(&aliases[0], candidate))
    {
        return None;
    }
    let visible = aliases
        .iter()
        .filter(|candidate| visibility.is_physically_visible(file, candidate))
        .collect::<Vec<_>>();
    let selection = if visible.is_empty() {
        aliases.iter().collect::<Vec<_>>()
    } else {
        visible.to_vec()
    };
    if let Some(alias) = select_alias_spelling_with_agreed_targets(&selection, |candidate| {
        cpp_structured_alias_target(analyzer, candidate)
    }) {
        Some(vec![alias.clone()])
    } else if visible.is_empty() {
        Some(aliases)
    } else {
        Some(visible.into_iter().cloned().collect())
    }
}

/// Answer one navigation target per identical type alias, preferring the
/// spelling the reference file's include closure reaches.
///
/// One alias can be declared identically in several headers - log4cxx declares
/// `typedef std::shared_ptr<Level> LevelPtr;` in both `level.h` and
/// `helpers/optionconverter.h` - and `support.fqn` answers every declaration in
/// the workspace. A consumer that includes only `level.h` was offered the
/// `optionconverter.h` twin, a file its include closure never reaches, as a
/// navigation target (#1844); when both were reachable the two spellings read
/// as an ambiguity. Identical aliases of one FQN are alternate spellings of one
/// entity, so they answer as one target, and the reference names the spelling
/// its own closure supplies.
///
/// This is deliberately restricted to aliases. A class has a declaration/
/// definition split under one signature: a forward declaration inside the
/// closure must not stand for the definition in a header the file does not
/// include. An alias carries its whole meaning in its own declaration, so an
/// identical one is fully interchangeable.
///
/// A family the closure reaches nowhere still answers - an out-of-closure
/// target is better than none.
fn collapse_same_fqn_alias_spellings(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    candidates: &mut Vec<CodeUnit>,
) {
    collapse_same_fqn_alias_spellings_with_targets(
        candidates,
        |candidate| cpp_unit_is_type_alias(analyzer, candidate),
        |candidate| visibility.is_physically_visible(file, candidate),
        |candidate| cpp_structured_alias_target(analyzer, candidate),
    );
}

#[doc(hidden)]
pub fn collapse_same_fqn_alias_spellings_with_targets<T: Eq>(
    candidates: &mut Vec<CodeUnit>,
    mut is_alias: impl FnMut(&CodeUnit) -> bool,
    is_visible: impl Fn(&CodeUnit) -> bool,
    mut structured_target: impl FnMut(&CodeUnit) -> Option<T>,
) {
    let input = std::mem::take(candidates);
    let mut retained = vec![true; input.len()];
    let mut grouped = vec![false; input.len()];
    for index in 0..input.len() {
        if grouped[index] || !is_alias(&input[index]) {
            continue;
        }
        let group = (index..input.len())
            .filter(|candidate_index| {
                !grouped[*candidate_index]
                    && is_alias(&input[*candidate_index])
                    && same_logical_symbol(&input[index], &input[*candidate_index])
            })
            .collect::<Vec<_>>();
        for candidate_index in &group {
            grouped[*candidate_index] = true;
        }
        if group.len() == 1 {
            continue;
        }

        let visible_indices = group
            .iter()
            .copied()
            .filter(|candidate_index| is_visible(&input[*candidate_index]))
            .collect::<Vec<_>>();
        let visible = visible_indices
            .iter()
            .map(|candidate_index| &input[*candidate_index])
            .collect::<Vec<_>>();
        let selection = if visible.is_empty() {
            group
                .iter()
                .map(|candidate_index| &input[*candidate_index])
                .collect::<Vec<_>>()
        } else {
            visible
        };
        if let Some(selected) =
            select_alias_spelling_with_agreed_targets(&selection, &mut structured_target)
        {
            let selected_index = group
                .iter()
                .copied()
                .find(|candidate_index| std::ptr::eq(selected, &input[*candidate_index]))
                .expect("selected alias spelling belongs to its logical-symbol group");
            for candidate_index in group {
                retained[candidate_index] = candidate_index == selected_index;
            }
        } else if !visible_indices.is_empty() {
            for candidate_index in group {
                retained[candidate_index] = visible_indices.contains(&candidate_index);
            }
        }
    }
    *candidates = input
        .into_iter()
        .zip(retained)
        .filter_map(|(candidate, keep)| keep.then_some(candidate))
        .collect();
}

fn cpp_structured_alias_target(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> Option<CppStructuredAliasTarget> {
    let facts = cpp_canonical_declaration_properties(analyzer, unit)?;
    let first = facts.first()?.alias_target.as_ref()?;
    facts
        .iter()
        .all(|fact| fact.alias_target.as_ref() == Some(first))
        .then(|| first.clone())
}

fn cpp_selected_type_definition_candidates(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    support: &dyn BoundedDefinitionLookup,
    unit: CodeUnit,
) -> Vec<CodeUnit> {
    let spellings = cpp_reachable_identical_alias(analyzer, visibility, file, support, &unit)
        .unwrap_or_else(|| vec![unit]);
    let mut definitions = Vec::new();
    for target in spellings {
        let indexed = support
            .fqn(&target.fq_name())
            .into_iter()
            .filter(|candidate| {
                candidate.source() == target.source()
                    && cpp_unit_matches_kind(analyzer, support, candidate, CppTargetKind::Type)
            })
            .collect::<Vec<_>>();
        if indexed.is_empty() {
            definitions.push(target);
        } else {
            definitions.extend(indexed);
        }
    }
    definitions
}

/// Resolve one call expression.
///
/// `evidence` receives what the resolver proved about the call beyond the
/// declarations it returns; only the C header-function route writes it.
fn resolve_cpp_call(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    call: Node<'_>,
    evidence: &mut CallEvidence,
) -> DefinitionLookupOutcome {
    let ctx_dispatch = CppDispatch::new(ctx.analyzer, ctx.visibility.token());
    // A recovered block-literal call keeps the callee in the bogus
    // declarator's `declarator` field rather than a call's `function` field.
    let Some(function) = call
        .child_by_field_name("function")
        .or_else(|| call.child_by_field_name("declarator"))
    else {
        return no_definition("no_function_name", "C++ call expression has no function");
    };
    let arity_evidence = ctx
        .visibility
        .call_arity_evidence(ctx.file, call, ctx.source);
    let call_arity = arity_evidence.exact();
    if let Some(operator) = cpp_explicit_operator_name(call) {
        let member = cpp_node_text(operator, ctx.source);
        let owners = cpp_receiver_type_units(ctx, token, function, false, None);
        let candidates = cpp_member_candidates_lazy(ctx, token, owners, member, call_arity, || {
            cpp_call_argument_types(
                ctx.analyzer,
                token,
                ctx.support,
                ctx.visibility,
                ctx.file,
                ctx.source,
                ctx.root,
                call,
            )
        });
        return if candidates.is_empty() {
            no_definition(
                "unsupported_cpp_receiver",
                format!("receiver for C++ operator `{member}` is not resolved"),
            )
        } else {
            cpp_callable_candidates_outcome(candidates)
        };
    }
    let function = cpp_member_call_callee(function);
    match function.kind() {
        "field_expression" => {
            let call_arg_types = cpp_call_argument_types(
                ctx.analyzer,
                token,
                ctx.support,
                ctx.visibility,
                ctx.file,
                ctx.source,
                ctx.root,
                call,
            );
            resolve_cpp_field(ctx, token, function, call_arity, call_arg_types.as_deref())
        }
        "type_identifier" | "template_type" | "scoped_type_identifier" => {
            resolve_cpp_construction_type(ctx, token, call, false)
        }
        "qualified_identifier" => {
            let text = cpp_callable_reference_text(function, ctx.source);
            let construction = resolve_cpp_construction_type(ctx, token, call, false);
            let construction_boundary =
                construction.status == DefinitionLookupStatus::UnresolvableImportBoundary;
            // A qualified call `Scope::name(...)` is only genuinely constructor-shaped when
            // the trailing path segment names the constructed type itself: either a
            // self-named constructor call (`Type::Type(...)`) or a namespace-qualified bare
            // type construction (`ns::Type()`), where the type's own identifier is that
            // trailing segment. `resolve_cpp_construction_type` resolves the qualified scope
            // text as a type reference, which -- for a *templated* scope followed by an
            // unrelated trailing member (`Loader<int>::parse()`) -- can coincidentally match
            // the scope's own class: template-argument text swallows the trailing
            // `::member` before the type lookup ever sees it (issue #935). Guard against that
            // by requiring the resolved type's identifier to actually match the call's
            // trailing segment; otherwise fall through to the static/owner-member routing
            // below, which resolves the scope independently of the trailing member name.
            let construction_names_trailing_segment =
                cpp_callable_name_node(function).is_none_or(|name| {
                    let trailing = cpp_node_text(name, ctx.source);
                    !construction.definitions.is_empty()
                        && construction.definitions.iter().all(|unit| {
                            unit.is_class() || cpp_unit_is_type_alias(ctx.analyzer, unit)
                        })
                        && construction
                            .definitions
                            .iter()
                            .all(|unit| unit.identifier() == trailing)
                });
            if construction.status != DefinitionLookupStatus::NoDefinition
                && !construction_boundary
                && construction_names_trailing_segment
            {
                return construction;
            }
            let mut candidates = cpp_visible_name_candidates(
                ctx.analyzer,
                token,
                ctx.visibility,
                ctx.file,
                ctx.support,
                &text,
                Some(CppTargetKind::FreeFunction),
                cpp_lexical_namespace(function, ctx.source).as_deref(),
            );
            candidates.retain(|candidate| {
                ctx.visibility.declaration_visible_at(
                    &ctx_dispatch.source(),
                    ctx.file,
                    candidate,
                    call.start_byte(),
                )
            });
            if !candidates.is_empty() {
                if matches!(
                    arity_evidence,
                    CallArityEvidence::Exact(_) | CallArityEvidence::AtLeast(_)
                ) {
                    let resolution = cpp_resolve_callable_candidates_with_relatedness(
                        std::mem::take(&mut candidates),
                        arity_evidence,
                        call.start_byte(),
                        &ctx_dispatch.source(),
                        ctx.visibility,
                        ctx.file,
                        |left, right| {
                            cpp_header_body_files_are_related(ctx.analyzer, token, left, right)
                        },
                    );
                    if !matches!(
                        resolution,
                        CppBareCallTargetResolution::CallableShadow
                            | CppBareCallTargetResolution::Missing
                    ) {
                        return cpp_bare_call_target_outcome(
                            ctx, token, call, call_arity, &text, resolution,
                        )
                        .expect("qualified callable set has a lookup outcome");
                    }
                } else {
                    candidates = cpp_filter_candidates_by_call_lazy(
                        candidates,
                        call_arity,
                        || {
                            cpp_call_argument_types(
                                ctx.analyzer,
                                token,
                                ctx.support,
                                ctx.visibility,
                                ctx.file,
                                ctx.source,
                                ctx.root,
                                call,
                            )
                        },
                        ctx.analyzer,
                        token,
                        ctx.visibility,
                        ctx.file,
                    );
                    if qualified_call_has_applicable_arity(&candidates, call_arity, ctx.visibility)
                    {
                        return cpp_callable_candidates_outcome(candidates);
                    }
                    candidates.clear();
                }
            }
            // The owner is every component but the last: `CT::Mask<uint8_t>` in
            // `CT::Mask<uint8_t>::is_equal`. The `scope` field alone holds only
            // the outermost component of the right-nested chain (#2555).
            if let Some(components) = cpp_type_name_components(function, ctx.source)
                && let Some((member, owner_components)) = components.split_last()
                && !owner_components.is_empty()
            {
                // C++ lookup selects one owner: `Base::f()` inside `ns` names
                // `ns::Base`, and `::Base::f()` names the global `Base`. Pool
                // same-spelled owners only when lexical lookup finds none.
                let lexical_owner = match cpp_lexical_qualified_owner(
                    &ctx_dispatch,
                    ctx.visibility,
                    ctx.file,
                    ctx.source,
                    function,
                    owner_components,
                    is_globally_qualified_cpp_name(function),
                ) {
                    CppLexicalQualifiedOwner::Resolved(owner) => Some(owner),
                    CppLexicalQualifiedOwner::Ambiguous(reason) => {
                        return ambiguous_without_candidates(reason);
                    }
                    CppLexicalQualifiedOwner::Missing => None,
                }
                .filter(|owner| {
                    ctx.visibility.external_type_candidate_visible_at(
                        ctx.file,
                        owner,
                        call.start_byte(),
                    )
                })
                .and_then(|owner| {
                    ctx.visibility.canonical_visible_full_type_unit(
                        &ctx_dispatch.source(),
                        ctx.file,
                        &owner,
                    )
                });
                let owners = if let Some(owner) = lexical_owner {
                    vec![owner]
                } else {
                    let owner_text = owner_components.join("::");
                    let mut owners = ctx
                        .visibility
                        .resolve_type(ctx.file, &owner_text)
                        .into_iter()
                        .collect::<Vec<_>>();
                    owners.extend(cpp_visible_name_candidates(
                        ctx.analyzer,
                        token,
                        ctx.visibility,
                        ctx.file,
                        ctx.support,
                        &owner_text,
                        Some(CppTargetKind::Type),
                        cpp_lexical_namespace(function, ctx.source).as_deref(),
                    ));
                    sort_units(&mut owners);
                    owners.dedup();
                    owners
                };
                candidates =
                    cpp_member_candidates_lazy(ctx, token, owners, member, call_arity, || {
                        cpp_call_argument_types(
                            ctx.analyzer,
                            token,
                            ctx.support,
                            ctx.visibility,
                            ctx.file,
                            ctx.source,
                            ctx.root,
                            call,
                        )
                    });
                sort_units(&mut candidates);
                candidates.dedup();
                if !candidates.is_empty() {
                    return cpp_callable_candidates_outcome(candidates);
                }

                // A qualified standard-library call is resolved by the
                // generated header overlay only after every workspace route
                // above has answered nothing. The owner/member pair and the
                // reached header are both proved from structured records; the
                // callee spelling is never used as a name-only fallback.
                if !ctx.support.fqn(&text).into_iter().any(|candidate| {
                    cpp_unit_matches_kind(
                        ctx.analyzer,
                        ctx.support,
                        &candidate,
                        CppTargetKind::FreeFunction,
                    )
                }) && let Some((header_function, arity)) = cpp_header_namespace_function_call(
                    ctx,
                    function,
                    owner_components,
                    member,
                    call_arity,
                ) {
                    let proof = ExactExternalCallProof::cpp_header_function(
                        &header_function.namespace,
                        member,
                        arity,
                    );
                    evidence.call_application = proof.call_application();
                    evidence.dispatch_extensibility = proof.dispatch_extensibility();
                    evidence.exact_external_call = Some(proof);
                    evidence.external_callee_identity =
                        Some(ResolverOwnedExternalCalleeIdentity::new(
                            Language::Cpp,
                            header_function.namespace.as_str(),
                            member.as_str(),
                        ));
                    brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_named_boundary_with_target(
                        text.clone(),
                        header_function.symbol_id,
                    );
                    return boundary_unchecked(
                        format!("`{text}` is the namespace function the reached header declares"),
                        UnindexedClaim::external_boundary(text, ClaimSubjectRole::Member),
                    );
                }
            }
            if construction_boundary {
                return construction;
            }
            // gated upstream: the owner/member candidate resolution above is the
            // workspace check; a workspace-declared callable resolves there, so
            // only an external one (with an unresolved include) reaches here,
            // and the same-file honesty probe keeps the claim off a name this
            // very file declares (#3285).
            if cpp_unresolved_include_boundary(ctx.visibility, ctx.file, &text, function) {
                if let Some(outcome) =
                    cpp_indexed_same_file_outcome(ctx.support, ctx.file, &text, "callable")
                {
                    return outcome;
                }
                return boundary_unchecked(
                    format!(
                        "`{text}` appears to cross a C++ include boundary not indexed in this workspace"
                    ),
                    UnindexedClaim::external_boundary(text.clone(), ClaimSubjectRole::Member),
                );
            }
            no_definition(
                "no_indexed_definition",
                format!("`{text}` did not resolve to an indexed C++ callable"),
            )
        }
        "identifier"
        | "field_identifier"
        | "dependent_name"
        | "template_function"
        | "template_method"
        | "operator_name"
        | "operator_cast"
        | "destructor_name"
        | "literal_operator_name" => {
            let Some(name_node) = cpp_callable_name_node(function) else {
                return no_definition("no_function_name", "C++ call name is blank");
            };
            let name = cpp_node_text(name_node, ctx.source);
            if name.is_empty() {
                return no_definition("no_function_name", "C++ call name is blank");
            }
            let bindings = cpp_local_bindings_before(ctx, token, name_node, name_node.start_byte());
            if bindings.is_shadowed(name) {
                return no_definition(
                    "local_variable_reference",
                    format!("`{name}` is a local C++ value"),
                );
            }
            let imports = cpp_initialized_effective_using_imports(
                ctx.root,
                &ctx_dispatch.source(),
                ctx.visibility,
                ctx.file,
                ctx.source,
            );
            if let Some(using_resolution) = cpp_resolve_block_using_call_target(
                call,
                function,
                &ctx_dispatch.source(),
                ctx.visibility,
                &imports,
                ctx.file,
                ctx.source,
            ) {
                match using_resolution {
                    CppBlockUsingCallTargetResolution::Target(resolution) => {
                        if let Some(outcome) = cpp_bare_call_target_outcome(
                            ctx, token, call, call_arity, name, resolution,
                        ) {
                            return outcome;
                        }
                    }
                    CppBlockUsingCallTargetResolution::Unindexed(target) => {
                        return boundary_unchecked(
                            format!(
                                "block using-declaration `{}` names a C++ callable not indexed in this workspace",
                                target.join("::")
                            ),
                            UnindexedClaim::external_boundary(
                                target.join("::"),
                                ClaimSubjectRole::Member,
                            ),
                        );
                    }
                    CppBlockUsingCallTargetResolution::Ambiguous => {
                        return ambiguous_without_candidates(format!(
                            "C++ block using-declarations for `{name}` are ambiguous"
                        ));
                    }
                }
            }
            let enclosing_classes = cpp_enclosing_class(
                ctx.analyzer,
                ctx.support,
                ctx.visibility,
                ctx.file,
                ctx.source,
                ctx.root,
                name_node.start_byte(),
            )
            .map(|innermost| cpp_enclosing_class_chain(ctx.analyzer, innermost))
            .unwrap_or_default();
            // Unqualified lookup inside a nested class searches the nested class,
            // then each lexically enclosing class outward, and stops at the first
            // one that declares the name: a same-named member of the nested class
            // hides the enclosing one (#3095).
            for owner in enclosing_classes {
                let (member_candidates, had_member_callable) = if call_arity.is_none() {
                    cpp_member_candidates_lazy_with_presence(
                        ctx,
                        token,
                        vec![owner],
                        name,
                        None,
                        || None,
                    )
                } else {
                    cpp_member_candidates_lazy_with_presence(
                        ctx,
                        token,
                        vec![owner],
                        name,
                        call_arity,
                        || {
                            cpp_call_argument_types(
                                ctx.analyzer,
                                token,
                                ctx.support,
                                ctx.visibility,
                                ctx.file,
                                ctx.source,
                                ctx.root,
                                call,
                            )
                        },
                    )
                };
                if !member_candidates.is_empty() {
                    if call_arity.is_none()
                        && !cpp_candidates_are_one_logical_symbol(
                            &ctx_dispatch.source(),
                            ctx.visibility,
                            &member_candidates,
                        )
                    {
                        // The competing members are in hand; an ambiguous answer
                        // must carry them rather than drop them (#1811).
                        return ambiguous_candidates_outcome(
                            member_candidates,
                            format!(
                                "the argument count for C++ call `{name}` is unknown after macro expansion"
                            ),
                        );
                    }
                    return cpp_callable_candidates_outcome(member_candidates);
                }
                if had_member_callable {
                    return no_definition(
                        "no_applicable_overload",
                        format!("member `{name}` has no applicable C++ overload"),
                    );
                }
            }
            let resolution = cpp_resolve_bare_call_target(
                call,
                function,
                &ctx_dispatch.source(),
                ctx.visibility,
                &imports,
                ctx.file,
                ctx.source,
            );
            if let Some(outcome) =
                cpp_bare_call_target_outcome(ctx, token, call, call_arity, name, resolution)
            {
                return outcome;
            }
            if is_c_source_file(ctx.file) {
                // A FIRD/navigation query may start from an incomplete C
                // translation unit whose only same-file function declaration
                // is the later definition. Ordinary language lookup correctly
                // rejects it, but navigation can still recover that exact
                // declaration when its file scope and guard environment are
                // structurally compatible with this call (#2404).
                let mut later = ctx
                    .visibility
                    .visible_identifier_candidates(ctx.file, name)
                    .cloned()
                    .chain(ctx.support.file_identifier(ctx.file, name))
                    .filter(|candidate| {
                        cpp_unit_matches_kind(
                            ctx.analyzer,
                            ctx.support,
                            candidate,
                            CppTargetKind::FreeFunction,
                        )
                    })
                    .collect::<Vec<_>>();
                sort_units(&mut later);
                later.dedup();
                later.retain(|candidate| {
                    ctx.visibility
                        .same_file_callable_guard_compatible_ignoring_order(
                            &ctx_dispatch.source(),
                            ctx.file,
                            candidate,
                            call,
                        )
                });
                later = cpp_filter_candidates_by_call_lazy(
                    later,
                    call_arity,
                    || {
                        cpp_call_argument_types(
                            ctx.analyzer,
                            token,
                            ctx.support,
                            ctx.visibility,
                            ctx.file,
                            ctx.source,
                            ctx.root,
                            call,
                        )
                    },
                    ctx.analyzer,
                    token,
                    ctx.visibility,
                    ctx.file,
                );
                if !later.is_empty() {
                    return cpp_callable_candidates_outcome(later);
                }
            }
            // A file-scope function-pointer variable is an indexed global
            // field, not a function CodeUnit. Preserve that declaration
            // identity, but prove callability from its structured
            // declarator or from the structured typedef it names. A scalar
            // field must not become callable merely because it appears in
            // call-expression position (#2404). A function-pointer variable
            // called through its own name is the same construct in C and in
            // C++ -- ggml's `rpcmem_alloc_pfn` and its `.cpp` callers are the
            // C++ half -- so this route is not part of the C-only recovery
            // above (#2551).
            let lexical_namespace = cpp_lexical_namespace(function, ctx.source);
            let expected_name = lexical_namespace
                .as_deref()
                .filter(|namespace| !namespace.is_empty())
                .map_or_else(
                    || name.to_string(),
                    |namespace| format!("{namespace}::{name}"),
                );
            let callable_variables = cpp_visible_name_candidates(
                ctx.analyzer,
                token,
                ctx.visibility,
                ctx.file,
                ctx.support,
                name,
                Some(CppTargetKind::GlobalField),
                lexical_namespace.as_deref(),
            )
            .into_iter()
            .filter(|candidate| cpp_name_for(candidate) == expected_name)
            .filter(|candidate| {
                ctx.visibility.external_type_candidate_visible_in_context(
                    &ctx_dispatch.source(),
                    ctx.file,
                    candidate,
                    call,
                )
            })
            .filter(|candidate| {
                cpp_canonical_declaration_properties(ctx.analyzer, candidate)
                    .is_some_and(|facts| facts.iter().any(|fact| fact.names_function_type))
                    || cpp_field_declared_type(ctx.analyzer, ctx.visibility, ctx.file, candidate)
                        .into_iter()
                        .flat_map(|field_type| {
                            let mut aliases = cpp_visible_name_candidates(
                                ctx.analyzer,
                                token,
                                ctx.visibility,
                                ctx.file,
                                ctx.support,
                                &field_type.name,
                                Some(CppTargetKind::Type),
                                lexical_namespace.as_deref(),
                            );
                            aliases.extend(field_type.alias_unit);
                            aliases
                        })
                        .any(|alias| {
                            cpp_canonical_declaration_properties(ctx.analyzer, &alias).is_some_and(
                                |facts| facts.iter().any(|fact| fact.names_function_type),
                            )
                        })
            })
            .collect::<Vec<_>>();
            if !callable_variables.is_empty() {
                return candidates_outcome(callable_variables);
            }
            let macros = cpp_macro_candidates(
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
                name,
                call.start_byte(),
            );
            if !macros.is_empty() {
                return candidates_outcome(macros);
            }
            // #2011: a declaration behind a conditional include whose guard
            // only a build configuration can prove is an incomplete answer,
            // not a decided miss. Say so, so absent compile data is an
            // observable, actionable state.
            if ctx
                .visibility
                .miss_requires_compile_context(ctx.file, name, call)
            {
                return no_definition(
                    "missing_compile_context",
                    format!(
                        "`{name}` is declared behind a conditional include whose guard needs \
                         compile-context proof, and compile_commands.json does not cover every \
                         compilation of this file"
                    ),
                );
            }
            // Every workspace channel above answered nothing for this written
            // name: local bindings, using-declarations, enclosing classes, the
            // visible free-function set, callable variables and macros. When
            // the same file includes an unresolved header before this call,
            // the structured include facts say where the missing declaration
            // most plausibly lives. `getenv` after `#include <stdlib.h>` is
            // the shape: a C or C++ free function the workspace cannot index
            // because its declaring header is outside it (#3466).
            //
            // A plain lowercase name is the free-function shape, the one a
            // header can export into this scope. C APIs also commonly use
            // capitalized names (`EVP_des_cbc`), so C source keeps the header
            // path open for those names; in C++, a capitalized one remains the
            // construction shape (`Absent("boom")`), whose class declaration
            // must come from the workspace's own types. That C++ miss stays a
            // workspace miss (#1832), exactly as [`cpp_unresolved_include_boundary`]
            // draws the same split for the member and qualified arms.
            //
            // gated upstream: the include fact is the external signal and the
            // exhaustive workspace lookup above is the workspace half, so the
            // claim stands unless this very file declares the name -- the
            // same-file honesty probe (#3285) answers that case with what the
            // index holds instead.
            if (is_c_source_file(ctx.file) || !cpp_written_reference_is_type_shaped(name))
                && ctx
                    .visibility
                    .has_unresolved_include_visible_before(ctx.file, name_node.start_byte())
            {
                if let Some(outcome) =
                    cpp_indexed_same_file_outcome(ctx.support, ctx.file, name, "callable")
                {
                    return outcome;
                }
                if let Some((header_function, arity)) =
                    c_header_function_call(ctx, function, name, call_arity)
                {
                    let proof = ExactExternalCallProof::c_header_function(
                        &header_function.header_module,
                        name,
                        arity,
                    );
                    evidence.call_application = proof.call_application();
                    evidence.dispatch_extensibility = proof.dispatch_extensibility();
                    evidence.exact_external_call = Some(proof);
                    evidence.external_callee_identity =
                        Some(ResolverOwnedExternalCalleeIdentity::new(
                            Language::Cpp,
                            header_function.header_module.as_str(),
                            name,
                        ));
                    brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_named_boundary_with_target(
                        name.to_owned(),
                        header_function.symbol_id,
                    );
                    return boundary_unchecked(
                        format!(
                            "`{name}` is the file-scope function the reached header `{}` declares",
                            header_function.header_module
                        ),
                        UnindexedClaim::external_boundary(
                            name.to_owned(),
                            ClaimSubjectRole::Member,
                        ),
                    );
                }
                brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_named_boundary(name.to_owned());
                return boundary_unchecked(
                    format!(
                        "`{name}` appears to cross a C++ include boundary not indexed in this workspace"
                    ),
                    UnindexedClaim::external_boundary(name.to_owned(), ClaimSubjectRole::Member),
                );
            }
            no_definition(
                "no_indexed_definition",
                format!("`{name}` did not resolve to an indexed C++ callable"),
            )
        }
        _ => no_definition(
            "unsupported_cpp_reference_shape",
            format!(
                "C++ `{}` call targets are not resolved by get_definition yet",
                function.kind()
            ),
        ),
    }
}

/// The reached-header function a bare C call binds, with the call's written
/// arity, when the workspace itself cannot supply the callee.
///
/// This runs only after every workspace channel answered nothing for the
/// written name and an include boundary precedes the call. The route is C
/// only: a C translation unit has no namespaces, argument-dependent lookup,
/// overloads or member scope, so ordinary lookup of an unqualified function
/// name can only reach a file-scope declaration. It also refuses when the
/// workspace defines or declares a function of that name anywhere, because
/// that body can be the one the link selects even where this translation
/// unit sees only the header's declaration.
///
/// A C++ unit calling the same `extern "C"` declaration stays open.
/// Argument-dependent lookup there can add a same-named function from the
/// namespace of any argument's type, or a friend of that type, and nothing
/// structured rules that out: [`cpp_expression_type`] resolves an argument
/// type to a declaration only inside the workspace, so an external type such
/// as `struct sockaddr` has no known namespace, and friend declarations are
/// not lookup facts. Proving the C++ call needs both, which is the C++ row's
/// work (#3458).
fn c_header_function_call(
    ctx: CppLookupCtx<'_, '_>,
    function: Node<'_>,
    name: &str,
    call_arity: Option<usize>,
) -> Option<(crate::analyzer::cpp::external::CHeaderFunction, u32)> {
    if !is_c_source_file(ctx.file) || function.kind() != "identifier" {
        return None;
    }
    let arity = u32::try_from(call_arity?).ok()?;
    if ctx.support.fqn(name).iter().any(|unit| {
        cpp_unit_matches_kind(ctx.analyzer, ctx.support, unit, CppTargetKind::FreeFunction)
    }) {
        return None;
    }
    let cpp = resolve_analyzer::<CppAnalyzer>(ctx.analyzer)?;
    let overlay = ctx.analyzer.semantic_model_overlay_read().published();
    crate::analyzer::cpp::external::reached_header_file_scope_function(
        cpp,
        overlay.as_deref(),
        ctx.file,
        name,
        arity,
    )
    .map(|header_function| (header_function, arity))
}

fn cpp_header_namespace_function_call(
    ctx: CppLookupCtx<'_, '_>,
    function: Node<'_>,
    namespace_path: &[String],
    name: &str,
    call_arity: Option<usize>,
) -> Option<(
    crate::analyzer::cpp::external::CppHeaderNamespaceFunction,
    u32,
)> {
    if is_c_source_file(ctx.file) || function.kind() != "qualified_identifier" {
        return None;
    }
    let arity = u32::try_from(call_arity?).ok()?;
    let cpp = resolve_analyzer::<CppAnalyzer>(ctx.analyzer)?;
    let overlay = ctx.analyzer.semantic_model_overlay_read().published();
    crate::analyzer::cpp::external::reached_header_namespace_function(
        cpp,
        overlay.as_deref(),
        ctx.file,
        namespace_path,
        name,
        arity,
    )
    .map(|header_function| (header_function, arity))
}

fn cpp_bare_free_function_definition_candidates(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    units: Vec<CodeUnit>,
    reference_byte: usize,
) -> Vec<CodeUnit> {
    let ctx_dispatch = CppDispatch::new(ctx.analyzer, ctx.visibility.token());
    let mut candidates: Vec<_> = units
        .into_iter()
        .flat_map(|unit| {
            let visible_declaration = unit.clone();
            let indexed = ctx
                .support
                .fqn(&unit.fq_name())
                .into_iter()
                .filter(|candidate| {
                    cpp_unit_matches_kind(
                        ctx.analyzer,
                        ctx.support,
                        candidate,
                        CppTargetKind::FreeFunction,
                    ) && cpp_callable_definitions_share_identity_evidence_with_visibility(
                        ctx.analyzer,
                        token,
                        &ctx_dispatch.source(),
                        ctx.visibility,
                        &unit,
                        candidate,
                    )
                })
                .collect::<Vec<_>>();
            if indexed.is_empty() {
                vec![(unit, visible_declaration)]
            } else {
                indexed
                    .into_iter()
                    .map(|candidate| (candidate, visible_declaration.clone()))
                    .collect()
            }
        })
        .collect();
    candidates.retain(|(candidate, visible_declaration)| {
        let declaration_visible = if is_c_source_file(ctx.file) {
            ctx.visibility.declaration_visible_for_c_forward_call(
                &ctx_dispatch.source(),
                ctx.file,
                visible_declaration,
                reference_byte,
            )
        } else {
            ctx.visibility.declaration_visible_at(
                &ctx_dispatch.source(),
                ctx.file,
                visible_declaration,
                reference_byte,
            )
        };
        // `visible_declaration` is the declaration that unqualified lookup
        // proved from the reference translation unit. Indexed expansion can
        // add same-file overloads (for example a C++-only inline overload in
        // a header); those candidates must pass the same dialect/guard check
        // themselves rather than inheriting visibility from the seed.
        let candidate_visible = if candidate.source() == visible_declaration.source() {
            if is_c_source_file(ctx.file) {
                ctx.visibility.declaration_visible_for_c_forward_call(
                    &ctx_dispatch.source(),
                    ctx.file,
                    candidate,
                    reference_byte,
                )
            } else {
                ctx.visibility.declaration_visible_at(
                    &ctx_dispatch.source(),
                    ctx.file,
                    candidate,
                    reference_byte,
                )
            }
        } else {
            true
        };
        declaration_visible
            && candidate_visible
            && (same_visible_symbol(candidate, visible_declaration)
                || candidate.source() == ctx.file
                || cpp_callable_definitions_share_identity_evidence_with_visibility(
                    ctx.analyzer,
                    token,
                    &ctx_dispatch.source(),
                    ctx.visibility,
                    visible_declaration,
                    candidate,
                ))
    });
    candidates
        .into_iter()
        .map(|(candidate, _)| candidate)
        .collect()
}

fn cpp_bare_call_target_outcome(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    call: Node<'_>,
    call_arity: Option<usize>,
    name: &str,
    resolution: CppBareCallTargetResolution,
) -> Option<DefinitionLookupOutcome> {
    match resolution {
        CppBareCallTargetResolution::FreeFunctions(units) => {
            let mut candidates =
                cpp_bare_free_function_definition_candidates(ctx, token, units, call.start_byte());
            let considered = trace::recording().then(|| candidates.clone());
            let arg_types = trace::recording()
                .then(|| {
                    cpp_call_argument_types(
                        ctx.analyzer,
                        token,
                        ctx.support,
                        ctx.visibility,
                        ctx.file,
                        ctx.source,
                        ctx.root,
                        call,
                    )
                })
                .flatten();
            candidates = if let Some(arg_types) = arg_types.as_deref() {
                cpp_filter_candidates_by_call(
                    candidates,
                    call_arity,
                    Some(arg_types),
                    ctx.analyzer,
                    token,
                    ctx.visibility,
                    ctx.file,
                )
            } else {
                cpp_filter_candidates_by_call_lazy(
                    candidates,
                    call_arity,
                    || {
                        cpp_call_argument_types(
                            ctx.analyzer,
                            token,
                            ctx.support,
                            ctx.visibility,
                            ctx.file,
                            ctx.source,
                            ctx.root,
                            call,
                        )
                    },
                    ctx.analyzer,
                    token,
                    ctx.visibility,
                    ctx.file,
                )
            };
            if let Some(considered) = considered.as_deref() {
                cpp_record_bare_call_applicability(
                    ctx.analyzer,
                    considered,
                    &candidates,
                    call_arity,
                    arg_types.as_deref(),
                    ctx.visibility,
                    ctx.file,
                );
            }
            Some(cpp_callable_candidates_outcome(candidates))
        }
        CppBareCallTargetResolution::UnprovenFreeFunctions(units) => {
            debug_assert!(
                !units.is_empty(),
                "unproven-arity C++ call `{name}` must carry candidates, got {units:?}"
            );
            let candidates =
                cpp_bare_free_function_definition_candidates(ctx, token, units, call.start_byte());
            Some(ambiguous_candidates_outcome(
                candidates,
                format!("the argument count or a candidate arity for C++ call `{name}` is unknown"),
            ))
        }
        CppBareCallTargetResolution::Type(unit) => {
            let owners = cpp_type_definition_candidates(
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
                ctx.support,
                call,
                unit,
            );
            Some(candidates_outcome(owners))
        }
        CppBareCallTargetResolution::CallableShadow => Some(no_definition(
            "no_applicable_overload",
            format!("`{name}` is declared but has no applicable overload"),
        )),
        CppBareCallTargetResolution::Ambiguous => Some(ambiguous_without_candidates(format!(
            "C++ bare call `{name}` has ambiguous lookup candidates"
        ))),
        CppBareCallTargetResolution::Missing => None,
    }
}

fn cpp_explicit_operator_name(call: Node<'_>) -> Option<Node<'_>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let arguments = call.child_by_field_name("arguments");
    let mut cursor = call.walk();
    let errors = call
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "ERROR" && Some(*child) != arguments);
    for error in errors {
        let mut stack = vec![error];
        while let Some(node) = stack.pop() {
            if matches!(
                node.kind(),
                "operator_name" | "operator_cast" | "literal_operator_name"
            ) {
                return Some(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
    }
    None
}

fn cpp_callable_name_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    loop {
        current = match current.kind() {
            "identifier"
            | "field_identifier"
            | "type_identifier"
            | "namespace_identifier"
            | "operator_name"
            | "operator_cast"
            | "destructor_name"
            | "literal_operator_name"
            | "primitive_type" => return Some(current),
            "dependent_name" | "template_function" | "template_method" | "template_type" => {
                current.child_by_field_name("name")?
            }
            "qualified_identifier" | "scoped_identifier" | "scoped_type_identifier" => {
                brokk_bifrost_core::analyzer::tree_walk::last_named_field_child(current, "name")?
            }
            "field_expression" => current.child_by_field_name("field")?,
            "parenthesized_expression" => {
                let mut cursor = current.walk();
                let mut children = current.named_children(&mut cursor);
                let child = children.next()?;
                if children.next().is_some() {
                    return None;
                }
                child
            }
            _ => return None,
        };
    }
}

/// The indexed spelling of a callee name node, with every structured component
/// preserved.
///
/// tree-sitter-cpp nests `qualified_identifier` to the right, so
/// `nntrainer::neon::ele_div` is `scope: nntrainer` over
/// `scope: neon, name: ele_div`, and `CT::Mask<uint8_t>::is_equal` is
/// `scope: CT` over `scope: Mask<uint8_t>, name: is_equal`. Reading the
/// outermost `scope` field alone dropped every middle component and sent the
/// call to a same-named declaration in the enclosing namespace (#2550, #2555).
/// `cpp_type_name_components` walks the whole chain and peels `template_type`
/// and `dependent_name` down to their name nodes, which is the
/// template-argument-free spelling the index stores.
///
/// A callee shape the component walk cannot decompose -- a conversion operator,
/// a literal operator, a parenthesized callee -- still falls back to its
/// terminal name, the best-effort answer the available structure supports.
fn cpp_callable_reference_text(node: Node<'_>, source: &str) -> String {
    if let Some(components) = cpp_type_name_components(node, source) {
        return components.join("::");
    }
    let name = cpp_callable_name_node(node).unwrap_or(node);
    cpp_node_text(name, source).to_string()
}

fn resolve_cpp_construction_type(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    construction: Node<'_>,
    preserve_alias_declaration: bool,
) -> DefinitionLookupOutcome {
    let read_scope = AnalyzerQueryScope::new(ctx.analyzer);
    let Some(type_node) = cpp_constructor_type_node(construction) else {
        return no_definition("no_reference_text", "C++ constructor call has no type");
    };
    let text = normalize_cpp_type_text(cpp_node_text(type_node, ctx.source));
    if text.is_empty() {
        return no_definition("no_reference_text", "C++ constructor type is blank");
    }
    if preserve_alias_declaration
        && let declarations =
            cpp_resolve_type_declaration_units(ctx.analyzer, ctx.visibility, ctx.file, &text)
        && !declarations.is_empty()
    {
        return candidates_outcome(declarations);
    }

    if let Some(unqualified_name_node) = cpp_unqualified_type_name_node(type_node) {
        let unqualified_name =
            normalize_cpp_type_text(cpp_node_text(unqualified_name_node, ctx.source));
        if let Some(alias_node) = (type_node.kind() == "type_identifier")
            .then(|| cpp_active_block_type_alias_node(type_node, &text, ctx.source))
            .flatten()
        {
            if let Some(alias) = cpp_indexed_type_alias_for_node(
                ctx.analyzer,
                ctx.support,
                ctx.file,
                alias_node,
                &text,
            ) {
                return candidates_outcome(vec![alias]);
            }
            return no_definition(
                "unresolved_local_type",
                format!("`{text}` names a local C++ type alias without a resolved definition"),
            );
        }
        if cpp_active_template_parameter_reference(type_node, ctx.source) {
            return no_definition(
                "unresolved_template_parameter",
                format!(
                    "`{text}` is an active C++ template parameter without an indexed definition"
                ),
            );
        }
        let member_candidates = cpp_enclosing_class_member_candidates(
            ctx.analyzer,
            ctx.support,
            ctx.visibility,
            ctx.file,
            type_node,
            ctx.class_ranges,
            &unqualified_name,
        );
        if !member_candidates.is_empty() {
            if type_node.kind() == "template_type"
                && let Some(unit) =
                    cpp_choose_canonical_type(ctx.analyzer, member_candidates.clone())
            {
                if cpp_unit_is_type_alias(ctx.analyzer, &unit) {
                    return candidates_outcome(vec![unit]);
                }
                let Some(arguments) = cpp_template_reference_arguments(type_node, ctx.source)
                else {
                    unreachable!("a template application has template arguments");
                };
                return match ctx
                    .visibility
                    .resolve_template_arguments(ctx.file, unit, &arguments)
                {
                    Ok(unit) => candidates_outcome(cpp_type_definition_candidates(
                        ctx.analyzer,
                        ctx.visibility,
                        ctx.file,
                        ctx.support,
                        type_node,
                        unit,
                    )),
                    Err(error) => {
                        ambiguous_without_candidates(cpp_template_resolution_message(&text, &error))
                    }
                };
            }
            return cpp_guarded_field_candidates_outcome(
                ctx.analyzer,
                token,
                ctx.visibility,
                ctx.file,
                type_node,
                member_candidates,
            );
        }
        if let Some(unit) = resolve_in_enclosing_scopes(
            ctx.analyzer,
            ctx.file,
            &unqualified_name,
            type_node.start_byte(),
            |unit| unit.is_class() || cpp_unit_is_type_alias(ctx.analyzer, unit),
        ) {
            return candidates_outcome(cpp_type_definition_candidates(
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
                ctx.support,
                type_node,
                unit,
            ));
        }
        if type_node.kind() == "type_identifier"
            && cpp_active_block_tag_type_node(type_node, &text, ctx.source).is_some()
        {
            return no_definition(
                "unresolved_local_type",
                format!("`{text}` names a local C++ tag type without an indexed definition"),
            );
        }
    }

    let mut owners = Vec::new();
    if let Some(owner) = ctx.visibility.resolve_type(ctx.file, &text) {
        owners.push(owner);
    }
    owners.extend(cpp_visible_name_candidates(
        ctx.analyzer,
        token,
        ctx.visibility,
        ctx.file,
        ctx.support,
        &text,
        Some(CppTargetKind::Type),
        cpp_lexical_namespace(type_node, ctx.source).as_deref(),
    ));
    owners = owners
        .into_iter()
        .flat_map(|unit| {
            cpp_type_definition_candidates(
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
                ctx.support,
                type_node,
                unit,
            )
        })
        .filter(|unit| cpp_unit_matches_kind(ctx.analyzer, ctx.support, unit, CppTargetKind::Type))
        .collect();
    sort_units(&mut owners);
    owners.dedup();

    // C++ constructors do not have names. The focused token in `Service(args)`,
    // `Service{args}`, or `new Service(args)` names the constructed type, so
    // ordinary navigation belongs to that type. Constructor-call attribution
    // remains a separate usage-graph concern.
    if !owners.is_empty() {
        return candidates_outcome(owners);
    }
    let candidates = resolve_cpp_type_without_focused_qualifier(
        ctx.analyzer,
        token,
        ctx.support,
        &read_scope,
        ctx.file,
        ctx.visibility,
        ctx.source,
        type_node,
        &text,
        ctx.class_ranges,
    );
    cpp_type_candidates_outcome(
        candidates,
        ctx.support,
        &read_scope,
        ctx.visibility,
        ctx.file,
        &text,
        type_node,
    )
}

fn resolve_cpp_field(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    field: Node<'_>,
    arity: Option<usize>,
    arg_types: Option<&[Option<CppType>]>,
) -> DefinitionLookupOutcome {
    let Some(name_node) = field.child_by_field_name("field") else {
        return no_definition("no_member_name", "C++ field expression has no member name");
    };
    let Some(name_node) = cpp_callable_name_node(name_node) else {
        return no_definition(
            "unsupported_cpp_reference_shape",
            format!(
                "C++ `{}` member names are not resolved by get_definition yet",
                name_node.kind()
            ),
        );
    };
    let member = cpp_node_text(name_node, ctx.source);
    let Some(receiver) = cpp_field_expression_receiver(field) else {
        return no_definition("no_member_receiver", "C++ field expression has no receiver");
    };
    let external_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
    let external_owner_name = cpp_external_receiver_type_name_from_ast(
        ctx.file,
        ctx.source,
        ctx.root,
        receiver,
        None,
        &external_session,
    );
    let owners = cpp_field_receiver_type_units(
        ctx.analyzer,
        token,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        ctx.root,
        field,
        receiver,
    );
    // A complete C++ class scope sees all of its members, including members
    // declared later in the class body. Preserve that language rule only when
    // the structured receiver and physical enclosing class identify the same
    // owner; an arbitrary object expression outside the class must still obey
    // declaration-before-reference visibility.
    let enclosing_receiver_owner = ctx
        .class_ranges
        .and_then(|ranges| ranges.enclosing_unit(name_node.start_byte()))
        .filter(|enclosing| {
            owners
                .iter()
                .any(|owner| same_visible_symbol(owner, enclosing))
        })
        .cloned();
    // Two unrelated failures used to share one message. Claiming the receiver
    // is unresolved when it typed perfectly well sent the whole class-template
    // inherited-lookup family's triage at receiver analysis instead of at the
    // base walk that actually came up empty (#1833). The bounded provider
    // already draws this line; use its vocabulary.
    let receiver_resolved = !owners.is_empty();
    let mut candidates = cpp_member_candidates(ctx, token, owners, member, arity, arg_types);
    candidates.retain(|candidate| candidate.is_field() || candidate.is_callable());
    let dispatch = CppDispatch::new(ctx.analyzer, ctx.visibility.token());
    let graph = dispatch.source();
    let visible_declarations = candidates
        .iter()
        .filter(|candidate| {
            ctx.visibility
                .declaration_visible_at_reference(&graph, ctx.file, candidate, name_node)
                || (candidate.is_callable()
                    && enclosing_receiver_owner.as_ref().is_some_and(|enclosing| {
                        type_owner_of(&graph, candidate).is_some_and(|candidate_owner| {
                            same_visible_symbol(&candidate_owner, enclosing)
                        })
                    })
                    && ctx
                        .visibility
                        .same_file_callable_guard_compatible_ignoring_order(
                            &graph, ctx.file, candidate, name_node,
                        ))
        })
        .cloned()
        .collect::<Vec<_>>();
    candidates.retain(|candidate| {
        visible_declarations.iter().any(|declaration| {
            candidate == declaration
                || (candidate.is_callable()
                    && declaration.is_callable()
                    && cpp_callable_definitions_share_identity_evidence_with_visibility(
                        ctx.analyzer,
                        token,
                        &graph,
                        ctx.visibility,
                        declaration,
                        candidate,
                    ))
        })
    });
    if cpp_receiver_is_proven_lvalue(receiver, ctx.source) {
        candidates.retain(|candidate| {
            candidate.signature().and_then(cpp_signature_ref_qualifier)
                != Some(CppRefQualifier::Rvalue)
        });
    }
    if candidates.is_empty() {
        if let Some(owner_name) = external_owner_name
            && let Some(cpp) = resolve_analyzer::<CppAnalyzer>(ctx.analyzer)
            && matches!(
                crate::analyzer::cpp::external::external_member_resolution(
                cpp,
                ctx.analyzer.semantic_model_overlay_read().published().as_deref(),
                ctx.file,
                &owner_name,
                member,
                ),
                crate::analyzer::cpp::external::CppExternalMemberResolution::Indexed
                    | crate::analyzer::cpp::external::CppExternalMemberResolution::DeclaredUnindexed
            )
        {
            // gated upstream: the structured receiver type and exact activated
            // owner/member fact prove that this route leaves the workspace.
            brokk_bifrost_analysis::analyzer::usages::get_definition::trace::record_named_boundary(
                member.to_owned(),
            );
            return boundary_unchecked(
                format!("C++ member `{owner_name}::{member}` routes through an external header"),
                UnindexedClaim::external_boundary(
                    format!("{owner_name}::{member}"),
                    ClaimSubjectRole::Member,
                ),
            );
        }
        if receiver_resolved {
            return no_definition(
                "no_indexed_definition",
                format!("C++ member `{member}` is not indexed for the resolved receiver"),
            );
        }
        no_definition(
            "unsupported_cpp_receiver",
            format!("receiver for C++ member `{member}` is not resolved"),
        )
    } else {
        if arity.is_some() {
            cpp_callable_candidates_outcome(candidates)
        } else {
            cpp_guarded_field_candidates_outcome(
                ctx.analyzer,
                token,
                ctx.visibility,
                ctx.file,
                name_node,
                candidates,
            )
        }
    }
}

/// A compatible conditional member is useful navigation evidence, but it is
/// not a proven definition until the reference context implies its guards.
fn cpp_guarded_field_candidates_outcome(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    reference: Node<'_>,
    candidates: Vec<CodeUnit>,
) -> DefinitionLookupOutcome {
    let dispatch = CppDispatch::new(analyzer, token);
    let graph = dispatch.source();
    let uncertain = candidates.iter().any(|candidate| {
        candidate.is_field()
            && candidate.source() == file
            && type_owner_of(&graph, candidate).is_some()
            && !visibility
                .declaration_guards_implied_at_reference(&graph, file, candidate, reference)
    });
    let mut outcome = candidates_outcome(candidates);
    if uncertain {
        outcome.status = DefinitionLookupStatus::Incomplete;
        outcome.diagnostics.push(DefinitionLookupDiagnostic {
            claim: None,
            kind: "missing_compile_context".to_string(),
            message: "the field's preprocessor guards are not established at this reference"
                .to_string(),
        });
    }
    outcome
}

/// Whether the receiver expression is structurally guaranteed to be an
/// lvalue. An rvalue-ref-qualified member is not viable for these receivers;
/// expressions whose value category depends on a declaration stay unknown.
fn cpp_receiver_is_proven_lvalue(receiver: Node<'_>, source: &str) -> bool {
    match receiver.kind() {
        "identifier" | "this" => true,
        "field_expression" => {
            cpp_field_expression_uses_arrow(receiver, source)
                || receiver
                    .child_by_field_name("argument")
                    .or_else(|| receiver.named_child(0))
                    .is_some_and(|inner| cpp_receiver_is_proven_lvalue(inner, source))
        }
        "parenthesized_expression" => receiver
            .child_by_field_name("expression")
            .or_else(|| receiver.named_child(0))
            .is_some_and(|inner| cpp_receiver_is_proven_lvalue(inner, source)),
        "pointer_expression" => receiver
            .child_by_field_name("operator")
            .is_some_and(|operator| cpp_node_text(operator, source) == "*"),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_visible_name_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    support: &dyn BoundedDefinitionLookup,
    raw_name: &str,
    kind: Option<CppTargetKind>,
    lexical_namespace: Option<&str>,
) -> Vec<CodeUnit> {
    let normalized = raw_name.trim().trim_start_matches("::");
    let namespace_relative = lexical_namespace
        .filter(|namespace| !namespace.is_empty() && normalized.contains("::"))
        .map(|namespace| format!("{namespace}::{normalized}"));

    let mut candidates: Vec<CodeUnit> = if normalized.contains("::") {
        let mut fqns = Vec::new();
        for reference in [Some(normalized), namespace_relative.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(kind) = kind {
                fqns.extend(cpp_reference_fqn_candidates(reference, kind));
            } else {
                for candidate_kind in [
                    CppTargetKind::Type,
                    CppTargetKind::Constructor,
                    CppTargetKind::FreeFunction,
                    CppTargetKind::Method,
                    CppTargetKind::GlobalField,
                    CppTargetKind::MemberField,
                ] {
                    fqns.extend(cpp_reference_fqn_candidates(reference, candidate_kind));
                }
            }
        }
        fqns.sort();
        fqns.dedup();
        support
            .fqn_candidates(fqns)
            .into_iter()
            .filter(|unit| visibility.is_physically_visible(file, unit))
            .filter(|unit| {
                let cpp_name = cpp_name_for(unit);
                cpp_name == normalized
                    || namespace_relative
                        .as_deref()
                        .is_some_and(|relative| cpp_name == relative)
            })
            .collect()
    } else {
        visibility
            .visible_identifier_candidates(file, normalized)
            .filter(|unit| unit.identifier() == normalized)
            .cloned()
            .collect()
    };

    if let Some(kind) = kind {
        candidates.retain(|unit| cpp_unit_matches_kind(analyzer, support, unit, kind));
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let graph = dispatch.source();
    candidates = candidates
        .into_iter()
        .flat_map(|unit| {
            let mut indexed = support.fqn(&unit.fq_name());
            indexed.retain(|candidate| {
                cpp_callable_definitions_share_identity_evidence_with_visibility(
                    analyzer, token, &graph, visibility, &unit, candidate,
                )
            });
            if indexed.is_empty() {
                vec![unit]
            } else {
                indexed
            }
        })
        .collect();
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

/// Whether every candidate names the same logical C++ entity.
///
/// A declaration and its out-of-line body share `(kind, fq_name, signature)`;
/// they are one member, not an overload set. Unproven call arity must only
/// preserve an ambiguity that already exists and never manufacture one out of
/// a lone member declaration (#1826) - the same rule the free-function branch
/// gets from `resolve_callable_candidates` (#1811). A genuine overload set
/// differs in signature, including by a trailing cv- or ref-qualifier, so it
/// stays ambiguous.
///
/// The signature string embeds each parameter type exactly as it was spelled,
/// so a declaration inside `namespace zmq { class dist_t { ... } }` reading
/// `send_to_matching(msg_t *)` and its file-scope body reading `zmq::msg_t *`
/// carry different strings for what C++ ([dcl.fct]) reads as one declaration.
/// Resolved parameter-spelling agreement therefore counts too:
/// `same_logical_callable` answers the string question first and resolves the
/// written parameter names only when the strings differ (#2010).
fn cpp_candidates_are_one_logical_symbol(
    analyzer: &CppGraphSource<'_>,
    visibility: &CppVisibilityIndex,
    candidates: &[CodeUnit],
) -> bool {
    candidates.split_first().is_some_and(|(first, rest)| {
        rest.iter()
            .all(|other| visibility.same_logical_callable(analyzer, first, other))
    })
}

/// Cross-file C/C++ callable bodies selected from include evidence are useful
/// targets, but their link-unit identity remains unproven without build graph
/// metadata. Preserve the candidates while making that uncertainty explicit.
fn cpp_callable_candidates_outcome(candidates: Vec<CodeUnit>) -> DefinitionLookupOutcome {
    let mut callable_sources = HashSet::default();
    for candidate in &candidates {
        if candidate.is_callable() {
            callable_sources.insert(candidate.source().clone());
        }
    }
    let link_unit_unproven = callable_sources.len() > 1;
    let mut outcome = candidates_outcome(candidates);
    if link_unit_unproven {
        outcome.diagnostics.push(DefinitionLookupDiagnostic {
                claim: None,
            kind: CPP_UNPROVEN_LINK_UNIT_DIAGNOSTIC.to_string(),
            message: "the include graph relates this C/C++ declaration and body, but no build graph proves one link unit"
                .to_string(),
        });
    }
    outcome
}

fn cpp_unit_matches_kind(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    unit: &CodeUnit,
    kind: CppTargetKind,
) -> bool {
    match kind {
        CppTargetKind::FreeFunction => unit.is_function() && !cpp_parent_is_class(support, unit),
        CppTargetKind::Type => unit.is_class() || cpp_unit_is_type_alias(analyzer, unit),
        CppTargetKind::GlobalField => {
            unit.is_field() && cpp_is_unqualified_field(analyzer, support, unit)
        }
        CppTargetKind::MemberField => unit.is_field(),
        CppTargetKind::Constructor | CppTargetKind::Method => true,
        CppTargetKind::Macro => unit.is_macro(),
    }
}

fn cpp_is_non_reference_type_declaration_site(mut node: Node<'_>) -> bool {
    loop {
        if cpp_is_non_reference_declaration_name(node) {
            return true;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        if matches!(
            parent.kind(),
            "template_type" | "qualified_identifier" | "scoped_type_identifier"
        ) && parent
            .child_by_field_name("name")
            .is_some_and(|name| cpp_same_node(name, node))
        {
            node = parent;
            continue;
        }
        return parent
            .child_by_field_name("name")
            .is_some_and(|name| cpp_same_node(name, node))
            && matches!(
                parent.kind(),
                "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
            )
            && cpp_tag_specifier_declares_name(parent);
    }
}

fn cpp_is_non_reference_declaration_name(node: Node<'_>) -> bool {
    if cpp_is_out_of_line_destructor_type_name(node) {
        return false;
    }
    cpp_is_declaration_name(node)
        || cpp_is_recovered_template_forward_declaration_name(node)
        || cpp_is_terminal_declarator_name(node)
        || cpp_is_range_for_binding_name(node)
}

fn cpp_is_recovered_template_forward_declaration_name(node: Node<'_>) -> bool {
    let Some(specifier) = node.parent() else {
        return false;
    };
    if !matches!(
        specifier.kind(),
        "class_specifier" | "struct_specifier" | "union_specifier"
    ) || specifier.child_by_field_name("name") != Some(node)
        || specifier.child_by_field_name("body").is_some()
    {
        return false;
    }
    cpp_tag_specifier_ancestors_before_type_reference_context(specifier)
        .find(|ancestor| {
            matches!(
                ancestor.kind(),
                "template_declaration" | "declaration" | "field_declaration" | "translation_unit"
            )
        })
        .is_some_and(|ancestor| ancestor.kind() == "template_declaration")
}

fn cpp_is_out_of_line_destructor_type_name(node: Node<'_>) -> bool {
    let destructor = if node.kind() == "destructor_name" {
        node
    } else {
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.kind() != "destructor_name" {
            return false;
        }
        parent
    };
    destructor.parent().is_some_and(|qualified| {
        qualified.kind() == "qualified_identifier"
            && qualified.child_by_field_name("name") == Some(destructor)
            && qualified.child_by_field_name("scope").is_some()
    })
}

fn cpp_is_terminal_declarator_name(node: Node<'_>) -> bool {
    if !matches!(
        node.kind(),
        "identifier" | "field_identifier" | "qualified_identifier"
    ) {
        return false;
    }
    let mut current = Some(node);
    while let Some(candidate) = current {
        let Some(parent) = candidate.parent() else {
            break;
        };
        if matches!(
            parent.kind(),
            "init_declarator"
                | "function_declarator"
                | "pointer_declarator"
                | "array_declarator"
                | "attributed_declarator"
                | "reference_declarator"
                | "parenthesized_declarator"
                | "parameter_declaration"
                | "optional_parameter_declaration"
                | "declaration"
                | "field_declaration"
                | "function_definition"
                | "type_definition"
                | "alias_declaration"
        ) && cpp_declares_terminal_name(parent, node)
        {
            return true;
        }
        if matches!(
            parent.kind(),
            "parameter_declaration"
                | "optional_parameter_declaration"
                | "declaration"
                | "field_declaration"
                | "function_definition"
                | "type_definition"
                | "alias_declaration"
                | "translation_unit"
        ) {
            return false;
        }
        current = Some(parent);
    }
    false
}

fn cpp_declares_terminal_name(container: Node<'_>, target: Node<'_>) -> bool {
    let target = cpp_terminal_declarator_name_target(target);
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        let Some(declarator) = cpp_declaration_declarator(container, child) else {
            continue;
        };
        if cpp_declarator_name_node(declarator).is_some_and(|name| cpp_same_node(name, target)) {
            return true;
        }
    }
    container
        .child_by_field_name("name")
        .and_then(cpp_declarator_name_node)
        .is_some_and(|name| cpp_same_node(name, target))
}

fn cpp_terminal_declarator_name_target(node: Node<'_>) -> Node<'_> {
    if node.kind() == "qualified_identifier" {
        node.child_by_field_name("name").unwrap_or(node)
    } else {
        node
    }
}

fn cpp_is_non_reference_preprocessor_token(node: Node<'_>) -> bool {
    cpp_is_non_reference_preprocessor_body_token(node)
        || cpp_is_non_reference_preprocessor_recovery_tail_token(node)
}

fn cpp_is_non_reference_preprocessor_body_token(node: Node<'_>) -> bool {
    let mut current = Some(node);
    while let Some(candidate) = current {
        let Some(parent) = candidate.parent() else {
            break;
        };
        if matches!(parent.kind(), "preproc_def" | "preproc_function_def") {
            return parent.child_by_field_name("value").is_some_and(|value| {
                value.start_byte() <= node.start_byte() && node.end_byte() <= value.end_byte()
            });
        }
        if matches!(
            parent.kind(),
            "translation_unit" | "function_definition" | "compound_statement"
        ) {
            return false;
        }
        current = Some(parent);
    }
    false
}

fn cpp_is_non_reference_preprocessor_recovery_tail_token(node: Node<'_>) -> bool {
    let Some(top_level) = cpp_translation_unit_child(node) else {
        return false;
    };
    if top_level.kind() != "ERROR" && !cpp_has_recovery_ancestor_before_translation_unit(node) {
        return false;
    }
    if !cpp_is_recovered_preprocessor_tail_segment(top_level) {
        return false;
    }
    let mut current = Some(top_level);
    while let Some(sibling) = current {
        if sibling.kind() == "preproc_function_def" {
            return sibling.child_by_field_name("value").is_some();
        }
        if !cpp_is_recovered_preprocessor_tail_segment(sibling) {
            return false;
        }
        current = sibling.prev_named_sibling();
    }
    false
}

/// Whether `node` sits inside recovered syntax below its top-level segment:
/// an `ERROR`, or the `macro_modifier` / `macro_modifier_declarator` wrapper the
/// macro-declaration grammar admits only where the parse would otherwise fail.
/// Grammar 0.24.4 reads the CIRCL `MULXQ 24+a, R14, R15 \` tail as a clean
/// `macro_modifier` chain inside a `declaration` with a missing `;`, so the
/// registers no longer have an `ERROR` ancestor (#1186).
fn cpp_has_recovery_ancestor_before_translation_unit(mut node: Node<'_>) -> bool {
    loop {
        let Some(parent) = node.parent() else {
            return false;
        };
        match parent.kind() {
            "translation_unit" => return false,
            "ERROR" | "macro_modifier" | "macro_modifier_declarator" => return true,
            _ => node = parent,
        }
    }
}

fn cpp_is_recovered_preprocessor_tail_segment(node: Node<'_>) -> bool {
    if node.kind() == "ERROR" {
        return true;
    }
    matches!(
        node.kind(),
        "declaration" | "field_declaration" | "expression_statement"
    ) && node.has_error()
}

fn cpp_translation_unit_child(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        let parent = node.parent()?;
        if parent.kind() == "translation_unit" {
            return Some(node);
        }
        node = parent;
    }
}

fn cpp_parent_is_class(support: &dyn BoundedDefinitionLookup, unit: &CodeUnit) -> bool {
    // The unit's owner is a pure segment pop on its own structured `fq()`
    // (`default_parent_fq_name`, shared with `CodeUnitIndex::parent_of`), not a
    // re-guess of where the legacy fqn string's last `.` falls.
    let Some(parent_fqn) =
        brokk_bifrost_core::analyzer::code_unit_index::default_parent_fq_name(unit)
    else {
        return false;
    };
    support
        .fqn(&parent_fqn)
        .into_iter()
        .any(|parent| parent.is_class())
}

fn cpp_is_unqualified_field(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    unit: &CodeUnit,
) -> bool {
    if !unit.short_name().contains('.') {
        return true;
    }
    // Same structured owner pop as `cpp_parent_is_class` above.
    let Some(parent_fqn) =
        brokk_bifrost_core::analyzer::code_unit_index::default_parent_fq_name(unit)
    else {
        return false;
    };
    support.fqn(&parent_fqn).into_iter().any(|parent| {
        cpp_canonical_declaration_properties(analyzer, &parent)
            .into_iter()
            .flatten()
            .any(|fact| fact.enum_kind == CppEnumOwnerKind::Unscoped)
    })
}

fn cpp_unit_is_type_alias(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> bool {
    brokk_bifrost_core::analyzer::capabilities::provider_declares_type_alias(
        analyzer.type_alias_provider(),
        unit,
    )
}

/// The per-candidate attribution the C++ member walk records while it runs,
/// built only when a trace is being recorded (#1477). The walk decides nothing
/// from it; it is an emission of facts the walk already holds: the class each
/// candidate was found on, the base-class depth of that class, and the
/// first-discovery derivation chain that reached it.
///
/// What this state deliberately does *not* hold is whether a member is static.
/// No C++ member seam in this file has that fact: the declaration store indexes
/// a static and a non-static member under the same `owner.member` form, and no
/// structured modifier reaches here. The scope-qualified spelling is not proof
/// either -- `&Owner::field` and `receiver->Base::method()` take the same form
/// for non-static members -- so no candidate here claims
/// [`brokk_bifrost_analysis::analyzer::structural::MemberDispatchTier::StaticOrCompanion`]. A direct member is attributed as
/// what the lookup proved: a member declared on the named owner itself.
#[derive(Default)]
struct CppMemberTrace {
    /// First-discovery derived class of each base the walk expanded, which
    /// makes the route reconstruction a bounded walk back to the receiver's own
    /// type.
    parents: HashMap<CodeUnit, CodeUnit>,
    /// Candidate declaration -> (class it was found on, base-class depth).
    found: HashMap<CodeUnit, (CodeUnit, usize)>,
}

impl CppMemberTrace {
    fn record_found(&mut self, candidates: &[CodeUnit], found_on: &CodeUnit, depth: usize) {
        brokk_bifrost_analysis::analyzer::usages::get_definition::record_member_trace_found(
            &mut self.found,
            candidates,
            || found_on.clone(),
            depth,
        );
    }

    /// The exact base-class route from the receiver's own type to the class
    /// `candidate` was found on, as first-discovery hops. Every hop is a C++
    /// base-class derivation, which is the one hierarchy edge the language has,
    /// so every hop is [`HierarchyRelation::Extends`].
    ///
    /// The walk is bounded by the recorded depth rather than by the presence of
    /// a parent link: a recovered translation unit can describe a cyclic
    /// derivation, and a trace must terminate on one.
    fn route(&self, candidate: &CodeUnit) -> Vec<trace::HierarchyHopRecord> {
        let Some((found_on, depth)) = self.found.get(candidate) else {
            return Vec::new();
        };
        let (route, _) = trace::hierarchy_route_from_predecessors(
            found_on,
            *depth,
            |_, hops| hops >= *depth,
            |current| {
                self.parents
                    .get(current)
                    .cloned()
                    .map(|parent| (parent, HierarchyRelation::Extends))
            },
            |unit| Some(unit.clone()),
        )
        .expect("C++ hierarchy route nodes always have declaration identities");
        debug_assert_eq!(
            route.len(),
            *depth,
            "the first-discovery chain must be exactly the base-class depth"
        );
        route
    }

    fn enrichment(
        &self,
        candidate: &CodeUnit,
        applicability: ApplicabilityVerdict,
    ) -> Option<trace::MemberEnrichment> {
        let (found_on, depth) = self.found.get(candidate)?;
        Some(trace::member_enrichment(
            found_on.clone(),
            *depth,
            applicability,
            self.route(candidate),
        ))
    }

    fn precedence_tier(&self, candidate: &CodeUnit) -> Option<PrecedenceTier> {
        self.found.get(candidate).map(|(_, depth)| {
            brokk_bifrost_analysis::analyzer::usages::get_definition::member_precedence_tier(*depth)
        })
    }

    /// Record every candidate the walk computed and then discarded.
    fn record_rejected<'unit>(
        &self,
        dropped: impl Iterator<Item = &'unit CodeUnit>,
        reason: RejectionReason,
        applicability: ApplicabilityVerdict,
        callable: Option<&ApplicabilityOutcome>,
    ) {
        for loser in dropped {
            trace::record_rejected_unit(
                loser,
                self.precedence_tier(loser),
                reason,
                callable
                    .and_then(|outcome| {
                        outcome
                            .verdicts
                            .iter()
                            .find(|verdict| verdict.candidate == *loser)
                    })
                    .map(trace::CallableApplicabilityRecord::from),
                self.enrichment(loser, applicability),
            );
        }
    }

    /// The two discards a call seam makes, recorded with the reason each one
    /// actually states, plus the staged attribution for the survivors.
    ///
    /// A member that is not callable at all lost the declaration space, not the
    /// call shape, so its row must not defer to the callable axis; one that the
    /// call-shape filter refused is exactly the #1478 boundary.
    fn record_call_seam_selection(
        &self,
        visibility: &CppVisibilityIndex,
        winners: &[CodeUnit],
        considered: &[CodeUnit],
        non_callable: &[CodeUnit],
        arity: Option<usize>,
    ) {
        // A member that is not callable never reached the call-shape check, so
        // it carries no callable verdict: it lost the declaration space.
        self.record_rejected(
            non_callable.iter(),
            RejectionReason::WrongDeclarationSpace,
            ApplicabilityVerdict::Unknown,
            None,
        );
        let applicability =
            cpp_candidate_applicability_in_visibility(considered, arity, visibility);
        self.record_rejected(
            considered.iter().filter(|unit| !winners.contains(unit)),
            RejectionReason::CallableApplicabilityDeferred,
            ApplicabilityVerdict::Inapplicable,
            Some(&applicability),
        );
        self.stage_winners(visibility, winners, arity);
    }

    /// Stage attribution for `winners` on the outcome the caller is about to
    /// construct. The applicability verdict is per candidate and states exactly
    /// what the arity check proved about it, so an overload whose parameter
    /// list the analyzer never recorded stays `unknown` rather than being
    /// promoted to `applicable` by surviving a filter that never refused it.
    fn stage_winners(
        &self,
        visibility: &CppVisibilityIndex,
        winners: &[CodeUnit],
        arity: Option<usize>,
    ) {
        trace::stage_winner_tier(
            winners,
            winners.iter().filter_map(|unit| self.precedence_tier(unit)),
        );
        // One computation for the member axis and the callable axis both: the
        // verdict staged here is the one the arity filter itself produced.
        let applicability = cpp_candidate_applicability_in_visibility(winners, arity, visibility);
        trace::stage_applicability_context(winners, &applicability, |unit, verdict| {
            self.enrichment(unit, verdict)
        });
    }
}

/// The one C++ call-shape applicability check (#1478 M3): the candidates the
/// resolver's arity filter admits and the typed verdict for every candidate it
/// considered.
///
/// Before this factoring the same question was asked twice -- inline in each
/// arity filter as `is_function() && arity.is_none_or(accepts)`, and again in a
/// separate verdict function the trace called per winner. One function now
/// answers it, so a row can never state a verdict the filter did not act on.
///
/// Two refusals are distinct and stay distinct. A member that cannot be an
/// invocation target lost the declaration space, not the call shape. A
/// function whose parameter list the analyzer never recorded is undecidable.
/// A field call is also undecidable because its declared value type owns the
/// call operator or function-pointer signature. Both stay reachable and report
/// `unknown` rather than claiming a check the resolver did not make.
fn cpp_candidate_applicability_in_visibility(
    candidates: &[CodeUnit],
    arity: Option<usize>,
    visibility: &CppVisibilityIndex,
) -> ApplicabilityOutcome {
    cpp_candidate_applicability_with_arity(candidates, arity, |unit| {
        visibility.callable_arity(unit)
    })
}

fn cpp_candidate_applicability_with_arity(
    candidates: &[CodeUnit],
    arity: Option<usize>,
    known_callable_arity: impl Fn(
        &CodeUnit,
    ) -> Option<brokk_bifrost_core::analyzer::model::CallableArity>,
) -> ApplicabilityOutcome {
    let Some(expected) = arity else {
        return ApplicabilityOutcome::undecidable(candidates);
    };
    ApplicabilityOutcome::from_verdicts(
        candidates
            .iter()
            .map(|unit| {
                if unit.is_field() {
                    return CandidateApplicability::unknown(unit.clone());
                }
                if !unit.is_function() {
                    return CandidateApplicability::inapplicable(
                        unit.clone(),
                        CallableRejectionReason::CallKindMismatch,
                    );
                }
                arity_verdict(unit, known_callable_arity(unit).as_slice().into(), expected)
            })
            .collect(),
    )
}

/// Add the direct written-type evidence to the C++ callable trace without
/// changing the resolver's conservative winner set. The argument filter may
/// retain every candidate when no exact overload is known; that is still a
/// useful typed result for a policy, while the navigation resolver remains
/// responsible for its existing best-effort binding.
fn cpp_candidate_applicability_with_args(
    analyzer: &dyn IAnalyzer,
    candidates: &[CodeUnit],
    arity: Option<usize>,
    arg_types: Option<&[Option<CppType>]>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) -> ApplicabilityOutcome {
    let arity_outcome = cpp_candidate_applicability_in_visibility(candidates, arity, visibility);
    let Some(arg_types) = arg_types else {
        return arity_outcome;
    };
    let shared_arg_types = arg_types
        .iter()
        .map(|arg| arg.as_ref().map(CppType::as_arg_type))
        .collect::<Vec<_>>();
    let parameter_types = |candidate: &CodeUnit| visibility.callable_parameter_types(candidate);
    let is_template = |candidate: &CodeUnit| {
        cpp_canonical_declaration_properties(analyzer, candidate)
            .is_some_and(|facts| facts.iter().any(|fact| fact.callable_is_template))
    };
    let resolve_type = |name: &str| cpp_resolve_type_unit(analyzer, visibility, file, name);
    let assignable = |arg_type: &CodeUnit, parameter_type: &CodeUnit| {
        cpp_type_assignable_to(analyzer, arg_type, parameter_type)
    };
    let verdicts = arity_outcome
        .verdicts
        .into_iter()
        .map(|verdict| {
            if verdict.verdict == ApplicabilityVerdict::Inapplicable {
                return verdict;
            }
            match cpp_candidate_argument_applicability(
                &verdict.candidate,
                &shared_arg_types,
                &parameter_types,
                &is_template,
                &resolve_type,
                &assignable,
            ) {
                CppArgumentApplicability::Applicable => {
                    CandidateApplicability::applicable(verdict.candidate)
                }
                CppArgumentApplicability::Inapplicable => CandidateApplicability::inapplicable(
                    verdict.candidate,
                    CallableRejectionReason::PrimitiveTypeMismatch,
                ),
                CppArgumentApplicability::Unknown => {
                    CandidateApplicability::unknown(verdict.candidate)
                }
            }
        })
        .collect();
    ApplicabilityOutcome::from_verdicts(verdicts)
}

/// Stage typed applicability for a bare workspace function call. Rejected
/// candidates are recorded here because the shared outcome constructor only
/// emits selected declarations; selected candidates receive the same pending
/// attribution through the normal trace seam.
fn cpp_record_bare_call_applicability(
    analyzer: &dyn IAnalyzer,
    considered: &[CodeUnit],
    winners: &[CodeUnit],
    arity: Option<usize>,
    arg_types: Option<&[Option<CppType>]>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) {
    let applicability = cpp_candidate_applicability_with_args(
        analyzer, considered, arity, arg_types, visibility, file,
    );
    for candidate in considered
        .iter()
        .filter(|candidate| !winners.contains(candidate))
    {
        let verdict = applicability
            .verdicts
            .iter()
            .find(|verdict| verdict.candidate == *candidate)
            .expect("every traced C++ call candidate has an applicability verdict");
        trace::record(
            trace::TraceCandidate::rejected(
                trace::TraceCandidateRef::Unit((*candidate).clone()),
                None,
                RejectionReason::CallableApplicabilityDeferred,
            )
            .with_callable(trace::CallableApplicabilityRecord {
                verdict: verdict.verdict,
                reason: verdict.reason,
            }),
        );
    }
    trace::stage_callable_context(
        winners
            .iter()
            .filter_map(|candidate| {
                applicability
                    .verdicts
                    .iter()
                    .find(|verdict| verdict.candidate == *candidate)
                    .map(|verdict| {
                        (
                            candidate.fq_name(),
                            trace::CallableApplicabilityRecord {
                                verdict: verdict.verdict,
                                reason: verdict.reason,
                            },
                        )
                    })
            })
            .collect(),
    );
}

/// The C++ member lookup itself: the receiver's own members first, and the
/// contiguous base-class walk only when the receiver declares none.
fn cpp_member_lookup(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: &[CodeUnit],
    member: &str,
    mut member_trace: Option<&mut CppMemberTrace>,
) -> Vec<CodeUnit> {
    let candidates = cpp_direct_member_candidates_traced(
        ctx.analyzer,
        token,
        ctx.visibility,
        owners,
        member,
        member_trace.as_deref_mut(),
        0,
    );
    if !candidates.is_empty() {
        return cpp_merge_using_introduced_members(
            ctx,
            token,
            owners,
            member,
            0,
            candidates,
            member_trace,
        );
    }
    let mut seen = HashSet::default();
    cpp_inherited_member_candidates(ctx, token, owners, member, &mut seen, member_trace)
}

/// Fold in the overloads a member `using <Base>::<member>;` declaration on
/// `owners` re-exposes.
///
/// C++ name hiding removes a base overload as soon as a derived class declares
/// the same name, and the walk models that by stopping at the first level that
/// declares it. A member using-declaration switches hiding off for the named
/// base, but nothing re-added what it un-hid, so a call that selected the base
/// signature reported `no_applicable_overload` even though the overload was
/// indexed, visible, and explicitly re-exposed by the source (#1835).
///
/// What the using-declaration re-exposes is bounded by [namespace.udecl]/14:
/// a member of the deriving class with the same name *and the same
/// parameter-type-list* hides the base member the using-declaration would
/// otherwise introduce. Merging without that exclusion turned a call that had
/// resolved to a derived `override` into an ambiguity between the override and
/// the very base declaration it overrides (#1843). Hiding is per deriving-class
/// relationship, so each worklist entry carries the deriving class's own
/// declarations of the name.
///
/// `depth` is the base-class depth `declared` was found at, so the trace can
/// keep reporting an exact route. The walk is an explicit worklist: a
/// using-declaration can name a base that re-exposes the member through a
/// using-declaration of its own, and a recovered hierarchy can be cyclic.
fn cpp_merge_using_introduced_members(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: &[CodeUnit],
    member: &str,
    depth: usize,
    mut declared: Vec<CodeUnit>,
    mut member_trace: Option<&mut CppMemberTrace>,
) -> Vec<CodeUnit> {
    let mut pending: Vec<(CodeUnit, CodeUnit, CppHidingSet, usize)> = Vec::new();
    for owner in owners {
        let bases = cpp_member_using_declaration_bases(ctx.analyzer, owner, member);
        if bases.is_empty() {
            continue;
        }
        let hiding = CppHidingSet::declared_by(ctx, owner, &declared);
        for base in bases {
            pending.push((base, owner.clone(), hiding.clone(), depth + 1));
        }
    }
    if pending.is_empty() {
        return declared;
    }
    let mut visited: HashSet<String> = owners.iter().map(CodeUnit::fq_name).collect();
    while let Some((base, deriving, hiding, base_depth)) = pending.pop() {
        if !visited.insert(base.fq_name()) {
            continue;
        }
        if let Some(state) = member_trace.as_deref_mut() {
            state.parents.entry(base.clone()).or_insert(deriving);
        }
        let introduced = cpp_direct_member_candidates_traced(
            ctx.analyzer,
            token,
            ctx.visibility,
            std::slice::from_ref(&base),
            member,
            member_trace.as_deref_mut(),
            base_depth,
        );
        let chained = cpp_member_using_declaration_bases(ctx.analyzer, &base, member);
        if !chained.is_empty() {
            // What `base` re-exposes in turn is hidden by `base`'s own
            // declarations as well as by everything nearer the call already
            // hides, so the chained set accumulates rather than replaces.
            let mut next_hiding = hiding.clone();
            next_hiding.extend(CppHidingSet::declared_by(ctx, &base, &introduced));
            for next in chained {
                pending.push((next, base.clone(), next_hiding.clone(), base_depth + 1));
            }
        }
        declared.extend(
            introduced
                .into_iter()
                .filter(|unit| !hiding.hides(ctx, unit)),
        );
    }
    sort_units(&mut declared);
    declared.dedup();
    declared
}

/// One declaration's parameter-type-list, in the terms [namespace.udecl]/14
/// measures a using-introduced base overload against.
///
/// The trailing cv-/ref-qualifiers travel with the types because the #1827
/// signature identity records them and they are part of what makes two member
/// declarations the same declaration: a `const` member does not hide a
/// non-`const` one of the same shape.
#[derive(Clone, PartialEq, Eq)]
enum CppParameterTypeList {
    Types {
        types: Vec<String>,
        trailing: String,
    },
    /// A parameter list spelled with a macro whose replacement the file's macro
    /// environment cannot pin down - log4cxx's
    /// `LOG4CXX_FORMAT_EVENT_FORMAL_PARAMETERS` under its ABI-version `#if` is
    /// the witness. Read as an ordinary type name it would compare unequal to
    /// every base overload and let all of them through, which is the failure
    /// #1843 reports; it is an unknown, and an unknown in the deriving class
    /// hides rather than defers.
    Opaque,
}

/// The parameter-type-lists one deriving class declares for the member.
#[derive(Clone)]
struct CppHidingSet(Vec<CppParameterTypeList>);

impl CppHidingSet {
    /// The lists `declarations` contributes for `owner` - the members of
    /// `owner` itself, which is the only class whose declarations hide what
    /// `owner`'s using-declaration introduces.
    fn declared_by(ctx: CppLookupCtx<'_, '_>, owner: &CodeUnit, declarations: &[CodeUnit]) -> Self {
        Self(
            declarations
                .iter()
                // The unit's owner is a segment pop on its structured `fq()`
                // (`default_parent_fq_name`), not a re-split of its rendered
                // fqn string.
                .filter(|unit| {
                    brokk_bifrost_core::analyzer::code_unit_index::default_parent_fq_name(unit)
                        == Some(owner.fq_name())
                })
                .filter_map(|unit| cpp_parameter_type_list(ctx, unit))
                .collect(),
        )
    }

    fn extend(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// Whether the deriving class declares `introduced`'s parameter-type-list,
    /// so [namespace.udecl]/14 keeps the base member out of the overload set.
    fn hides(&self, ctx: CppLookupCtx<'_, '_>, introduced: &CodeUnit) -> bool {
        if self.0.is_empty() {
            return false;
        }
        if self.0.contains(&CppParameterTypeList::Opaque) {
            return true;
        }
        cpp_parameter_type_list(ctx, introduced)
            .is_some_and(|introduced| self.0.contains(&introduced))
    }
}

/// A declaration's parameter-type-list, read from the signature identity the
/// index stores and with any object-like macro standing in for a type expanded
/// in that declaration's own macro environment.
fn cpp_parameter_type_list(
    ctx: CppLookupCtx<'_, '_>,
    unit: &CodeUnit,
) -> Option<CppParameterTypeList> {
    let types = ctx.visibility.callable_parameter_types(unit)?;
    let facts = cpp_canonical_declaration_properties(ctx.analyzer, unit)?;
    let first = facts.first()?;
    if !facts
        .iter()
        .all(|fact| fact.trailing_qualifiers == first.trailing_qualifiers)
    {
        return Some(CppParameterTypeList::Opaque);
    }
    let trailing = first.trailing_qualifiers.clone();
    if !types
        .iter()
        .any(|text| cpp_type_text_is_bare_identifier(text))
    {
        return Some(CppParameterTypeList::Types { types, trailing });
    }
    // Only a bare identifier can be an object-like macro rather than a type,
    // and only then is the macro environment worth building.
    let Some(range) = ctx.analyzer.ranges_of(unit).into_iter().next() else {
        return Some(CppParameterTypeList::Types { types, trailing });
    };
    let mut expanded = Vec::with_capacity(types.len());
    for text in types {
        if !cpp_type_text_is_bare_identifier(&text) {
            expanded.push(text);
            continue;
        }
        match ctx
            .visibility
            .object_macro_replacement_at(unit.source(), &text, range.start_byte)
        {
            Some(replacement) => {
                match brokk_bifrost_cpp::graph::resolver::cpp_macro_parameter_types(&replacement) {
                    Some(replacement_types) => expanded.extend(replacement_types),
                    None => return Some(CppParameterTypeList::Opaque),
                }
            }
            None if ctx
                .visibility
                .names_a_macro_at(unit.source(), &text, range.start_byte) =>
            {
                return Some(CppParameterTypeList::Opaque);
            }
            None => expanded.push(text),
        }
    }
    Some(CppParameterTypeList::Types {
        types: expanded,
        trailing,
    })
}

/// Whether a normalized parameter type is one unqualified identifier, which is
/// the only shape an object-like macro can wear.
fn cpp_type_text_is_bare_identifier(text: &str) -> bool {
    brokk_bifrost_core::text_utils::is_cpp_identifier(text)
}

/// The base classes a member `using <Base>::<member>;` declaration in `owner`'s
/// body names for `member`.
///
/// An in-class using-declaration is not indexed as a member of its class, so
/// the declaration node in `owner`'s own source is the only structural record
/// of it. That parse is the cheap gate: a class that declares no
/// `using <Base>::<member>;` never touches the hierarchy provider, whose
/// ancestor computation classifies every visible alias on first use.
fn cpp_member_using_declaration_bases(
    analyzer: &dyn IAnalyzer,
    owner: &CodeUnit,
    member: &str,
) -> Vec<CodeUnit> {
    let Some(facts) = cpp_canonical_declaration_properties(analyzer, owner) else {
        return Vec::new();
    };
    let scopes: Vec<_> = facts
        .iter()
        .flat_map(|fact| &fact.member_usings)
        .filter(|using| using.member == member)
        .map(|using| using.scope.join("::"))
        .collect();
    if scopes.is_empty() {
        return Vec::new();
    }
    let Some(hierarchy) = analyzer.type_hierarchy_provider() else {
        return Vec::new();
    };
    let ancestors = hierarchy.get_ancestors(owner).definite().to_vec();
    if ancestors.is_empty() {
        return Vec::new();
    }
    ancestors
        .into_iter()
        .filter(|ancestor| {
            let qualified = cpp_name_for(ancestor);
            scopes
                .iter()
                .any(|scope| cpp_qualified_name_has_scope_suffix(&qualified, scope))
        })
        .collect()
}

fn cpp_member_candidates(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: Vec<CodeUnit>,
    member: &str,
    arity: Option<usize>,
    arg_types: Option<&[Option<CppType>]>,
) -> Vec<CodeUnit> {
    let mut member_trace = trace::recording().then(CppMemberTrace::default);
    let found = cpp_member_lookup(ctx, token, &owners, member, member_trace.as_mut());
    // Cloned only under a trace: an untraced lookup must allocate nothing extra.
    let considered = member_trace.is_some().then(|| found.clone());
    let mut candidates = cpp_filter_candidates_by_call(
        found,
        arity,
        arg_types,
        ctx.analyzer,
        token,
        ctx.visibility,
        ctx.file,
    );
    sort_units(&mut candidates);
    candidates.dedup();
    if let Some(state) = member_trace.as_ref() {
        let considered = considered.expect("a recording walk always keeps its considered set");
        // The same check the filter above ran, so a loser's reason is the one
        // it actually lost on. A candidate the *argument-type* filter dropped
        // has no arity verdict to state, and is left unattributed rather than
        // given one the arity check never produced.
        let applicability =
            cpp_candidate_applicability_in_visibility(&considered, arity, ctx.visibility);
        state.record_rejected(
            considered.iter().filter(|unit| !candidates.contains(unit)),
            RejectionReason::CallableApplicabilityDeferred,
            ApplicabilityVerdict::Inapplicable,
            Some(&applicability),
        );
        state.stage_winners(ctx.visibility, &candidates, arity);
    }
    candidates
}

fn cpp_member_candidates_lazy<F>(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: Vec<CodeUnit>,
    member: &str,
    arity: Option<usize>,
    resolve_arg_types: F,
) -> Vec<CodeUnit>
where
    F: FnOnce() -> Option<Vec<Option<CppType>>>,
{
    cpp_member_candidates_lazy_with_filter(
        ctx,
        token,
        owners,
        member,
        arity,
        resolve_arg_types,
        move |found, resolve_arg_types| {
            cpp_filter_candidates_by_call_lazy(
                found,
                arity,
                resolve_arg_types,
                ctx.analyzer,
                token,
                ctx.visibility,
                ctx.file,
            )
        },
    )
    .0
}

fn cpp_member_candidates_lazy_with_filter<F, Filter>(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: Vec<CodeUnit>,
    member: &str,
    arity: Option<usize>,
    resolve_arg_types: F,
    filter_candidates: Filter,
) -> (Vec<CodeUnit>, bool)
where
    F: FnOnce() -> Option<Vec<Option<CppType>>>,
    Filter: FnOnce(Vec<CodeUnit>, F) -> Vec<CodeUnit>,
{
    let mut member_trace = trace::recording().then(CppMemberTrace::default);
    let mut found = cpp_member_lookup(ctx, token, &owners, member, member_trace.as_mut());
    let non_callable = member_trace.is_some().then(|| {
        found
            .iter()
            .filter(|unit| !unit.is_callable() && !unit.is_field())
            .cloned()
            .collect::<Vec<_>>()
    });
    let callable_values = found
        .iter()
        .filter(|unit| unit.is_field())
        .cloned()
        .collect::<Vec<_>>();
    found.retain(CodeUnit::is_callable);
    let considered = member_trace.is_some().then(|| {
        found
            .iter()
            .chain(&callable_values)
            .cloned()
            .collect::<Vec<_>>()
    });
    let had_callable = !found.is_empty() || !callable_values.is_empty();
    let mut candidates = filter_candidates(found, resolve_arg_types);
    candidates.extend(callable_values);
    sort_units(&mut candidates);
    candidates.dedup();
    if let Some(state) = member_trace.as_ref() {
        state.record_call_seam_selection(
            ctx.visibility,
            &candidates,
            &considered.expect("a recording walk always keeps its considered set"),
            &non_callable.expect("a recording walk always keeps its non-callable set"),
            arity,
        );
    }
    (candidates, had_callable)
}

fn cpp_member_candidates_lazy_with_presence<F>(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: Vec<CodeUnit>,
    member: &str,
    arity: Option<usize>,
    resolve_arg_types: F,
) -> (Vec<CodeUnit>, bool)
where
    F: FnOnce() -> Option<Vec<Option<CppType>>>,
{
    cpp_member_candidates_lazy_with_filter(
        ctx,
        token,
        owners,
        member,
        arity,
        resolve_arg_types,
        move |found, resolve_arg_types| {
            cpp_filter_candidates_by_call_lazy_strict(
                found,
                arity,
                resolve_arg_types,
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
            )
        },
    )
}

fn cpp_filter_candidates_by_call_lazy_strict<F>(
    candidates: Vec<CodeUnit>,
    arity: Option<usize>,
    resolve_arg_types: F,
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) -> Vec<CodeUnit>
where
    F: FnOnce() -> Option<Vec<Option<CppType>>>,
{
    let arity_filtered = cpp_filter_candidates_by_arity_strict(candidates, arity, visibility);
    cpp_filter_candidates_after_arity(
        arity_filtered,
        resolve_arg_types,
        analyzer,
        visibility,
        file,
    )
}

fn cpp_filter_candidates_after_arity<F>(
    candidates: Vec<CodeUnit>,
    resolve_arg_types: F,
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) -> Vec<CodeUnit>
where
    F: FnOnce() -> Option<Vec<Option<CppType>>>,
{
    if candidates.len() <= 1 {
        return candidates;
    }
    let Some(arg_types) = resolve_arg_types() else {
        return candidates;
    };
    cpp_filter_candidates_by_call_arg_types(candidates, &arg_types, analyzer, visibility, file)
}

fn cpp_direct_member_candidates(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
    owners: &[CodeUnit],
    member: &str,
) -> Vec<CodeUnit> {
    cpp_direct_member_candidates_traced(analyzer, token, visibility, owners, member, None, 0)
}

/// The same lookup, telling the trace which owner each candidate came from.
/// The owner is a fact only this loop holds: the merged result no longer says
/// which of `owners` answered, which is why the attribution is recorded here
/// rather than reconstructed by the caller.
fn cpp_direct_member_candidates_traced(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
    owners: &[CodeUnit],
    member: &str,
    mut member_trace: Option<&mut CppMemberTrace>,
    depth: usize,
) -> Vec<CodeUnit> {
    let mut candidates = Vec::new();
    let dispatch = CppDispatch::new(analyzer, token);
    let graph = dispatch.source();
    let related = |left: &ProjectFile, right: &ProjectFile| {
        cpp_header_body_files_are_related(analyzer, token, left, right)
    };
    for owner in owners {
        let found: Vec<CodeUnit> =
            crate::analyzer::usages::cpp_graph::relational_structural_members(
                analyzer,
                owner.fq(),
                member,
            )
            .into_iter()
            .filter(|candidate| {
                if candidate.source() == owner.source() {
                    return true;
                }
                matches!(
                    visibility.callable_linkage(candidate),
                    Some(brokk_bifrost_core::analyzer::model::CallableLinkage::External)
                ) && (related(owner.source(), candidate.source())
                    || visibility.class_definition_bridges_to_file(
                        &graph,
                        owner,
                        candidate.source(),
                        &related,
                    ))
            })
            .collect();
        if let Some(state) = member_trace.as_deref_mut() {
            state.record_found(&found, owner, depth);
        }
        candidates.extend(found);
    }
    sort_units(&mut candidates);
    candidates.dedup();
    candidates
}

/// The base-class walk, one derivation level at a time, stopping at the first
/// level that declares the member -- C++ name lookup hides a base declaration
/// behind a nearer one, so a deeper member is never computed once a nearer
/// level answered.
///
/// The walk is an explicit level loop rather than a recursion: a deep or
/// recovered derivation chain must not consume Rust stack.
fn cpp_inherited_member_candidates(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    owners: &[CodeUnit],
    member: &str,
    seen: &mut HashSet<String>,
    mut member_trace: Option<&mut CppMemberTrace>,
) -> Vec<CodeUnit> {
    let mut level = owners.to_vec();
    let mut depth = 0usize;
    loop {
        let mut bases = Vec::new();
        for owner in &level {
            for base in cpp_direct_base_types(ctx.analyzer, owner) {
                // A hierarchy edge can retain the first visible declaration
                // spelling of a base. If that spelling is a forward
                // declaration, it has no members even when a complete class
                // spelling is physically visible from the reference file.
                // Select the longest visible spelling of the same canonical
                // type before asking it for members (#837).
                let mut spellings = ctx
                    .support
                    .fqn(&base.fq_name())
                    .into_iter()
                    .filter(CodeUnit::is_class)
                    .filter(|candidate| {
                        candidate == &base
                            || ctx.visibility.is_physically_visible(ctx.file, candidate)
                    })
                    .collect::<Vec<_>>();
                if !spellings.contains(&base) {
                    spellings.push(base.clone());
                }
                let base = cpp_choose_canonical_type(ctx.analyzer, spellings).unwrap_or(base);
                if seen.insert(base.fq_name()) {
                    if let Some(state) = member_trace.as_deref_mut() {
                        state
                            .parents
                            .entry(base.clone())
                            .or_insert_with(|| owner.clone());
                    }
                    bases.push(base);
                }
            }
        }
        if bases.is_empty() {
            return Vec::new();
        }
        depth += 1;
        let direct = cpp_direct_member_candidates_traced(
            ctx.analyzer,
            token,
            ctx.visibility,
            &bases,
            member,
            member_trace.as_deref_mut(),
            depth,
        );
        if !direct.is_empty() {
            return cpp_merge_using_introduced_members(
                ctx,
                token,
                &bases,
                member,
                depth,
                direct,
                member_trace,
            );
        }
        level = bases;
    }
}

fn cpp_filter_candidates_by_call(
    candidates: Vec<CodeUnit>,
    arity: Option<usize>,
    arg_types: Option<&[Option<CppType>]>,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) -> Vec<CodeUnit> {
    let arity_filtered =
        cpp_filter_candidates_by_arity(candidates, arity, analyzer, token, visibility);
    let Some(arg_types) = arg_types else {
        return arity_filtered;
    };
    cpp_filter_candidates_by_call_arg_types(arity_filtered, arg_types, analyzer, visibility, file)
}

fn cpp_filter_candidates_by_call_lazy<F>(
    candidates: Vec<CodeUnit>,
    arity: Option<usize>,
    resolve_arg_types: F,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) -> Vec<CodeUnit>
where
    F: FnOnce() -> Option<Vec<Option<CppType>>>,
{
    let arity_filtered =
        cpp_filter_candidates_by_arity(candidates, arity, analyzer, token, visibility);
    cpp_filter_candidates_after_arity(
        arity_filtered,
        resolve_arg_types,
        analyzer,
        visibility,
        file,
    )
}

/// Keep qualified-call lookup open when every free-function candidate has a known,
/// non-matching arity. The caller can then resolve the structured owner/member
/// path instead of returning a non-applicable candidate from the conservative
/// arity filter.
fn qualified_call_has_applicable_arity(
    candidates: &[CodeUnit],
    arity: Option<usize>,
    visibility: &CppVisibilityIndex,
) -> bool {
    let Some(expected) = arity else {
        return true;
    };
    candidates.iter().any(|candidate| {
        visibility
            .callable_arity(candidate)
            .is_none_or(|known| known.accepts(expected))
    })
}

fn cpp_filter_candidates_by_call_arg_types(
    candidates: Vec<CodeUnit>,
    arg_types: &[Option<CppType>],
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
) -> Vec<CodeUnit> {
    let shared_arg_types: Vec<_> = arg_types
        .iter()
        .map(|arg| arg.as_ref().map(CppType::as_arg_type))
        .collect();
    cpp_filter_candidates_by_args_with_parameter_types(
        candidates,
        &shared_arg_types,
        &|candidate| visibility.callable_parameter_types(candidate),
        &|candidate| {
            cpp_canonical_declaration_properties(analyzer, candidate)
                .is_some_and(|facts| facts.iter().any(|fact| fact.callable_is_template))
        },
        &|name| cpp_resolve_type_unit(analyzer, visibility, file, name),
        &|arg_type, param_type| cpp_type_assignable_to(analyzer, arg_type, param_type),
    )
}

fn cpp_filter_candidates_by_arity(
    candidates: Vec<CodeUnit>,
    arity: Option<usize>,
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    visibility: &CppVisibilityIndex,
) -> Vec<CodeUnit> {
    let Some(expected) = arity else {
        return candidates;
    };
    let filtered =
        cpp_candidate_applicability_in_visibility(&candidates, arity, visibility).winners;
    if filtered.is_empty() {
        candidates
    } else {
        let scope = AnalyzerQueryScope::new(analyzer);
        let dispatch = CppDispatch::new(analyzer, scope.token());
        let graph = dispatch.source();
        candidates
            .into_iter()
            .filter(|candidate| {
                filtered.contains(candidate)
                    || filtered.iter().any(|declaration| {
                        cpp_callable_overload_identity_matches(
                            analyzer,
                            token,
                            &graph,
                            visibility,
                            declaration,
                            candidate,
                        ) && visibility
                            .callable_arity(candidate)
                            .is_none_or(|candidate_arity| candidate_arity.accepts(expected))
                    })
            })
            .collect()
    }
}

/// Whether one arity winner and one candidate are the same overload seen twice.
///
/// The parameter-type spellings are compared on top of the cross-file identity
/// evidence, and both readings have to agree with #2010: a declaration and its
/// out-of-line body that spell one parameter type two ways pass the evidence
/// check through the resolved comparison, and a plain string comparison of the
/// spellings would then re-split the pair the evidence just unified. So the
/// spelling comparison defers to the same relation, which answers string
/// equality first.
fn cpp_callable_overload_identity_matches(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    graph: &CppGraphSource<'_>,
    visibility: &CppVisibilityIndex,
    left: &CodeUnit,
    right: &CodeUnit,
) -> bool {
    left.fq_name() == right.fq_name()
        && cpp_callable_definitions_share_identity_evidence_with_visibility(
            analyzer, token, graph, visibility, left, right,
        )
        && (visibility.callable_parameter_types(left) == visibility.callable_parameter_types(right)
            || visibility.same_logical_callable(graph, left, right))
}

fn cpp_filter_candidates_by_arity_strict(
    candidates: Vec<CodeUnit>,
    arity: Option<usize>,
    visibility: &CppVisibilityIndex,
) -> Vec<CodeUnit> {
    cpp_candidate_applicability_in_visibility(&candidates, arity, visibility).winners
}

/// Whether `arg_type` is `param_type` or derives from it.
///
/// The derivation walk is an explicit worklist rather than a recursion: a
/// chain can be long, and a recovered translation unit can describe a cyclic
/// derivation. `visited` closes the cycle and bounds the walk.
fn cpp_type_assignable_to(
    analyzer: &dyn IAnalyzer,
    arg_type: &CodeUnit,
    param_type: &CodeUnit,
) -> bool {
    let mut visited = HashSet::default();
    let mut pending = vec![arg_type.clone()];
    while let Some(current) = pending.pop() {
        if current.fq_name() == param_type.fq_name() {
            return true;
        }
        if !visited.insert(current.fq_name()) {
            continue;
        }
        pending.extend(cpp_direct_base_types(analyzer, &current));
    }
    false
}

/// The direct base classes of `unit`, read from the analyzer's supertype edges.
///
/// Those edges are built from the `base_class_clause` the C++ declaration walk
/// took off the AST, so they are correct for every class head shape, and they
/// already resolve a base spelled relative to an enclosing namespace by
/// searching the same namespace chain (issue #939).
///
/// The previous implementation recovered the base list by splitting the class's
/// *rendered signature* at its first `:`. A class template renders with a
/// `template <...>` prefix, so that colon belongs to the template head and the
/// base list came back empty: every inherited member of every class template
/// was unreachable, while the identical non-template class resolved (#1833).
fn cpp_direct_base_types(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Vec<CodeUnit> {
    analyzer
        .type_hierarchy_provider()
        .map(|hierarchy| hierarchy.get_direct_ancestors(unit).definite().to_vec())
        .unwrap_or_default()
}

/// A C++ value type paired with its pointer indirection depth: 0 for a value or
/// reference, 1 for `T*`, 2 for `T**`, and so on. References bind from values, so
/// they contribute depth 0; only `*` levels must agree between an argument and a
/// parameter for overload matching.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CppType {
    name: String,
    unit: Option<CodeUnit>,
    indirection: i32,
    pointee_const: bool,
    alias_unit: Option<CodeUnit>,
}

impl CppType {
    fn from_text(
        analyzer: &dyn IAnalyzer,
        visibility: &CppVisibilityIndex,
        file: &ProjectFile,
        type_text: &str,
        indirection: i32,
    ) -> Self {
        let name = normalize_cpp_type_name(type_text);
        Self {
            name: name.clone(),
            unit: cpp_resolve_type_unit(analyzer, visibility, file, &name),
            indirection,
            pointee_const: false,
            alias_unit: cpp_resolve_type_alias_unit(analyzer, visibility, file, &name),
        }
    }

    fn from_unit(unit: CodeUnit, indirection: i32) -> Self {
        Self {
            name: cpp_name_for(&unit),
            unit: Some(unit),
            indirection,
            pointee_const: false,
            alias_unit: None,
        }
    }

    fn as_arg_type(&self) -> CppArgType {
        CppArgType {
            name: self.name.clone(),
            unit: self.unit.clone(),
            indirection: self.indirection,
            pointee_const: self.pointee_const,
        }
    }
}

/// Pointer depth contributed by a declarator: one per `pointer_declarator`
/// wrapping the name, or per `abstract_pointer_declarator` in a nameless
/// `type_descriptor`. Reference declarators contribute nothing.
fn cpp_declarator_pointer_depth(declarator: Node<'_>) -> i32 {
    let mut depth = 0;
    let mut current = declarator;
    loop {
        if matches!(
            current.kind(),
            "pointer_declarator" | "abstract_pointer_declarator"
        ) {
            depth += 1;
        }
        match current.child_by_field_name("declarator") {
            Some(inner) => current = inner,
            None => return depth,
        }
    }
}

/// Indirection change of a `pointer_expression`: `&x` adds a pointer level, `*x`
/// removes one. `None` for any other unary operator sharing this node kind.
fn cpp_pointer_expression_delta(node: Node<'_>) -> Option<i32> {
    match node.child_by_field_name("operator")?.kind() {
        "&" => Some(1),
        "*" => Some(-1),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_call_argument_types(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    call: Node<'_>,
) -> Option<Vec<Option<CppType>>> {
    let args = call
        .child_by_field_name("arguments")
        .or_else(|| call.child_by_field_name("parameters"))
        .or_else(|| call.child_by_field_name("value"))?;
    Some(
        cpp_argument_children(args)
            .map(|arg| {
                cpp_expression_type(
                    analyzer, token, support, visibility, file, source, root, arg,
                )
            })
            .collect(),
    )
}

#[allow(clippy::too_many_arguments)]
fn cpp_expression_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
) -> Option<CppType> {
    match node.kind() {
        "number_literal" | "true" | "false" | "char_literal" | "string_literal"
        | "unary_expression" => cpp_literal_arg_type(node, source).map(|literal| CppType {
            unit: cpp_resolve_type_unit(analyzer, visibility, file, &literal.name),
            alias_unit: cpp_resolve_type_alias_unit(analyzer, visibility, file, &literal.name),
            name: literal.name,
            indirection: literal.indirection,
            pointee_const: literal.pointee_const,
        }),
        "identifier" => {
            let name = cpp_node_text(node, source);
            let ctx = CppLookupCtx {
                analyzer,
                support,
                file,
                visibility,
                source,
                root,
                class_ranges: None,
            };
            let bindings = cpp_bindings_before(ctx, token, root, node.start_byte(), node);
            cpp_identifier_value_type(ctx, token, node, name, &bindings)
        }
        "field_expression" => cpp_field_expression_type(
            analyzer, token, support, visibility, file, source, root, node,
        ),
        // `std::move(t)` and `std::forward<T>(t)` have the type of what they
        // forward, and knowing it is what lets the argument filter choose one
        // overload instead of keeping every candidate (#2552).
        "call_expression" if cpp_forwarding_call_argument(node, source).is_some() => {
            let forwarded = cpp_forwarding_call_argument(node, source)?;
            cpp_expression_type(
                analyzer, token, support, visibility, file, source, root, forwarded,
            )
        }
        "new_expression" | "call_expression" => cpp_infer_type_from_value(
            analyzer,
            token,
            support,
            visibility,
            file,
            source,
            Some(root),
            node,
            None,
        ),
        "parenthesized_expression" => node
            .child_by_field_name("argument")
            .or_else(|| node.named_child(0))
            .and_then(|inner| {
                cpp_expression_type(
                    analyzer, token, support, visibility, file, source, root, inner,
                )
            }),
        "pointer_expression" => {
            let delta = cpp_pointer_expression_delta(node)?;
            let inner = node
                .child_by_field_name("argument")
                .or_else(|| node.named_child(0))?;
            let mut inner_type = cpp_expression_type(
                analyzer, token, support, visibility, file, source, root, inner,
            )?;
            inner_type.indirection += delta;
            Some(inner_type)
        }
        // `(T*)p` has the type the cast spells, whatever `p` was (#2981).
        "cast_expression" => cpp_type_descriptor_type(
            analyzer,
            visibility,
            file,
            source,
            node.child_by_field_name("type")?,
        ),
        _ => None,
    }
}

/// The type a `type_descriptor` spells: its type specifier resolved through
/// the file's visibility, plus one pointer level per `abstract_pointer_declarator`
/// wrapping it. A C-style cast, `sizeof(T*)`, and `offsetof(T, m)` all carry
/// their type this way, so this is the one place that reads it.
fn cpp_type_descriptor_type(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    descriptor: Node<'_>,
) -> Option<CppType> {
    debug_assert_eq!(descriptor.kind(), "type_descriptor");
    let type_node = descriptor.child_by_field_name("type")?;
    let indirection = descriptor
        .child_by_field_name("declarator")
        .map_or(0, cpp_declarator_pointer_depth);
    Some(CppType::from_text(
        analyzer,
        visibility,
        file,
        cpp_node_text(type_node, source),
        indirection,
    ))
}

fn cpp_member_field_type_from_candidates(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    candidates: &[CodeUnit],
) -> Option<CppType> {
    cpp_unanimous_field_type(
        analyzer,
        visibility,
        file,
        candidates.iter().filter(|unit| unit.is_field()),
    )
}

#[allow(clippy::too_many_arguments)]
fn cpp_field_expression_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    field: Node<'_>,
) -> Option<CppType> {
    let member = field
        .child_by_field_name("field")
        .map(|field| cpp_node_text(field, source))?;
    let receiver = cpp_field_expression_receiver(field)?;
    let owners = cpp_field_receiver_type_units(
        analyzer, token, support, visibility, file, source, root, field, receiver,
    );
    if std::env::var_os("BIFROST_CPP_VISIBILITY_STATS").is_some() {
        eprintln!("BIFROST_CPP_FIELD_TYPE_STATS member={member} owners={owners:?}");
    }
    let candidates = cpp_member_candidates(
        CppLookupCtx {
            analyzer,
            support,
            file,
            visibility,
            source,
            root,
            class_ranges: None,
        },
        token,
        owners,
        member,
        None,
        None,
    );
    if std::env::var_os("BIFROST_CPP_VISIBILITY_STATS").is_some() {
        let candidate_types = candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.fq_name(),
                    candidate.signature().map(str::to_string),
                    cpp_field_declared_type(analyzer, visibility, file, candidate)
                        .map(|field_type| (field_type.name, field_type.unit)),
                )
            })
            .collect::<Vec<_>>();
        eprintln!(
            "BIFROST_CPP_FIELD_TYPE_STATS member={member} candidate_types={candidate_types:?}"
        );
    }
    cpp_member_field_type_from_candidates(analyzer, visibility, file, &candidates)
}

fn cpp_field_declared_type(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    field: &CodeUnit,
) -> Option<CppType> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let (name, unit, indirection) =
        cpp_field_declared_type_binding(&dispatch.source(), visibility, file, field)?;
    Some(CppType {
        alias_unit: cpp_resolve_type_alias_unit(analyzer, visibility, file, &name),
        name,
        unit,
        indirection,
        pointee_const: false,
    })
}

fn cpp_receiver_type_units(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    receiver: Node<'_>,
    unwrap_template_alias: bool,
    seeded_bindings: Option<&LocalInferenceEngine<CppType>>,
) -> Vec<CodeUnit> {
    match receiver.kind() {
        "identifier" => {
            let name = cpp_node_text(receiver, ctx.source);
            if let Some(bindings) = seeded_bindings {
                return cpp_identifier_receiver_type_units(
                    ctx,
                    token,
                    receiver,
                    name,
                    bindings,
                    unwrap_template_alias,
                );
            }
            let bindings =
                cpp_bindings_before(ctx, token, ctx.root, receiver.start_byte(), receiver);
            cpp_identifier_receiver_type_units(
                ctx,
                token,
                receiver,
                name,
                &bindings,
                unwrap_template_alias,
            )
        }
        "this" if is_c_source_file(ctx.file) => {
            let name = cpp_node_text(receiver, ctx.source);
            if let Some(bindings) = seeded_bindings {
                return cpp_identifier_receiver_type_units(
                    ctx,
                    token,
                    receiver,
                    name,
                    bindings,
                    unwrap_template_alias,
                );
            }
            let bindings =
                cpp_bindings_before(ctx, token, ctx.root, receiver.start_byte(), receiver);
            cpp_identifier_receiver_type_units(
                ctx,
                token,
                receiver,
                name,
                &bindings,
                unwrap_template_alias,
            )
        }
        "this" => cpp_enclosing_class(
            ctx.analyzer,
            ctx.support,
            ctx.visibility,
            ctx.file,
            ctx.source,
            ctx.root,
            receiver.start_byte(),
        )
        .into_iter()
        .collect(),
        "field_expression" => cpp_field_expression_type(
            ctx.analyzer,
            token,
            ctx.support,
            ctx.visibility,
            ctx.file,
            ctx.source,
            ctx.root,
            receiver,
        )
        .and_then(|cpp_type| cpp_type.unit)
        .into_iter()
        .collect(),
        // `Foo().member` / `(new Foo())->member` — a temporary-construction or
        // call receiver is typed by the constructed class or the call's return.
        // `((T*)p)->member` is typed by the cast, not by `p` (#2981).
        "call_expression" | "new_expression" | "cast_expression" => cpp_expression_type(
            ctx.analyzer,
            token,
            ctx.support,
            ctx.visibility,
            ctx.file,
            ctx.source,
            ctx.root,
            receiver,
        )
        .and_then(|cpp_type| cpp_type.unit)
        .into_iter()
        .collect(),
        // `ns::value.member`: a variable named by a qualified path carries its
        // declared type; a type path spelled as a receiver is the type itself.
        "qualified_identifier" => {
            match qualified_receiver_base(ctx.visibility, ctx.file, receiver, ctx.source) {
                QualifiedReceiverBase::Variable(fields) => {
                    cpp_unanimous_field_type(ctx.analyzer, ctx.visibility, ctx.file, fields.iter())
                        .and_then(|cpp_type| {
                            cpp_receiver_unit_for_access(
                                ctx,
                                token,
                                cpp_type,
                                unwrap_template_alias,
                            )
                        })
                        .into_iter()
                        .collect()
                }
                QualifiedReceiverBase::Type(unit) => unit.into_iter().collect(),
                QualifiedReceiverBase::Ambiguous => Vec::new(),
            }
        }
        // `items[i].member` reads the member off an element of `items`, whose
        // declared array or pointer type names the element type.
        "parenthesized_expression" | "pointer_expression" | "subscript_expression" => receiver
            .child_by_field_name("argument")
            .or_else(|| receiver.named_child(0))
            .map(|inner| {
                cpp_receiver_type_units(ctx, token, inner, unwrap_template_alias, seeded_bindings)
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// The one declared type the field declarations agree on.
///
/// A member name can reach several declarations: the redeclarations of one
/// variable, or a field declared on more than one base of the receiver's
/// class. The receiver is typed only when every declaration that resolves
/// names the same type; otherwise any type would be a guess, and the receiver
/// stays untyped (#2547).
fn cpp_unanimous_field_type<'a>(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    fields: impl Iterator<Item = &'a CodeUnit>,
) -> Option<CppType> {
    let mut agreed: Option<CppType> = None;
    for field in fields {
        let Some(cpp_type) = cpp_field_declared_type(analyzer, visibility, file, field) else {
            continue;
        };
        let Some(existing) = &agreed else {
            agreed = Some(cpp_type);
            continue;
        };
        let same = match (&existing.unit, &cpp_type.unit) {
            (Some(left), Some(right)) => same_visible_symbol(left, right),
            (None, None) => existing.name == cpp_type.name,
            _ => false,
        };
        if !same {
            return None;
        }
    }
    agreed
}

/// The type of a bare value name at `node`: the local or parameter binding when
/// one is in scope, otherwise the data member of that name on the class that
/// encloses `node`.
///
/// Unqualified lookup reaches a local before an enclosing class's data member,
/// so an active shadow ends the search instead of falling through to the field.
/// Both directions ask here -- the receiver of `m_params.size()` and the
/// argument of `Montgomery_Int(m_params, ...)` -- so a member field named as a
/// call argument carries the same declared type it carries as a receiver, and
/// the overload filter no longer sees an untyped argument and keeps every
/// candidate (#2894).
fn cpp_identifier_value_type(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    name: &str,
    bindings: &LocalInferenceEngine<CppType>,
) -> Option<CppType> {
    // A function-like macro can introduce a local declaration whose spelling
    // is visible at this receiver after substitution. Resolve that binding at
    // the receiver range first: the macro-local declaration shadows a caller
    // local with the same name, even when its type cannot be proven.
    if let Some(binding) = ctx.visibility.macro_local_binding_at(
        ctx.file,
        ctx.root,
        ctx.source,
        node.start_byte(),
        node.end_byte(),
    ) && binding.name == name
    {
        return cpp_macro_local_binding_type(ctx, token, node, binding);
    }
    if let Some(cpp_type) = first_precise(bindings, name) {
        return Some(cpp_type);
    }
    if bindings.is_shadowed(name) {
        return None;
    }
    if let Some(cpp_type) = cpp_enclosing_member_field_type(
        ctx.analyzer,
        token,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        ctx.root,
        node,
        name,
    ) {
        return Some(cpp_type);
    }
    cpp_unanimous_field_type(
        ctx.analyzer,
        ctx.visibility,
        ctx.file,
        cpp_visible_value_candidates(ctx, token, node, name)
            .iter()
            .filter(|unit| unit.is_field()),
    )
}

/// Convert the structured declaration recovered from a function-like macro to
/// the same value type used by ordinary local binding inference. Seeding a
/// temporary engine keeps all of the existing C++ type-node handling in one
/// place; a proven unit bypasses that path when the macro resolver already
/// established the declaration's identity.
fn cpp_macro_local_binding_type(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    binding: MacroLocalBinding<'_>,
) -> Option<CppType> {
    if let Some(unit) = binding.proven_unit {
        return Some(CppType {
            name: normalize_cpp_type_name(&binding.type_name),
            unit: Some(unit),
            indirection: binding.pointer_depth,
            pointee_const: false,
            alias_unit: None,
        });
    }

    let mut macro_bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    let namespace_node = binding.type_node.unwrap_or(node);
    cpp_seed_binding(
        ctx.analyzer,
        token,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        cpp_lexical_namespace(namespace_node, ctx.source).as_deref(),
        &binding.name,
        Some(&binding.type_name),
        binding.type_node,
        binding.pointer_depth,
        None,
        None,
        &mut macro_bindings,
    );
    first_precise(&macro_bindings, &binding.name)
}

fn cpp_identifier_receiver_type_units(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    receiver: Node<'_>,
    name: &str,
    bindings: &LocalInferenceEngine<CppType>,
    unwrap_template_alias: bool,
) -> Vec<CodeUnit> {
    if let Some(cpp_type) = cpp_identifier_value_type(ctx, token, receiver, name, bindings) {
        return cpp_receiver_unit_for_access(ctx, token, cpp_type, unwrap_template_alias)
            .into_iter()
            .collect();
    }
    if bindings.is_shadowed(name) {
        Vec::new()
    } else {
        // Not a value at all: a bare type name spelled as a receiver, such as
        // the `Owner` of `Owner::member`.
        ctx.visibility
            .resolve_type(ctx.file, name)
            .into_iter()
            .collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_field_receiver_type_units(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    field: Node<'_>,
    receiver: Node<'_>,
) -> Vec<CodeUnit> {
    cpp_field_receiver_type_units_with_bindings(
        analyzer, token, support, visibility, file, source, root, field, receiver, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn cpp_field_receiver_type_units_with_bindings(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    field: Node<'_>,
    receiver: Node<'_>,
    seeded_bindings: Option<&LocalInferenceEngine<CppType>>,
) -> Vec<CodeUnit> {
    let ctx = CppLookupCtx {
        analyzer,
        support,
        file,
        visibility,
        source,
        root,
        class_ranges: None,
    };
    cpp_receiver_type_units(
        ctx,
        token,
        receiver,
        cpp_field_expression_uses_arrow(field, source),
        seeded_bindings,
    )
}

fn cpp_receiver_unit_for_access(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    cpp_type: CppType,
    unwrap_template_alias: bool,
) -> Option<CodeUnit> {
    if unwrap_template_alias
        && let Some(alias) = cpp_type.alias_unit.as_ref()
        && let Some(target) = cpp_alias_arrow_target_unit(ctx, token, alias)
    {
        return Some(target);
    }
    cpp_type.unit
}

fn cpp_field_expression_uses_arrow(field: Node<'_>, source: &str) -> bool {
    let Some(receiver) = field
        .child_by_field_name("argument")
        .or_else(|| field.named_child(0))
    else {
        return false;
    };
    let Some(name) = field.child_by_field_name("field") else {
        return false;
    };
    source
        .get(receiver.end_byte()..name.start_byte())
        .is_some_and(|between| between.contains("->"))
}

/// The declarations a bare C++ value name denotes at `node`.
///
/// Ordinary unqualified lookup reaches an enclosing class's own data members
/// before any file-scope or namespace constant, so return the first tier that
/// answers rather than the union of all three. A caller that holds a local
/// binding scope must reject an active shadow before it asks; nothing here
/// knows about locals.
fn cpp_visible_value_candidates(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    text: &str,
) -> Vec<CodeUnit> {
    if let Some(owner) = cpp_enclosing_class(
        ctx.analyzer,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        ctx.root,
        node.start_byte(),
    ) {
        let dispatch = CppDispatch::new(ctx.analyzer, token);
        let graph = dispatch.source();
        let members = cpp_member_candidates(ctx, token, vec![owner], text, None, None)
            .into_iter()
            .filter(|candidate| {
                candidate.is_field()
                    && ctx.visibility.declaration_guards_compatible_at_reference(
                        &graph, ctx.file, candidate, node,
                    )
            })
            .collect::<Vec<_>>();
        if !members.is_empty() {
            return members;
        }
    }
    let file_scope = ctx
        .support
        .file_identifier(ctx.file, text)
        .into_iter()
        .filter(|unit| {
            cpp_unit_matches_kind(ctx.analyzer, ctx.support, unit, CppTargetKind::GlobalField)
        })
        .collect::<Vec<_>>();
    if !file_scope.is_empty() {
        return file_scope;
    }
    cpp_visible_name_candidates(
        ctx.analyzer,
        token,
        ctx.visibility,
        ctx.file,
        ctx.support,
        text,
        Some(CppTargetKind::GlobalField),
        cpp_lexical_namespace(node, ctx.source).as_deref(),
    )
}

fn cpp_enclosing_class(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    byte: usize,
) -> Option<CodeUnit> {
    let class_ranges = analyzer.class_range_index(file);
    cpp_enclosing_class_with_ranges(
        analyzer,
        support,
        visibility,
        file,
        source,
        root,
        byte,
        &class_ranges,
    )
}

fn cpp_enclosing_class_member_candidates(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    node: Node<'_>,
    class_ranges: Option<&ClassRangeIndex>,
    name: &str,
) -> Vec<CodeUnit> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let candidates_for_owner = |owner: &CodeUnit| {
        cpp_direct_type_member_candidates(analyzer, support, owner, name)
            .into_iter()
            .filter(|candidate| {
                !cpp_type_alias_declaration_contains_node(analyzer, candidate, node)
                    && visibility.declaration_guards_compatible_at_reference(
                        &dispatch.source(),
                        file,
                        candidate,
                        node,
                    )
                    && visibility.external_type_candidate_visible_in_context(
                        &dispatch.source(),
                        file,
                        candidate,
                        node,
                    )
            })
            .collect::<Vec<_>>()
    };
    let Some(ranges) = class_ranges else {
        return Vec::new();
    };
    let Some(innermost) = ranges.enclosing_unit(node.start_byte()).cloned() else {
        return Vec::new();
    };
    let chain = cpp_enclosing_class_chain(analyzer, innermost);
    chain
        .iter()
        .map(candidates_for_owner)
        .find(|candidates| !candidates.is_empty())
        .unwrap_or_default()
}

/// The lexically enclosing classes at a site, innermost first. C++ unqualified
/// lookup walks this chain outward before it reaches the enclosing namespaces,
/// and stops at the first class that declares the name.
fn cpp_enclosing_class_chain(analyzer: &dyn IAnalyzer, innermost: CodeUnit) -> Vec<CodeUnit> {
    // The innermost owner is whatever enclosing-owner resolution produced, so
    // it is kept as given; only the walk outward is filtered to classes.
    brokk_bifrost_core::analyzer::usages::common::enclosing_class_chain(innermost, |unit| {
        analyzer.parent_of(unit)
    })
    .collect()
}

#[allow(clippy::too_many_arguments)]
fn cpp_enclosing_class_with_ranges(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    byte: usize,
    class_ranges: &ClassRangeIndex,
) -> Option<CodeUnit> {
    if let Some(owner) = class_ranges.enclosing_unit(byte)
        && visibility.external_type_declaration_visible_at(file, owner, byte)
    {
        return Some(owner.clone());
    }
    if let Some(owner) =
        cpp_out_of_line_function_owner(analyzer, support, visibility, file, source, root, byte)
    {
        return Some(owner);
    }

    let line_starts = compute_line_starts(source);
    let line = find_line_index_for_offset(&line_starts, byte) + 1;
    let range = Range {
        start_byte: byte,
        end_byte: byte.saturating_add(1),
        start_line: line,
        end_line: line,
    };
    let enclosing = analyzer.enclosing_code_unit(file, &range)?;
    // The indexed enclosing declaration carries the exact parent identity.
    // Keep that structure through the relational parent query: rendering the
    // owner and asking the legacy bounded FQN lookup loses the namespace/type
    // distinction needed by macro-wrapped nested owners (#2243).
    analyzer.parent_of(&enclosing).filter(CodeUnit::is_class)
}

fn cpp_out_of_line_function_owner(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    byte: usize,
) -> Option<CodeUnit> {
    let selected = smallest_named_node_covering(root, byte, byte)?;
    let mut node = selected;
    loop {
        if node.kind() == "function_definition" {
            let declarator = node.child_by_field_name("declarator")?;
            if declarator.start_byte() <= selected.start_byte()
                && selected.end_byte() <= declarator.end_byte()
                && !cpp_declarator_name_path_contains(declarator, selected)
            {
                return None;
            }
            return cpp_function_definition_owner(
                analyzer, support, visibility, file, source, node, byte,
            );
        }
        node = node.parent()?;
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_function_definition_owner(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    function: Node<'_>,
    byte: usize,
) -> Option<CodeUnit> {
    let (qualified, owner_parts) = cpp_function_owner_parts(source, function)?;
    let owner = owner_parts.join("::");
    let globally_qualified = is_globally_qualified_cpp_name(qualified);
    cpp_resolve_owner_type_in_lexical_namespace(
        analyzer,
        support,
        visibility,
        file,
        source,
        function,
        &owner,
        globally_qualified,
        byte,
    )
}

/// Recover the namespace scope of an out-of-line function definition.
///
/// A qualified namespace owner is not a type owner. Therefore, the normal
/// lexical-scope resolver cannot resolve it as a class or alias. Use the
/// indexed module declaration to distinguish this case from an unresolved
/// class owner, then return the structured namespace components for ordinary
/// unqualified lookup inside the function body.
fn cpp_out_of_line_namespace_scope(
    support: &dyn BoundedDefinitionLookup,
    source: &str,
    node: Node<'_>,
) -> Option<Vec<String>> {
    let mut current = Some(node);
    while let Some(candidate) = current {
        if candidate.kind() == "function_definition"
            && let Some(scope) = cpp_namespace_scope_for_function(support, source, candidate)
        {
            return Some(scope);
        }
        current = candidate.parent();
    }
    None
}

fn cpp_namespace_scope_for_function(
    support: &dyn BoundedDefinitionLookup,
    source: &str,
    function: Node<'_>,
) -> Option<Vec<String>> {
    let (_, owner_parts) = cpp_function_owner_parts(source, function)?;
    // C++ module FQNs use dot-separated package components in the indexed
    // declaration key. The parts come from the tree-sitter qualified name.
    let owner_fqn = owner_parts.join(".");
    support
        .fqn(&owner_fqn)
        .into_iter()
        .any(|unit| unit.is_module())
        .then_some(owner_parts)
}

fn cpp_function_owner_parts<'tree>(
    source: &str,
    function: Node<'tree>,
) -> Option<(Node<'tree>, Vec<String>)> {
    let declarator = function.child_by_field_name("declarator")?;
    let qualified = cpp_declarator_qualified_name_node(declarator)?;
    let mut owner_parts = cpp_type_name_components(qualified, source)?;
    owner_parts.pop()?;
    (!owner_parts.is_empty()).then_some((qualified, owner_parts))
}

#[doc(hidden)]
pub fn cpp_declarator_qualified_name_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "qualified_identifier" | "scoped_identifier" => Some(node),
        "reference_declarator" => node
            .named_child(0)
            .and_then(cpp_declarator_qualified_name_node),
        _ => node
            .child_by_field_name("declarator")
            .and_then(cpp_declarator_qualified_name_node),
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_resolve_owner_type_in_lexical_namespace(
    analyzer: &dyn IAnalyzer,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    owner: &str,
    globally_qualified: bool,
    byte: usize,
) -> Option<CodeUnit> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    // Keep the complete owner path during lookup.  `resolve_type(file, name)`
    // is intentionally terminal-name based for compatibility with older
    // callers; it can therefore select an unrelated nested type when the
    // owner is a global class with the same short name (for example global
    // `ValueType` versus `ValueFlow::Value::ValueType`).
    let owner_components =
        brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Cpp, owner);
    if owner_components.is_empty() {
        return None;
    }
    let lexical_scope = cpp_lexical_namespace(node, source)
        .map(|namespace| {
            brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(Language::Cpp, &namespace)
        })
        .unwrap_or_default();
    let lexical_anchor = node
        .child_by_field_name("body")
        .or_else(|| node.child_by_field_name("declarator"))
        .unwrap_or(node);
    let reconstructed_owner = match cpp_enclosing_lexical_scope_components(
        lexical_anchor,
        &dispatch.source(),
        visibility,
        file,
        source,
    ) {
        CppLexicalScopeResolution::Resolved(scope) if scope.ends_with(&owner_components) => {
            let terminal = scope.last()?;
            let candidates = visibility
                .visible_identifier_candidates(file, terminal)
                .filter(|candidate| {
                    candidate.is_class()
                        && canonical_cpp_scope_components(candidate) == scope
                        && visibility.external_type_declaration_visible_at(file, candidate, byte)
                })
                .cloned()
                .collect::<Vec<_>>();
            cpp_choose_canonical_type(analyzer, candidates)
        }
        CppLexicalScopeResolution::Resolved(_)
        | CppLexicalScopeResolution::Ambiguous
        | CppLexicalScopeResolution::Missing => None,
    };
    let resolved = reconstructed_owner
        .or_else(|| {
            match visibility.resolve_type_components_lexically_for_forward(
                &dispatch.source(),
                file,
                &owner_components,
                globally_qualified,
                &lexical_scope,
            ) {
                CppLexicalTypeResolution::Resolved { unit, .. } => Some(unit),
                CppLexicalTypeResolution::Ambiguous | CppLexicalTypeResolution::Missing => None,
            }
        })
        .or_else(|| {
            // A `using namespace` can make an owner visible even when the
            // structural namespace walk has no matching tier.  Retry only with
            // exact structured paths; never fall back to a terminal-name lookup.
            let names = if globally_qualified {
                vec![owner.to_string()]
            } else {
                cpp_lexical_namespace(node, source)
                    .into_iter()
                    .flat_map(|namespace| cpp_namespace_relative_names(&namespace, owner))
                    .chain(std::iter::once(owner.to_string()))
                    .collect::<Vec<_>>()
            };
            names.into_iter().find_map(|name| {
                let components = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                    Language::Cpp,
                    name.trim_start_matches("::"),
                );
                if components.is_empty() {
                    return None;
                }
                let expected = components.join("::");
                visibility
                    .visible_identifier_candidates(file, components.last()?)
                    .filter(|candidate| candidate.is_class() && cpp_name_for(candidate) == expected)
                    .find(|candidate| {
                        visibility.external_type_declaration_visible_at(file, candidate, byte)
                    })
                    .cloned()
            })
        })
        .or_else(|| {
            // A macro namespace wrapper can hide the namespace that contains an
            // out-of-line member from the parser-derived lexical scope. Recover
            // the owner from the indexed callable's direct parent. Match the full
            // owner path, not only its terminal name, so an unrelated nested type
            // cannot win (for example `Cord::CharIterator` for `btree<P>::iterator`).
            let declarator = node.child_by_field_name("declarator")?;
            let qualified = cpp_declarator_qualified_name_node(declarator)?;
            let mut function_components = cpp_type_name_components(qualified, source)?;
            let function_name = function_components.pop()?;
            let lexical_scope = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
                Language::Cpp,
                &cpp_lexical_namespace(node, source).unwrap_or_default(),
            );
            let mut owners = support
                .file_identifier(file, &function_name)
                .into_iter()
                .filter(|candidate| candidate.is_function())
                .filter_map(|candidate| analyzer.parent_of(&candidate))
                .filter(|candidate| {
                    if !candidate.is_class()
                        || !visibility.external_type_declaration_visible_at(file, candidate, byte)
                    {
                        return false;
                    }
                    let candidate_components = canonical_cpp_scope_components(candidate);
                    candidate_components.ends_with(&owner_components)
                        && (lexical_scope.is_empty()
                            || candidate_components.starts_with(&lexical_scope))
                })
                .collect::<Vec<_>>();
            sort_units(&mut owners);
            owners.dedup();
            cpp_choose_canonical_type(analyzer, owners)
        })?;
    let candidates = support
        .fqn(&resolved.fq_name())
        .into_iter()
        .filter(CodeUnit::is_class)
        .filter(|candidate| visibility.external_type_declaration_visible_at(file, candidate, byte))
        .collect::<Vec<_>>();
    cpp_choose_canonical_type(analyzer, candidates).or(Some(resolved))
}

#[allow(clippy::too_many_arguments)]
fn cpp_enclosing_member_field_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    node: Node<'_>,
    name: &str,
) -> Option<CppType> {
    let owner = cpp_enclosing_class(
        analyzer,
        support,
        visibility,
        file,
        source,
        root,
        node.start_byte(),
    )?;
    let ctx = CppLookupCtx {
        analyzer,
        support,
        file,
        visibility,
        source,
        root,
        class_ranges: None,
    };
    let candidates = cpp_member_candidates(ctx, token, vec![owner], name, None, None);
    cpp_member_field_type_from_candidates(analyzer, visibility, file, &candidates)
}

const CPP_SCOPE_NODES: &[&str] = &[
    "compound_statement",
    "function_definition",
    "lambda_expression",
    "for_range_loop",
    "for_statement",
    "while_statement",
    "if_statement",
];

fn cpp_bindings_before(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    cutoff_start: usize,
    reference_node: Node<'_>,
) -> LocalInferenceEngine<CppType> {
    cpp_bindings_before_with_reference_guards(
        ctx,
        token,
        root,
        cutoff_start,
        None,
        Some(reference_node),
    )
}

fn cpp_bindings_before_with_reference_guards(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    root: Node<'_>,
    cutoff_start: usize,
    reference_guards: Option<&HashSet<brokk_bifrost_cpp::graph::resolver::PreprocessorGuard>>,
    reference_node: Option<Node<'_>>,
) -> LocalInferenceEngine<CppType> {
    #[cfg(any(test, feature = "test-support"))]
    CPP_BINDINGS_BUILD_COUNT.with(|count| count.set(count.get() + 1));
    let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    let mut guard_cache = PreprocessorContextCache::default();
    let fractured = cpp_macro_fractured_function_before(root, cutoff_start).or_else(|| {
        reference_node.and_then(|reference| {
            brokk_bifrost_analysis::analyzer::lexical_definitions::cpp_recovered_function_body(
                reference,
                cutoff_start,
                &Node::parent,
            )
        })
    });
    if let Some(function) = fractured {
        // A multiline block-like macro defined inside a C function can make
        // tree-sitter close the function at the macro's `do` body and parse
        // the remaining statements as translation-unit siblings. A `#if` that
        // cuts an `if`/`else` chain closes the function early the same way, and
        // then the orphaned statements can sit below further conditionals
        // (#3091); the lexical binder's structural proof recognises both. Seed
        // the declaration prefix from the still-structured function fragment;
        // the ordinary active-path walk below handles the orphaned statement
        // containing the reference.
        //
        // The fragment is not an ancestor of the reference, so the walk's own
        // containment test says nothing about which of its declarations the
        // reference can see. Read the reference's guards and let the guard
        // test decide, which keeps a contradicting `#else` branch's
        // declaration out.
        let derived_guards = reference_guards
            .is_none()
            .then(|| {
                reference_node.and_then(|reference| {
                    preprocessor_guard_environment_with_cache(
                        reference,
                        ctx.source,
                        &mut guard_cache,
                    )
                })
            })
            .flatten();
        cpp_seed_active_path(
            ctx,
            token,
            function,
            function.end_byte().saturating_sub(1),
            reference_guards.or(derived_guards.as_ref()),
            reference_node,
            &mut bindings,
            &mut guard_cache,
        );
    }
    cpp_seed_active_path(
        ctx,
        token,
        root,
        cutoff_start,
        reference_guards,
        reference_node,
        &mut bindings,
        &mut guard_cache,
    );
    bindings
}

fn cpp_macro_fractured_function_before(root: Node<'_>, cutoff_start: usize) -> Option<Node<'_>> {
    if root.kind() != "translation_unit" {
        return None;
    }
    let mut candidate = None;
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        if child.start_byte() >= cutoff_start {
            break;
        }
        if child.kind() == "function_definition" {
            candidate = child
                .child_by_field_name("body")
                .filter(|body| {
                    subtree_contains(*body, |node| {
                        matches!(node.kind(), "preproc_def" | "preproc_function_def")
                    })
                })
                .filter(|_| {
                    cpp_macro_fracture_boundary(child).is_some_and(|end| cutoff_start < end)
                })
                .map(|_| child);
        } else if child.kind() == "ERROR" {
            // The unmatched closing brace is the structured boundary emitted
            // for the fractured function. Never carry its locals farther.
            candidate = None;
        }
    }
    candidate
}

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static CPP_BINDINGS_BUILD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_cpp_bindings_build_count_for_test() {
    CPP_BINDINGS_BUILD_COUNT.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn cpp_bindings_build_count_for_test() -> usize {
    CPP_BINDINGS_BUILD_COUNT.with(std::cell::Cell::get)
}

fn cpp_local_bindings_before(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    cutoff_start: usize,
) -> LocalInferenceEngine<CppType> {
    let Some(local_root) = cpp_enclosing_local_scope(node) else {
        return LocalInferenceEngine::new(LocalInferenceConfig::default());
    };
    let reference_guards = preprocessor_guard_environment(node, ctx.source);
    cpp_bindings_before_with_reference_guards(
        ctx,
        token,
        local_root,
        cutoff_start,
        reference_guards.as_ref(),
        Some(node),
    )
}

#[doc(hidden)]
pub fn cpp_enclosing_local_scope(mut node: Node<'_>) -> Option<Node<'_>> {
    let mut fallback = None;
    while let Some(parent) = node.parent() {
        // Seed from the callable scope when one is available, rather than
        // starting at the innermost compound statement.  C++ declarations in
        // a control-statement initializer (for example `if (auto value =
        // make_value())`) are visible in that statement's body, while the
        // initializer itself is a sibling of the body's compound node.  A
        // body-only walk therefore misses the initializer and can incorrectly
        // fall through to a same-named global.  Walking the function node also
        // retains parameters and declarations from earlier statements, with
        // the normal nested scope enter/exit handling preserving their actual
        // visibility.
        if matches!(parent.kind(), "function_definition" | "lambda_expression") {
            // A malformed top-level wrapper can contain a real recovered
            // function declaration in its body.  The wrapper's declarator is
            // not callable, so keep the narrower recovered declaration as
            // the local scope instead of letting the wrapper swallow it.
            //
            // With no narrower scope the wrapper is pure parser recovery -- a
            // namespace-opening macro token, an export-macro class head -- and
            // what it encloses is namespace or class scoped.  Walk past it
            // instead of binding those declarations as block-local values.
            if parent.kind() == "function_definition"
                && cpp_malformed_wrapper_function_definition(parent)
            {
                if fallback.is_some() {
                    return fallback;
                }
                node = parent;
                continue;
            }
            return Some(parent);
        }
        let recovered_wrapper_body = parent.kind() == "compound_statement"
            && parent
                .parent()
                .is_some_and(cpp_malformed_wrapper_function_definition);
        if fallback.is_none()
            && !recovered_wrapper_body
            && (cpp_local_scope_node(parent) || parent.kind() == "compound_statement")
        {
            fallback = Some(parent);
        }
        node = parent;
    }
    fallback
}

#[allow(clippy::too_many_arguments)]
fn cpp_seed_active_path(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    cutoff_start: usize,
    reference_guards: Option<&HashSet<brokk_bifrost_cpp::graph::resolver::PreprocessorGuard>>,
    reference_node: Option<Node<'_>>,
    bindings: &mut LocalInferenceEngine<CppType>,
    guard_cache: &mut PreprocessorContextCache,
) {
    if node.start_byte() >= cutoff_start {
        return;
    }
    let enters_scope = cpp_local_scope_node(node)
        || matches!(
            node.kind(),
            "class_specifier" | "struct_specifier" | "union_specifier"
        );
    if enters_scope && !(node.start_byte() <= cutoff_start && cutoff_start < node.end_byte()) {
        return;
    }
    if enters_scope {
        bindings.enter_scope();
    }
    match node.kind() {
        "parameter_declaration" | "optional_parameter_declaration"
            if node.end_byte() <= cutoff_start =>
        {
            cpp_seed_typed_binding(
                ctx.analyzer,
                token,
                ctx.support,
                ctx.visibility,
                ctx.file,
                ctx.source,
                node,
                bindings,
            )
        }
        "for_range_loop" if node.start_byte() < cutoff_start => {
            cpp_seed_for_range_binding(ctx, token, node, cutoff_start, bindings)
        }
        "declaration" | "field_declaration" if node.start_byte() < cutoff_start => {
            let active = reference_guards.is_none_or(|reference| {
                preprocessor_guard_environment_with_cache(node, ctx.source, guard_cache)
                    .is_some_and(|required| {
                        guard_requirements_hold_at_reference(&required, Some(reference))
                    })
            }) || reference_node
                .is_some_and(|reference| cpp_nodes_share_preprocessor_branch(node, reference));
            if active {
                cpp_seed_variable_declaration(ctx, token, node, cutoff_start, bindings)
            }
        }
        "assignment_expression"
            if node.end_byte() <= cutoff_start
                && cpp_seed_function_macro_container_binding(ctx, token, node, bindings) => {}
        "expression_statement" | "macro_type_specifier"
            if node.end_byte() <= cutoff_start
                && !cpp_seed_function_macro_local_binding(ctx, token, node, bindings) =>
        {
            cpp_seed_recovered_statement_declaration(
                ctx.analyzer,
                token,
                ctx.support,
                ctx.visibility,
                ctx.file,
                ctx.source,
                node,
                bindings,
            )
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.start_byte() >= cutoff_start {
            break;
        }
        cpp_seed_active_path(
            ctx,
            token,
            child,
            cutoff_start,
            reference_guards,
            reference_node,
            bindings,
            guard_cache,
        );
    }
}

fn cpp_seed_function_macro_local_binding(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    bindings: &mut LocalInferenceEngine<CppType>,
) -> bool {
    if let Some(binding) = cpp_c_autoptr_statement_binding(ctx.file, ctx.source, node) {
        cpp_seed_binding(
            ctx.analyzer,
            token,
            ctx.support,
            ctx.visibility,
            ctx.file,
            ctx.source,
            cpp_lexical_namespace(node, ctx.source).as_deref(),
            cpp_node_text(binding.name_node, ctx.source),
            Some(cpp_node_text(binding.type_node, ctx.source)),
            Some(binding.type_node),
            1,
            None,
            None,
            bindings,
        );
        return true;
    }
    let Some(binding) = ctx
        .visibility
        .function_macro_local_binding(ctx.file, node, ctx.source)
    else {
        return false;
    };
    cpp_seed_binding(
        ctx.analyzer,
        token,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        cpp_lexical_namespace(node, ctx.source).as_deref(),
        &binding.name,
        Some(&binding.type_name),
        binding.type_node,
        binding.pointer_depth,
        None,
        None,
        bindings,
    );
    true
}

fn cpp_seed_function_macro_container_binding(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    bindings: &mut LocalInferenceEngine<CppType>,
) -> bool {
    let dispatch = CppDispatch::new(ctx.analyzer, token);
    let graph = dispatch.source();
    let Some(binding) = ctx
        .visibility
        .function_macro_container_binding(&graph, ctx.file, node, ctx.source)
    else {
        return false;
    };
    if let Some(unit) = binding.proven_unit.clone() {
        bindings.seed_symbol(
            binding.name,
            CppType {
                name: normalize_cpp_type_name(&binding.type_name),
                unit: Some(unit),
                indirection: binding.pointer_depth,
                pointee_const: false,
                alias_unit: None,
            },
        );
        return true;
    }
    cpp_seed_binding(
        ctx.analyzer,
        token,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        cpp_lexical_namespace(node, ctx.source).as_deref(),
        &binding.name,
        Some(&binding.type_name),
        binding.type_node,
        binding.pointer_depth,
        None,
        None,
        bindings,
    );
    true
}

#[derive(Clone, Copy)]
struct CppAutoptrStatementBinding<'tree> {
    name_node: Node<'tree>,
    type_node: Node<'tree>,
}

/// Recover the two structured shapes tree-sitter uses for
/// `g_autoptr(T) value = initializer`: one malformed assignment containing the
/// macro call and name, or adjacent macro-call and assignment statements.
fn cpp_c_autoptr_statement_binding<'tree>(
    file: &ProjectFile,
    source: &str,
    statement: Node<'tree>,
) -> Option<CppAutoptrStatementBinding<'tree>> {
    if !is_c_source_file(file) || statement.kind() != "expression_statement" {
        return None;
    }
    let assignment = statement.named_child(0)?;
    if assignment.kind() != "assignment_expression" {
        return None;
    }
    let left = assignment.child_by_field_name("left")?;
    if left.kind() == "identifier" {
        let macro_statement = statement.prev_named_sibling()?;
        if macro_statement.kind() != "expression_statement" {
            return None;
        }
        let type_node = cpp_c_autoptr_call_type_node(macro_statement.named_child(0)?, source)?;
        return Some(CppAutoptrStatementBinding {
            name_node: left,
            type_node,
        });
    }
    let type_node = cpp_c_autoptr_call_type_node(left, source)?;
    let mut cursor = assignment.walk();
    let error = assignment
        .named_children(&mut cursor)
        .find(|child| child.kind() == "ERROR")?;
    if error.named_child_count() != 1 {
        return None;
    }
    let name_node = error.named_child(0)?;
    if name_node.kind() != "identifier" {
        return None;
    }
    Some(CppAutoptrStatementBinding {
        name_node,
        type_node,
    })
}

fn cpp_c_autoptr_call_type_node<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "identifier" || cpp_node_text(function, source) != "g_autoptr" {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    if arguments.named_child_count() != 1 {
        return None;
    }
    arguments.named_child(0)
}

fn cpp_local_scope_node(node: Node<'_>) -> bool {
    CPP_SCOPE_NODES.contains(&node.kind()) || cpp_recovered_function_declaration_scope(node)
}

/// Compare the structured preprocessor branches containing two nodes.
///
/// A malformed conditional inside a statement can make the guard extractor
/// stop at a displaced `#endif`, leaving a later reference with an empty guard
/// environment even though it remains under the same outer conditional in the
/// syntax tree. Local binding reconstruction must retain declarations from
/// that same branch, while still excluding declarations from a sibling branch
/// or an unrelated conditional.
#[doc(hidden)]
pub fn cpp_nodes_share_preprocessor_branch(left: Node<'_>, right: Node<'_>) -> bool {
    fn branch_path(mut node: Node<'_>) -> Vec<(usize, bool)> {
        let descendant = node;
        let mut path = Vec::new();
        while let Some(parent) = node.parent() {
            if matches!(
                parent.kind(),
                "preproc_if"
                    | "preproc_ifdef"
                    | "preproc_ifndef"
                    | "preproc_elif"
                    | "preproc_elifdef"
                    | "preproc_else"
            ) {
                let in_alternative =
                    parent
                        .child_by_field_name("alternative")
                        .is_some_and(|alternative| {
                            alternative.start_byte() <= descendant.start_byte()
                                && descendant.end_byte() <= alternative.end_byte()
                        });
                path.push((parent.start_byte(), in_alternative));
            }
            node = parent;
        }
        path
    }

    let left = branch_path(left);
    !left.is_empty() && left == branch_path(right)
}

#[doc(hidden)]
pub fn cpp_recovered_function_declaration_scope(node: Node<'_>) -> bool {
    // An opaque macro wrapper can make a real member function parse as a
    // declaration whose recovered body is a direct trailing ERROR child.
    if node.kind() != "declaration" || !node.has_error() {
        return false;
    }
    let Some(declarator) = node.child_by_field_name("declarator") else {
        return false;
    };
    if declarator.kind() != "function_declarator" {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| child.kind() == "ERROR" && child.start_byte() >= declarator.end_byte())
}

#[allow(clippy::too_many_arguments)]
fn cpp_seed_typed_binding(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    bindings: &mut LocalInferenceEngine<CppType>,
) {
    let Some((name, declarator, type_node)) = cpp_binding_parts(node, source) else {
        return;
    };
    let type_text =
        cpp_declaration_type_text_for_declarator(visibility, file, node, declarator, source)
            .or_else(|| cpp_declaration_type_text(visibility, file, node, source));
    cpp_seed_binding(
        analyzer,
        token,
        support,
        visibility,
        file,
        source,
        cpp_lexical_namespace(node, source).as_deref(),
        &name,
        type_text.as_deref(),
        type_node,
        cpp_declarator_pointer_depth(declarator),
        None,
        None,
        bindings,
    );
}

fn cpp_seed_for_range_binding(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<CppType>,
) {
    if node
        .child_by_field_name("body")
        .is_none_or(|body| body.start_byte() > cutoff_start)
    {
        return;
    }
    let Some((name, declarator, type_node)) = cpp_binding_parts(node, ctx.source) else {
        return;
    };
    let type_text = type_node
        .map(|type_node| cpp_normalize_declared_type_text(cpp_node_text(type_node, ctx.source)));
    cpp_seed_binding(
        ctx.analyzer,
        token,
        ctx.support,
        ctx.visibility,
        ctx.file,
        ctx.source,
        cpp_lexical_namespace(node, ctx.source).as_deref(),
        &name,
        type_text.as_deref(),
        type_node,
        cpp_declarator_pointer_depth(declarator),
        None,
        None,
        bindings,
    );
}

fn cpp_seed_variable_declaration(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    node: Node<'_>,
    cutoff_start: usize,
    bindings: &mut LocalInferenceEngine<CppType>,
) {
    let declaration_type_text =
        cpp_declaration_type_text(ctx.visibility, ctx.file, node, ctx.source);
    let declaration_type_node = node
        .child_by_field_name("type")
        .or_else(|| cpp_first_type_child(node));
    let mut seeded_structured_declarator = false;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        let declarator = declaration_declarator(node, child);
        let Some(declarator) = declarator else {
            continue;
        };
        if declarator.start_byte() >= cutoff_start {
            continue;
        }
        let type_text = cpp_declaration_type_text_for_declarator(
            ctx.visibility,
            ctx.file,
            node,
            declarator,
            ctx.source,
        )
        .or_else(|| declaration_type_text.clone());
        if declarator.kind() == "function_declarator"
            && !cpp_constructor_style_local_declaration(
                ctx.visibility,
                ctx.file,
                ctx.source,
                declarator,
                type_text.as_deref(),
                bindings,
            )
        {
            if cpp_enclosing_local_scope(node).is_some()
                && let Some(name) = extract_variable_name(declarator, ctx.source)
            {
                bindings.declare_shadow(name);
            }
            continue;
        }
        if let Some(name) = extract_variable_name(declarator, ctx.source) {
            seeded_structured_declarator = true;
            let value = child
                .child_by_field_name("value")
                .filter(|value| value.end_byte() <= cutoff_start);
            cpp_seed_binding(
                ctx.analyzer,
                token,
                ctx.support,
                ctx.visibility,
                ctx.file,
                ctx.source,
                cpp_lexical_namespace(node, ctx.source).as_deref(),
                &name,
                type_text.as_deref(),
                declaration_type_node,
                cpp_declarator_pointer_depth(declarator),
                Some(ctx.root),
                value,
                bindings,
            );
        }
    }
    // An object-like annotation macro is parsed as the declaration's type,
    // the real type as a structured declarator, and the actual variable tail
    // as a direct ERROR child. Preserve recovery for that explicit AST gap,
    // while ordinary fully structured declarations must not be reseeded by
    // the less precise statement recovery path.
    let has_direct_declarator_error = (0..node.named_child_count()).any(|index| {
        node.named_child(index)
            .is_some_and(|child| child.kind() == "ERROR")
    });
    if (!seeded_structured_declarator || has_direct_declarator_error)
        && node.end_byte() <= cutoff_start
    {
        cpp_seed_recovered_statement_declaration(
            ctx.analyzer,
            token,
            ctx.support,
            ctx.visibility,
            ctx.file,
            ctx.source,
            node,
            bindings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_seed_recovered_statement_declaration(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
    bindings: &mut LocalInferenceEngine<CppType>,
) {
    for (name, type_text, pointer_depth) in
        cpp_recover_macro_decorated_statement_declarations(visibility, file, node, source)
    {
        cpp_seed_binding(
            analyzer,
            token,
            support,
            visibility,
            file,
            source,
            cpp_lexical_namespace(node, source).as_deref(),
            &name,
            Some(&type_text),
            None,
            pointer_depth,
            None,
            None,
            bindings,
        );
    }
}

fn cpp_recover_macro_decorated_statement_declarations(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    node: Node<'_>,
    source: &str,
) -> Vec<(String, String, i32)> {
    let statement = cpp_node_text(node, source)
        .trim()
        .trim_end_matches(';')
        .trim();
    if statement.is_empty()
        || statement.contains(['=', '{', '}'])
        || statement.starts_with("return ")
    {
        return Vec::new();
    }
    let declarators: Vec<_> = cpp_split_top_level_commas(statement).collect();
    let Some(first) = declarators.first().map(|part| part.trim()) else {
        return Vec::new();
    };
    let Some((first_name, first_start, first_end)) = cpp_last_identifier_span(first) else {
        return Vec::new();
    };
    if !first[first_end..]
        .trim()
        .chars()
        .all(|ch| matches!(ch, '*' | '&'))
    {
        return Vec::new();
    }
    let prefix = first[..first_start].trim();
    if prefix.is_empty() {
        return Vec::new();
    }
    let shared_prefix = prefix.trim_end_matches(['*', '&', ' ', '\t', '\n', '\r']);
    let first_declarator_prefix = prefix[shared_prefix.len()..].trim();
    if first_declarator_prefix
        .chars()
        .any(|ch| !matches!(ch, '*' | '&' | ' ' | '\t' | '\n' | '\r'))
    {
        return Vec::new();
    }
    let normalized = cpp_normalize_declared_type_text(shared_prefix);
    let Some(type_text) = cpp_resolvable_declared_type_suffix(visibility, file, &normalized) else {
        return Vec::new();
    };
    let mut recovered = vec![(
        first_name.to_string(),
        type_text.clone(),
        cpp_type_text_pointer_depth(first_declarator_prefix),
    )];

    for declarator in declarators.iter().skip(1).map(|part| part.trim()) {
        let Some((name, start, end)) = cpp_last_identifier_span(declarator) else {
            continue;
        };
        if !declarator[end..]
            .trim()
            .chars()
            .all(|ch| matches!(ch, '*' | '&'))
        {
            continue;
        }
        let declarator_prefix = declarator[..start].trim();
        if declarator_prefix
            .chars()
            .any(|ch| !matches!(ch, '*' | '&' | ' ' | '\t' | '\n' | '\r'))
        {
            continue;
        }
        recovered.push((
            name.to_string(),
            type_text.clone(),
            cpp_type_text_pointer_depth(declarator_prefix),
        ));
    }

    recovered
}

fn cpp_last_identifier_span(text: &str) -> Option<(&str, usize, usize)> {
    let (end_start, end_ch) = text
        .char_indices()
        .rev()
        .find(|(_, ch)| brokk_bifrost_core::text_utils::is_identifier_char(*ch, Language::Cpp))?;
    let end = end_start + end_ch.len_utf8();
    let start = text[..end]
        .char_indices()
        .rev()
        .find(|(_, ch)| !(brokk_bifrost_core::text_utils::is_identifier_char(*ch, Language::Cpp)))
        .map(|(index, ch)| index + ch.len_utf8())
        .unwrap_or(0);
    let ident = &text[start..end];
    ident
        .chars()
        .next()
        .filter(|_| brokk_bifrost_core::text_utils::is_cpp_identifier(ident))?;
    Some((ident, start, end))
}

fn cpp_declaration_type_text(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    node: Node<'_>,
    source: &str,
) -> Option<String> {
    cpp_declaration_prefix_before_first_declarator(node, source)
        .or_else(|| {
            node.child_by_field_name("type")
                .or_else(|| cpp_first_type_child(node))
                .map(|type_node| cpp_node_text(type_node, source).to_string())
        })
        .map(|text| cpp_normalize_declared_type_for_visibility(visibility, file, &text))
        .filter(|text| !text.is_empty())
}

fn cpp_declaration_type_text_for_declarator(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    declaration: Node<'_>,
    declarator: Node<'_>,
    source: &str,
) -> Option<String> {
    let name = cpp_declarator_name_node(declarator)?;
    let prefix = source
        .get(declaration.start_byte()..name.start_byte())?
        .trim();
    if prefix.contains(',') {
        return cpp_declaration_type_text(visibility, file, declaration, source);
    }
    (!prefix.is_empty())
        .then(|| cpp_normalize_declared_type_for_visibility(visibility, file, prefix))
        .filter(|text| !text.is_empty())
}

fn cpp_declarator_name_node(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" | "field_identifier" => Some(node),
        "abstract_array_declarator"
        | "abstract_function_declarator"
        | "abstract_parenthesized_declarator"
        | "abstract_pointer_declarator"
        | "abstract_reference_declarator" => None,
        _ => node
            .child_by_field_name("declarator")
            .or_else(|| node.child_by_field_name("name"))
            .or_else(|| node.named_child(node.named_child_count().saturating_sub(1)))
            .and_then(cpp_declarator_name_node),
    }
}

fn cpp_declarator_name_path_contains(declarator: Node<'_>, candidate: Node<'_>) -> bool {
    let Some(name) = cpp_declarator_name_node(declarator) else {
        return false;
    };
    brokk_bifrost_cpp::graph::resolver::declarator_path_contains_before_name(
        declarator, name, candidate,
    )
}

fn cpp_normalize_declared_type_for_visibility(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    text: &str,
) -> String {
    let normalized = cpp_normalize_declared_type_text(text);
    cpp_resolvable_declared_type_suffix(visibility, file, &normalized).unwrap_or(normalized)
}

fn cpp_resolvable_declared_type_suffix(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    text: &str,
) -> Option<String> {
    if visibility.resolve_type(file, text).is_some() {
        return Some(text.to_string());
    }
    let tokens: Vec<_> = text.split_whitespace().collect();
    for index in 1..tokens.len() {
        let suffix = tokens[index..].join(" ");
        if visibility.resolve_type(file, &suffix).is_some() {
            return Some(suffix);
        }
    }
    None
}

fn cpp_declaration_prefix_before_first_declarator(node: Node<'_>, source: &str) -> Option<String> {
    let mut cursor = node.walk();
    let first_declarator = node.named_children(&mut cursor).find_map(|child| {
        if child.kind() == "init_declarator" {
            child.child_by_field_name("declarator")
        } else if cpp_is_declarator_node(child) {
            Some(child)
        } else {
            None
        }
    })?;
    source
        .get(node.start_byte()..first_declarator.start_byte())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn cpp_normalize_declared_type_text(text: &str) -> String {
    const DECLARATION_SPECIFIERS: [&str; 10] = [
        "const ",
        "volatile ",
        "static ",
        "extern ",
        "mutable ",
        "constexpr ",
        "constinit ",
        "inline ",
        "register ",
        "thread_local ",
    ];

    let mut normalized = normalize_cpp_type_text(text);
    loop {
        let Some(stripped) = DECLARATION_SPECIFIERS
            .iter()
            .find_map(|specifier| normalized.strip_prefix(specifier))
        else {
            return normalized;
        };
        normalized = normalize_cpp_type_text(stripped);
    }
}

fn cpp_constructor_style_local_declaration(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    declarator: Node<'_>,
    type_text: Option<&str>,
    bindings: &LocalInferenceEngine<CppType>,
) -> bool {
    let Some(parameters) = declarator.child_by_field_name("parameters") else {
        return false;
    };
    if parameters.named_child_count() == 0 {
        return false;
    }
    if extract_variable_name(declarator, source).is_none() {
        return false;
    }
    if !type_text
        .and_then(|text| visibility.resolve_type(file, text))
        .is_some_and(|unit| unit.is_class())
    {
        return false;
    }
    cpp_constructor_arguments_look_like_expressions(visibility, file, source, parameters, bindings)
}

fn cpp_constructor_arguments_look_like_expressions(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    parameters: Node<'_>,
    bindings: &LocalInferenceEngine<CppType>,
) -> bool {
    let text = cpp_node_text(parameters, source);
    let inner = text.trim().trim_start_matches('(').trim_end_matches(')');
    cpp_split_top_level_commas(inner).any(|argument| {
        let argument = argument.trim();
        !argument.is_empty()
            && !cpp_argument_looks_like_parameter_declaration(visibility, file, argument, bindings)
    })
}

fn cpp_argument_looks_like_parameter_declaration(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    argument: &str,
    bindings: &LocalInferenceEngine<CppType>,
) -> bool {
    let without_default = argument.split('=').next().unwrap_or(argument).trim();
    if without_default.is_empty() {
        return false;
    }
    if is_cpp_local_symbol_expression(without_default, bindings) {
        return false;
    }
    if cpp_builtin_type_text(without_default) {
        return true;
    }
    visibility
        .resolve_type(file, &cpp_parameter_type_text(without_default))
        .is_some()
}

fn is_cpp_local_symbol_expression(
    argument: &str,
    bindings: &LocalInferenceEngine<CppType>,
) -> bool {
    brokk_bifrost_core::text_utils::is_cpp_identifier(argument)
        && !bindings.resolve_symbol(argument).is_unknown()
}

fn cpp_builtin_type_text(text: &str) -> bool {
    // Builtin-ness is a property of the base type, independent of pointer depth,
    // so drop the trailing `*` markers that `cpp_parameter_type_text` appends.
    let normalized = cpp_parameter_type_text(text);
    let normalized = normalized.trim_end_matches('*');
    let tokens: Vec<_> = normalized.split_whitespace().collect();
    !tokens.is_empty()
        && tokens.iter().all(|token| {
            matches!(
                *token,
                "auto"
                    | "bool"
                    | "char"
                    | "char8_t"
                    | "char16_t"
                    | "char32_t"
                    | "const"
                    | "double"
                    | "float"
                    | "int"
                    | "long"
                    | "short"
                    | "signed"
                    | "size_t"
                    | "unsigned"
                    | "void"
                    | "volatile"
                    | "wchar_t"
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn cpp_seed_binding(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    lexical_namespace: Option<&str>,
    name: &str,
    type_text: Option<&str>,
    type_node: Option<Node<'_>>,
    declarator_depth: i32,
    root: Option<Node<'_>>,
    value: Option<Node<'_>>,
    bindings: &mut LocalInferenceEngine<CppType>,
) {
    if name.is_empty() {
        return;
    }
    let autoptr_type_node =
        type_node.and_then(|node| cpp_c_autoptr_pointee_type_node(file, source, node));
    let autoptr_type_text = autoptr_type_node.map(|node| cpp_node_text(node, source).to_string());
    let effective_type_text = autoptr_type_text.as_deref().or(type_text);
    let effective_type_node = autoptr_type_node.or(type_node);
    let declarator_depth = declarator_depth + if autoptr_type_node.is_some() { 1 } else { 0 };
    let resolved = effective_type_text
        .filter(|text| *text != "auto")
        .map(|text| {
            let name = normalize_cpp_type_name(text);
            let dispatch = CppDispatch::new(analyzer, token);
            let graph = dispatch.source();
            let anonymous_owner =
                effective_type_node.and_then(|node| anonymous_aggregate_owner(&graph, file, node));
            let structured_template_node =
                effective_type_node.filter(|node| cpp_contains_template_id(*node));
            let ordinary_type = effective_type_node
                .filter(|node| {
                    anonymous_owner.is_none()
                        && structured_template_node.is_none()
                        && matches!(
                            node.kind(),
                            "type_identifier"
                                | "identifier"
                                | "qualified_identifier"
                                | "scoped_type_identifier"
                        )
                })
                .and_then(|node| {
                    cpp_type_name_components(node, source)
                        .filter(|components| !components.is_empty())
                        .map(|components| (node, components))
                });
            let (unit, alias_unit) = if let Some((node, components)) = ordinary_type {
                // #5868: a parameter's bare type is looked up at its declaration,
                // not among every include-visible same-terminal-name type. Keep
                // the selected alias for operator->, and canonicalize only that
                // binding. A refused lexical lookup must not retry the pooled list.
                let bare_name = (node.kind() == "type_identifier").then(|| {
                    components
                        .first()
                        .expect("nonempty type components")
                        .as_str()
                });
                let (selected, alternatives) = if let Some(alias_node) =
                    bare_name.and_then(|name| cpp_active_block_type_alias_node(node, name, source))
                {
                    (
                        cpp_indexed_type_alias_for_node(
                            analyzer,
                            support,
                            file,
                            alias_node,
                            components.first().expect("nonempty type components"),
                        ),
                        Vec::new(),
                    )
                } else if let Some(local) = (!is_globally_qualified_cpp_name(node))
                    .then(|| {
                        brokk_bifrost_cpp::graph::resolver::function_local_type_resolution(
                            &graph,
                            file,
                            node,
                            &components,
                            source,
                        )
                    })
                    .flatten()
                {
                    // A C++ block-scope class: the minted local class, or no
                    // type when the block declares the name without one.
                    let unit = match local {
                        CppLexicalTypeResolution::Resolved { unit, .. } => Some(unit),
                        CppLexicalTypeResolution::Ambiguous | CppLexicalTypeResolution::Missing => {
                            None
                        }
                    };
                    (unit, Vec::new())
                } else if cpp_active_template_parameter_reference(node, source)
                    || bare_name.is_some_and(|name| {
                        cpp_active_block_tag_type_node(node, name, source).is_some()
                    })
                {
                    (None, Vec::new())
                } else {
                    match cpp_resolve_type_components_lexically_at_preserving_alias(
                        node,
                        &components,
                        is_globally_qualified_cpp_name(node),
                        &graph,
                        visibility,
                        file,
                        source,
                    ) {
                        CppLexicalTypeResolution::Resolved {
                            unit, candidates, ..
                        } => (Some(unit), candidates),
                        CppLexicalTypeResolution::Ambiguous => (None, Vec::new()),
                        // A C name with no declaration in scope may be the
                        // GLib `G_DECLARE_*` or `g_autoptr` spelling of a
                        // unique `struct _T` tag (#2370, #2408).
                        CppLexicalTypeResolution::Missing => (
                            cpp_c_underscore_tag_type_unit(visibility, file, &name),
                            Vec::new(),
                        ),
                    }
                };
                // The receiver's members live on the full definition, which a
                // `typedef struct T T;` in another header only forward-declares
                // (#2982).
                let canonical = |unit: &CodeUnit| {
                    visibility
                        .canonical_type_unit_in_context(&graph, file, node, unit)
                        .and_then(|canonical| {
                            visibility.canonical_visible_full_type_unit(&graph, file, &canonical)
                        })
                };
                let unit = selected
                    .as_ref()
                    .and_then(canonical)
                    .or_else(|| {
                        // The selected declaration's alias chain can leave the
                        // index while a preprocessor alternative of the same
                        // declaration names an indexed class (#2996).
                        let mut reached = Vec::new();
                        for unit in alternatives.iter().filter_map(canonical) {
                            if !reached
                                .iter()
                                .any(|existing| same_visible_symbol(existing, &unit))
                            {
                                reached.push(unit);
                            }
                        }
                        match reached.as_slice() {
                            [unit] => Some(unit.clone()),
                            _ => None,
                        }
                    })
                    .map(|unit| {
                        cpp_dependent_nested_alias_target(
                            analyzer, &graph, visibility, file, source, node, &unit,
                        )
                        .unwrap_or(unit)
                    });
                let alias_unit =
                    selected.filter(|selected| cpp_unit_is_type_alias(analyzer, selected));
                (unit, alias_unit)
            } else {
                let unit = anonymous_owner.or_else(|| {
                    match structured_template_node
                        .map(|node| visibility.resolve_type_node_result(file, node, source))
                    {
                        Some(Ok(Some(unit))) => Some(unit),
                        Some(Err(_)) => None,
                        Some(Ok(None)) | None => cpp_resolve_type_unit_in_namespace(
                            analyzer,
                            visibility,
                            file,
                            &name,
                            lexical_namespace,
                        ),
                    }
                });
                (
                    unit,
                    cpp_resolve_type_alias_unit(analyzer, visibility, file, &name),
                )
            };
            CppType {
                name: name.clone(),
                unit,
                indirection: 0,
                pointee_const: false,
                alias_unit,
            }
        })
        .or_else(|| {
            value.and_then(|value| {
                // This declaration is being seeded in source order, so the
                // engine already contains exactly the bindings visible to its
                // initializer. Rebuilding from the function root here makes
                // chained `auto next = previous.member()` declarations
                // recursively rebuild every earlier prefix (#2095).
                cpp_infer_type_from_value(
                    analyzer,
                    token,
                    support,
                    visibility,
                    file,
                    source,
                    root,
                    value,
                    Some(bindings),
                )
            })
        });
    match resolved {
        Some(mut cpp_type) => {
            // The declarator (`T* p`, `T** pp`) adds to whatever the type spelling
            // or inferred value contributed.
            cpp_type.indirection += declarator_depth;
            bindings.seed_symbol(name.to_string(), cpp_type);
        }
        None => bindings.declare_shadow(name.to_string()),
    }
}

/// Canonicalization keeps an alias to a dependent nested type, such as
/// `typedef typename Document::PointerType PointerType;`, as its own identity.
/// Recover the concrete class that every other class-owned alias of that
/// nested name reaches, as inverse lookup does (#2250).
fn cpp_dependent_nested_alias_target(
    analyzer: &dyn IAnalyzer,
    graph: &CppGraphSource<'_>,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    reference: Node<'_>,
    alias: &CodeUnit,
) -> Option<CodeUnit> {
    if alias.source() != file || !cpp_unit_is_type_alias(analyzer, alias) {
        return None;
    }
    let range = analyzer
        .ranges(alias)
        .into_iter()
        .find(|range| range.start_byte < range.end_byte)?;
    let mut root = reference;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut declaration = root.descendant_for_byte_range(range.start_byte, range.end_byte)?;
    while !matches!(declaration.kind(), "alias_declaration" | "type_definition") {
        declaration = declaration.parent()?;
    }
    let mut type_node = declaration.child_by_field_name("type")?;
    while matches!(type_node.kind(), "type_descriptor" | "dependent_type") {
        let Some(inner) = type_node.child_by_field_name("type").or_else(|| {
            (type_node.kind() == "dependent_type")
                .then(|| type_node.named_child(0))
                .flatten()
        }) else {
            break;
        };
        type_node = inner;
    }
    let components = cpp_type_name_components(type_node, source)?;
    let [_, nested_name] = components.as_slice() else {
        return None;
    };
    if is_globally_qualified_cpp_name(type_node)
        || !cpp_active_template_parameter_reference(type_node, source)
    {
        return None;
    }
    cpp_dependent_nested_alias_concrete_target(
        graph,
        visibility,
        file,
        alias,
        nested_name,
        type_node,
    )
}

fn cpp_contains_template_id(node: Node<'_>) -> bool {
    subtree_contains(node, |current| current.kind() == "template_type")
}

/// The C `g_autoptr(T)` declaration macro is represented by tree-sitter as a
/// `macro_type_specifier`, with its argument retained as a `type_descriptor`.
/// Preserve that structure instead of interpreting the macro's source text.
fn cpp_c_autoptr_pointee_type_node<'tree>(
    file: &ProjectFile,
    source: &str,
    node: Node<'tree>,
) -> Option<Node<'tree>> {
    if !is_c_source_file(file) || node.kind() != "macro_type_specifier" {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    if cpp_node_text(name, source) != "g_autoptr" {
        return None;
    }
    let descriptor = node.child_by_field_name("type")?;
    descriptor
        .child_by_field_name("type")
        .or_else(|| cpp_first_type_child(descriptor))
}

fn cpp_resolve_type_unit(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    type_text: &str,
) -> Option<CodeUnit> {
    cpp_resolve_type_unit_in_namespace(analyzer, visibility, file, type_text, None)
}

fn cpp_resolve_type_unit_in_namespace(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    type_text: &str,
    lexical_namespace: Option<&str>,
) -> Option<CodeUnit> {
    let name = normalize_cpp_type_text(type_text);
    if name.contains("::")
        && !type_text.trim_start().starts_with("::")
        && let Some(unit) = lexical_namespace
            .into_iter()
            .flat_map(|namespace| cpp_namespace_relative_names(namespace, &name))
            .find_map(|candidate| {
                let mut seen = HashSet::default();
                cpp_resolve_type_unit_inner(analyzer, visibility, file, &candidate, &mut seen)
            })
    {
        return Some(unit);
    }
    let mut seen = HashSet::default();
    cpp_resolve_type_unit_inner(analyzer, visibility, file, type_text, &mut seen)
        .or_else(|| cpp_c_underscore_tag_type_unit(visibility, file, &name))
}

/// GLib `G_DECLARE_*` mints `typedef struct _T T` without an indexed `T`.
/// When the workspace has no declaration named `T`, the unique C tag `_T`
/// is that type (#2370).
fn cpp_c_underscore_tag_type_unit(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    name: &str,
) -> Option<CodeUnit> {
    if !is_c_source_file(file)
        || name.is_empty()
        || name.starts_with('_')
        || name.contains("::")
        || name.contains('<')
        || name.contains(' ')
    {
        return None;
    }
    if visibility
        .type_name_candidates(file, name)
        .iter()
        .any(|unit| unit.identifier() == name)
    {
        return None;
    }
    let tag = format!("_{name}");
    let candidates = visibility
        .type_name_candidates(file, &tag)
        .into_iter()
        .filter(|unit| unit.is_class() && unit.identifier() == tag)
        .collect::<Vec<_>>();
    match candidates.as_slice() {
        [candidate] => Some((*candidate).clone()),
        _ => None,
    }
}

fn cpp_resolve_type_alias_unit(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    type_text: &str,
) -> Option<CodeUnit> {
    cpp_resolve_type_alias_units(analyzer, visibility, file, type_text)
        .into_iter()
        .next()
}

fn cpp_resolve_type_declaration_units(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    type_text: &str,
) -> Vec<CodeUnit> {
    let name = normalize_cpp_type_text(type_text);
    let aliases = cpp_resolve_type_alias_units(analyzer, visibility, file, type_text);
    if aliases.is_empty() {
        return aliases;
    }

    let mut declarations = aliases.clone();
    declarations.extend(
        visibility
            .type_name_candidates(file, &name)
            .into_iter()
            .filter(|unit| {
                unit.is_class()
                    && cpp_type_unit_matches_name(unit, &name)
                    && aliases.iter().any(|alias| {
                        alias.source() == unit.source() && alias.fq_name() == unit.fq_name()
                    })
            })
            .cloned(),
    );
    declarations
}

fn cpp_resolve_type_alias_units(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    type_text: &str,
) -> Vec<CodeUnit> {
    let name = normalize_cpp_type_text(type_text);
    visibility
        .type_name_candidates(file, &name)
        .into_iter()
        .filter(|unit| {
            cpp_unit_is_type_alias(analyzer, unit) && cpp_type_unit_matches_name(unit, &name)
        })
        .cloned()
        .collect()
}

fn cpp_resolve_type_unit_inner(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    type_text: &str,
    seen: &mut HashSet<String>,
) -> Option<CodeUnit> {
    let name = normalize_cpp_type_text(type_text);
    if !seen.insert(name.clone()) {
        return None;
    }
    let mut targets = visibility
        .type_name_candidates(file, &name)
        .into_iter()
        .filter(|unit| {
            (unit.is_class() || cpp_unit_is_type_alias(analyzer, unit))
                && cpp_type_unit_matches_name(unit, &name)
        })
        .filter_map(|unit| {
            cpp_alias_target_unit(analyzer, visibility, file, unit, seen)
                .or_else(|| (!cpp_unit_is_type_alias(analyzer, unit)).then(|| unit.clone()))
        })
        .collect::<Vec<_>>();
    if targets.is_empty()
        && let Some(unit) = visibility.resolve_type(file, type_text)
    {
        targets
            .push(cpp_alias_target_unit(analyzer, visibility, file, &unit, seen).unwrap_or(unit));
    }
    cpp_choose_canonical_type(analyzer, targets)
}

fn cpp_type_unit_matches_name(unit: &CodeUnit, name: &str) -> bool {
    if name.contains("::") {
        cpp_name_for(unit) == name
    } else {
        unit.identifier() == name
    }
}

fn cpp_namespace_relative_names(namespace: &str, name: &str) -> Vec<String> {
    brokk_bifrost_cpp::graph::resolver::namespace_prefixes(namespace)
        .into_iter()
        .map(|prefix| format!("{prefix}::{name}"))
        .collect()
}

fn cpp_choose_canonical_type(
    analyzer: &dyn IAnalyzer,
    mut candidates: Vec<CodeUnit>,
) -> Option<CodeUnit> {
    sort_units(&mut candidates);
    candidates.dedup();
    let first = candidates.first()?.clone();
    let cpp_name = cpp_name_for(&first);
    if !candidates
        .iter()
        .all(|candidate| cpp_name_for(candidate) == cpp_name)
    {
        return (candidates.len() == 1).then_some(first);
    }
    candidates
        .iter()
        .max_by_key(|candidate| {
            analyzer
                .ranges(candidate)
                .into_iter()
                .map(|range| range.end_byte.saturating_sub(range.start_byte))
                .max()
                .unwrap_or_default()
        })
        .or(Some(&first))
        .cloned()
}

fn cpp_alias_target_unit(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    unit: &CodeUnit,
    seen: &mut HashSet<String>,
) -> Option<CodeUnit> {
    if !cpp_unit_is_type_alias(analyzer, unit) {
        return None;
    }
    cpp_canonical_declaration_properties(analyzer, unit)?
        .into_iter()
        .filter_map(|fact| {
            let CppStructuredAliasTarget::Named {
                components, global, ..
            } = fact.alias_target?
            else {
                return None;
            };
            Some(if global {
                format!("::{}", components.join("::"))
            } else {
                components.join("::")
            })
        })
        .find_map(|head| cpp_resolve_type_unit_inner(analyzer, visibility, file, &head, seen))
}

/// Resolve the receiver type reached by `receiver->member` when `receiver` has a template
/// alias type such as `using NodeDefPtr = shared_ptr<NodeDef>`. `->` is governed by the
/// wrapper's `operator->` return type, so we resolve the wrapper class, read that operator's
/// declared return type, substitute the alias's template arguments for the wrapper's
/// parameters, and resolve the pointee. This models the language rule rather than assuming the
/// wrapper exposes its first template argument.
fn cpp_alias_arrow_target_unit(
    ctx: CppLookupCtx<'_, '_>,
    token: QueryToken<'_>,
    alias: &CodeUnit,
) -> Option<CodeUnit> {
    let ctx_dispatch = CppDispatch::new(ctx.analyzer, ctx.visibility.token());
    cpp_canonical_declaration_properties(ctx.analyzer, alias)
        .into_iter()
        .flatten()
        .filter_map(|fact| {
            let CppStructuredAliasTarget::Named {
                components,
                global,
                arguments,
            } = fact.alias_target?
            else {
                return None;
            };
            let head = if global {
                format!("::{}", components.join("::"))
            } else {
                components.join("::")
            };
            let args = arguments
                .unwrap_or_default()
                .into_iter()
                .map(|argument| argument.text)
                .collect::<Vec<_>>();
            Some((head, args))
        })
        .find_map(|(head, args)| {
            let mut wrapper_seen = HashSet::default();
            let wrapper = cpp_resolve_type_unit_inner(
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
                &head,
                &mut wrapper_seen,
            )?;
            let params = cpp_template_parameter_names(ctx.analyzer, &wrapper);
            let arrow = cpp_member_candidates(ctx, token, vec![wrapper], "operator->", None, None)
                .into_iter()
                .next()?;
            let return_text = cpp_function_return_type_text(&ctx_dispatch.source(), &arrow)?;
            // `receiver->member` follows one level of pointer indirection from operator->'s result.
            if cpp_type_text_pointer_depth(&return_text) < 1 {
                return None;
            }
            let pointee = return_text
                .trim()
                .strip_suffix('*')
                .unwrap_or(&return_text)
                .trim();
            let pointee = cpp_substitute_template_param(&params, &args, pointee);
            let mut pointee_seen = HashSet::default();
            cpp_resolve_type_unit_inner(
                ctx.analyzer,
                ctx.visibility,
                ctx.file,
                &pointee,
                &mut pointee_seen,
            )
        })
}

/// Substitute a wrapper template parameter name appearing in `type_text` with the matching
/// argument supplied by the alias, by declaration order. Non-parameter text (a concrete return
/// type) is returned unchanged.
fn cpp_substitute_template_param(params: &[String], args: &[String], type_text: &str) -> String {
    let target = type_text.trim();
    params
        .iter()
        .position(|param| param == target)
        .and_then(|index| args.get(index))
        .map(|arg| arg.trim().to_string())
        .unwrap_or_else(|| target.to_string())
}

/// Names of the template parameters a class/alias unit declares, e.g. `["T"]` for
/// `template <class T> class shared_ptr`. Empty when the unit is not a template.
fn cpp_template_parameter_names(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Vec<String> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    dispatch
        .source()
        .cpp
        .and_then(|cpp| cpp.template_metadata(unit))
        .map(|metadata| {
            metadata
                .parameters
                .into_iter()
                .map(|parameter| parameter.name)
                .collect()
        })
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn cpp_infer_type_from_value(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Option<Node<'_>>,
    node: Node<'_>,
    seeded_bindings: Option<&LocalInferenceEngine<CppType>>,
) -> Option<CppType> {
    match node.kind() {
        "new_expression" => {
            let type_node = cpp_new_expression_type_node(node)?;
            let type_text = cpp_node_text(type_node, source);
            Some(CppType::from_text(analyzer, visibility, file, type_text, 1))
        }
        "call_expression" => cpp_call_return_type(
            analyzer,
            token,
            support,
            visibility,
            file,
            source,
            root,
            node,
            seeded_bindings,
        )
        .or_else(|| {
            node.child_by_field_name("function")
                .and_then(|function| visibility.resolve_type(file, cpp_node_text(function, source)))
                .map(|unit| CppType::from_unit(unit, 0))
        }),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn cpp_call_return_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    support: &dyn BoundedDefinitionLookup,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    source: &str,
    root: Option<Node<'_>>,
    call: Node<'_>,
    seeded_bindings: Option<&LocalInferenceEngine<CppType>>,
) -> Option<CppType> {
    let function = cpp_member_call_callee(call.child_by_field_name("function")?);
    let arity_evidence = visibility.call_arity_evidence(file, call, source);
    let arity = arity_evidence.exact();
    let candidates = match function.kind() {
        "qualified_identifier" => {
            let scope = function.child_by_field_name("scope")?;
            let name = function
                .child_by_field_name("name")
                .and_then(cpp_callable_name_node)?;
            let owner = visibility.resolve_type(file, cpp_node_text(scope, source))?;
            cpp_filter_candidates_by_arity(
                cpp_direct_member_candidates(
                    analyzer,
                    token,
                    visibility,
                    &[owner],
                    cpp_node_text(name, source),
                ),
                arity,
                analyzer,
                token,
                visibility,
            )
        }
        "identifier" | "dependent_name" | "template_function" | "template_method" => {
            let name = cpp_callable_name_node(function)?;
            let candidates = cpp_visible_name_candidates(
                analyzer,
                token,
                visibility,
                file,
                support,
                cpp_node_text(name, source),
                Some(CppTargetKind::FreeFunction),
                None,
            );
            if matches!(arity_evidence, CallArityEvidence::AtLeast(_)) {
                // Retain only an answer already justified by the old unanimous
                // return-type rule, and only if some overload survives.
                let baseline =
                    cpp_unanimous_function_return_type(analyzer, visibility, file, &candidates)?;
                let dispatch = CppDispatch::new(analyzer, visibility.token());
                let survivors = match cpp_resolve_callable_candidates_with_relatedness(
                    candidates,
                    arity_evidence,
                    call.start_byte(),
                    &dispatch.source(),
                    visibility,
                    file,
                    |left, right| {
                        cpp_header_body_files_are_related(analyzer, visibility.token(), left, right)
                    },
                ) {
                    CppBareCallTargetResolution::FreeFunctions(units)
                    | CppBareCallTargetResolution::UnprovenFreeFunctions(units) => units,
                    _ => return None,
                };
                cpp_unanimous_function_return_type(analyzer, visibility, file, &survivors)?;
                return Some(baseline);
            }
            cpp_filter_candidates_by_arity(candidates, arity, analyzer, token, visibility)
        }
        "field_expression" => {
            let root = root?;
            let member = function
                .child_by_field_name("field")
                .and_then(cpp_callable_name_node)
                .map(|field| cpp_node_text(field, source))?;
            let receiver = function
                .child_by_field_name("argument")
                .or_else(|| function.named_child(0))?;
            let owners = cpp_field_receiver_type_units_with_bindings(
                analyzer,
                token,
                support,
                visibility,
                file,
                source,
                root,
                function,
                receiver,
                seeded_bindings,
            );
            cpp_member_candidates(
                CppLookupCtx {
                    analyzer,
                    support,
                    file,
                    visibility,
                    source,
                    root,
                    class_ranges: None,
                },
                token,
                owners,
                member,
                arity,
                None,
            )
        }
        _ => Vec::new(),
    };
    cpp_unanimous_function_return_type(analyzer, visibility, file, &candidates)
}

fn cpp_unanimous_function_return_type(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    candidates: &[CodeUnit],
) -> Option<CppType> {
    let mut resolved_return: Option<CppType> = None;
    for candidate in candidates {
        let return_type = cpp_function_return_type(analyzer, visibility, file, candidate)?;
        if let Some(existing) = resolved_return.as_ref()
            && (existing.name != return_type.name
                || existing.indirection != return_type.indirection)
        {
            return None;
        }
        resolved_return = Some(return_type);
    }
    resolved_return
}

fn cpp_function_return_type(
    analyzer: &dyn IAnalyzer,
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    function: &CodeUnit,
) -> Option<CppType> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    let type_text = cpp_function_return_type_text(&dispatch.source(), function)?;
    let indirection = cpp_type_text_pointer_depth(&type_text);
    let type_text = normalize_cpp_type_text(&type_text);
    Some(CppType::from_text(
        analyzer,
        visibility,
        file,
        &type_text,
        indirection,
    ))
}

fn cpp_unresolved_include_boundary(
    visibility: &CppVisibilityIndex,
    file: &ProjectFile,
    reference: &str,
    node: Node<'_>,
) -> bool {
    if !cpp_written_reference_is_type_shaped(reference) {
        return false;
    }
    visibility.has_unresolved_include_visible_before(file, node.start_byte())
}

/// Whether one written C++ reference carries the type-shaped spelling: a
/// qualified path, or a plain name that opens with a capital.
///
/// C++ has no structural marker separating a class name from a function name
/// in call or member position, so the spelling convention is the structured
/// fact the index holds: `reference` is always the text of a grammar name
/// node. The member and qualified call arms read a type-shaped reference as
/// the construction or member shape, whose declaration must be a workspace
/// type, so an unresolved include above it is what carries the missing
/// declaration. The plain identifier call arm reads the complement: a
/// lowercase name is the free-function shape a header can declare, while a
/// capitalized one is still the construction shape and stays a workspace miss
/// (#1832, #3466).
#[doc(hidden)]
pub fn cpp_written_reference_is_type_shaped(reference: &str) -> bool {
    reference.contains("::") || reference.chars().next().is_some_and(char::is_uppercase)
}

/// The honest outcome when an include-boundary claim about `reference` would
/// contradict the index, or `None` when the claim stands.
///
/// [`cpp_unresolved_include_boundary`] is a *file-level* signal: one
/// unresolved include above the reference makes every capitalized name a
/// boundary suspect. It says nothing about the name itself, so the confident
/// claim "`X` appears to cross a C++ include boundary not indexed in this
/// workspace" kept firing for names the index plainly contains -- fastfetch's
/// `UINT`, a typedef the file's own `#else` arm declares, and znc's
/// `CConfig`, forward-declared above the reference and defined below it in
/// the same header (#3285). A declaration in the reference's own file is not
/// across an include boundary by construction, so the claim is false there;
/// the honest answer names what the index holds and leaves the caller
/// something to act on.
///
/// The reference's own file is the whole scope on purpose. An unqualified C++
/// name is scope-relative, and every resolver above has already proved it
/// cannot select this one from this reference's context, so a same-named
/// declaration in an unrelated translation unit is no evidence against a
/// boundary claim -- while one in this very file always is. The declarations
/// are named, never returned: those resolvers declined them on visibility,
/// guard state, declaration order or kind, and this only decides which
/// failure is truthful.
fn cpp_indexed_same_file_outcome(
    support: &dyn BoundedDefinitionLookup,
    file: &ProjectFile,
    reference: &str,
    subject: &str,
) -> Option<DefinitionLookupOutcome> {
    let declarations = support.file_identifier(file, reference);
    if declarations.is_empty() {
        return None;
    }
    let named = declarations
        .iter()
        .map(|unit| format!("`{}`", unit.fq_name()))
        .collect::<Vec<_>>()
        .join(", ");
    Some(no_definition(
        "indexed_declaration_not_selected",
        format!(
            "`{reference}` did not resolve to an indexed C++ {subject} here; {} declares {named}, which this reference site cannot select",
            rel_path_string(file)
        ),
    ))
}

fn cpp_lexical_namespace(node: Node<'_>, source: &str) -> Option<String> {
    let mut names = Vec::new();
    for parent in brokk_bifrost_cpp::declarations::enclosing_cpp_namespace_nodes(node) {
        if let Some(name) = parent.child_by_field_name("name") {
            names.push(cpp_node_text(name, source).trim().to_string());
        }
    }
    (!names.is_empty()).then(|| names.join("::"))
}

fn cpp_canonical_declaration_properties(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
) -> Option<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>> {
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    dispatch.source().declaration_source_properties(unit)
}

pub(crate) fn cpp_call_reference_candidate(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(current) = ancestor {
        if is_call_expression_node(current, Language::Cpp) {
            return callee_node_for_call(current, Language::Cpp).and_then(|callee| {
                terminal_callee_leaf(cpp_member_call_callee(callee), Language::Cpp)
            }) == Some(node);
        }
        ancestor = current.parent();
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_definition_dispatch<'a>(
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<
        'a,
        '_,
    >,
    request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
    source: &std::sync::Arc<str>,
    tree: &Option<tree_sitter::Tree>,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
    _cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    _go_session: Option<
        &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
    >,
) -> std::ops::ControlFlow<
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
> {
    let mut evidence = CallEvidence::default();
    let outcome = {
        let mut outcome = crate::analyzer::usages::get_definition::cpp::resolve_cpp(
            analyzer,
            token,
            context,
            &request.file,
            source,
            tree.as_ref(),
            site,
            context.exact_token_focus,
            operation,
            &mut evidence,
        );
        // A C call bound to a reached header's file-scope function
        // publishes the proven identity as the boundary's callee text,
        // exactly as every other exact external route does.
        if let Some(proof) = &evidence.exact_external_call {
            let mut reference = outcome.reference.take().unwrap_or_else(|| site.clone());
            reference.text = proof.canonical_callee().to_owned();
            outcome.reference = Some(reference);
        }
        outcome
    };
    std::ops::ControlFlow::Continue(DefinitionResolution {
        outcome,
        evidence,
        call_binding_discharge_digests: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn definition_lexical_site<'a>(
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<
        'a,
        '_,
    >,
    request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
    source: &str,
    tree: Option<&tree_sitter::Tree>,
    site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
) -> std::ops::ControlFlow<
    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
> {
    let token = context.token;
    if let Some(tree) = tree
        && let Some(cpp) = resolve_analyzer::<CppAnalyzer>(analyzer)
    {
        let visibility = context
            .language_state::<CppDefinitionState>()
            .cpp_visibility(cpp, token, analyzer, &request.file);
        // An explicit range inside an opaque preproc_arg has been widened to
        // that whole parser leaf. The replacement AST, not the opaque leaf,
        // decides whether the original selection names a macro binding.
        let (start, end) = match (request.start_byte, request.end_byte) {
            (Some(start), Some(end)) => (start, end),
            _ => (site.focus_start_byte, site.focus_end_byte),
        };
        if let Some(binding) =
            visibility.macro_lexical_binding(&request.file, tree.root_node(), source, start, end)
            && let Some(definition) =
                crate::analyzer::usages::cpp_graph::macro_lexical::lexical_definition(
                    analyzer, binding,
                )
        {
            let mut site = site;
            if (start, end) != (site.focus_start_byte, site.focus_end_byte) {
                let line_starts = context.line_starts(&request.file, source);
                site.focus_start_byte = start;
                site.focus_end_byte = end;
                site.text = source[start..end].to_string();
                site.range = Range {
                    start_byte: start,
                    end_byte: end,
                    start_line: find_line_index_for_offset(&line_starts, start) + 1,
                    end_line: find_line_index_for_offset(&line_starts, end - 1) + 1,
                };
            }
            return std::ops::ControlFlow::Break(
                finish_lookup_outcome(lexical_definition_outcome(definition), site).into(),
            );
        }
    }
    std::ops::ControlFlow::Continue(site)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn definition_lexical_fallback(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    source: &str,
    tree: &tree_sitter::Tree,
    site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    identifier: &str,
) -> Option<brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalBindingResolution> {
    let language = Language::Cpp;
    let focus =
        smallest_named_node_covering(tree.root_node(), site.focus_start_byte, site.focus_end_byte)?;
    let dispatch = CppDispatch::new(analyzer, token);
    let graph = dispatch.source();
    let value = cpp_recovered_c_new_expression_argument_at(
        focus,
        site.focus_start_byte,
        site.focus_end_byte,
        graph.reference_uses_c_semantics(file),
    )?;
    let recovered_expression = value
        .parent()
        .filter(|parent| parent.kind() == "new_expression")?;
    resolve_lexical_binding_from_focus(
        language,
        recovered_expression,
        source,
        site.focus_start_byte,
        identifier,
    )
}

#[cfg(test)]
mod batch_context_tests {
    use crate::analyzer::usages::get_definition::cpp;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolve_definition_requests;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::navigation;

    use crate::analyzer::usages::get_definition::cpp::*;

    use brokk_bifrost_core::analyzer::project::Project;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#784+#2445: focused qualifiers share class ranges across nested per-definition captures"
    )]
    fn cpp_focused_qualifiers_build_class_ranges_once_per_file() {
        const REFERENCE_COUNT: usize = 32;
        const UNRELATED_CLASSES: usize = 128;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let mut source = String::new();
        for index in 0..UNRELATED_CLASSES {
            source.push_str(&format!("struct Unrelated{index} {{ int value; }};\n"));
        }
        source.push_str("struct Host { void exercise() {\n");
        for _ in 0..REFERENCE_COUNT {
            source.push_str("  Unknown::BindOnce();\n");
        }
        source.push_str("} };\n");
        consumer.write(&source).unwrap();
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let analyzer = CppAnalyzer::new(project);
        let requests = source
            .match_indices("Unknown")
            .map(|(start_byte, name)| DefinitionLookupRequest {
                file: consumer.clone(),
                line: None,
                column: None,
                start_byte: Some(start_byte),
                end_byte: Some(start_byte + name.len()),
            })
            .collect::<Vec<_>>();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut context = DefinitionBatchContext::new(&analyzer, scope.token());

        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let (outcomes, _reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(&analyzer, || {
                resolve_definition_requests(&analyzer, token, &mut context, requests, None, None)
            });

        assert_eq!(outcomes.len(), REFERENCE_COUNT);
        assert!(outcomes.iter().all(|outcome| {
            outcome.status == DefinitionLookupStatus::NoDefinition && outcome.definitions.is_empty()
        }));
        assert_eq!(
            context
                .language_state::<CppDefinitionState>()
                .cpp_class_range_builds,
            1,
            "focused qualifiers in one file should share one class-range index"
        );
        assert_eq!(
            context.enclosing_owner_chains.len(),
            1,
            "focused qualifiers in one class should share its enclosing owner chain"
        );
    }

    #[test]
    fn cpp_type_definition_routing_classifies_only_name_bounded_candidates() {
        const UNRELATED_DECLARATIONS: usize = 128;
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let types = ProjectFile::new(root.clone(), "types.hpp");
        let consumer = ProjectFile::new(root.clone(), "consumer.cpp");
        let mut header = "namespace ns { struct Target { void run(); }; }\n".to_string();
        for index in 0..UNRELATED_DECLARATIONS / 2 {
            header.push_str(&format!("int unrelated_function_{index}();\n"));
            header.push_str(&format!("using UnrelatedAlias{index} = unsigned long;\n"));
        }
        types.write(&header).unwrap();
        let source = "#include \"types.hpp\"\nnamespace ns { void local_case() { Target local; local.run(); } }\nvoid qualified_case() { ns::Target qualified; qualified.run(); }\n";
        consumer.write(source).unwrap();
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root, Language::Cpp));
        let analyzer = CppAnalyzer::new(project);
        analyzer.reset_type_alias_classification_count_for_test();
        let requests = source
            .match_indices("run")
            .map(|(start_byte, name)| DefinitionLookupRequest {
                file: consumer.clone(),
                line: None,
                column: None,
                start_byte: Some(start_byte),
                end_byte: Some(start_byte + name.len()),
            })
            .collect::<Vec<_>>();

        let first = resolve_definition_batch_with_source(
            &analyzer,
            requests.clone(),
            consumer.clone(),
            Arc::from(source),
        );
        let first_batch_classifications = analyzer.type_alias_classification_count_for_test();
        let second = resolve_definition_batch_with_source(
            &analyzer,
            vec![requests[1].clone()],
            consumer,
            Arc::from(source),
        );
        let second_batch_classifications = analyzer
            .type_alias_classification_count_for_test()
            .saturating_sub(first_batch_classifications);
        for outcome in first.iter().chain(&second) {
            assert_eq!(outcome.status, DefinitionLookupStatus::Resolved);
            assert!(
                outcome
                    .definitions
                    .iter()
                    .any(|unit| unit.short_name() == "Target.run" && unit.package_name() == "ns")
            );
        }
        assert!(
            first_batch_classifications <= requests.len() * 10
                && second_batch_classifications <= 10,
            "provider-backed alias classification must scale with named requests, not {UNRELATED_DECLARATIONS} unrelated visible declarations: first={first_batch_classifications}, second={second_batch_classifications}"
        );
    }

    #[test]
    fn cpp_complete_visible_types_skip_global_fqn_reconciliation() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[
                (
                    "types.hpp",
                    "struct CompleteClass { int value; };\nusing CompleteAlias = CompleteClass;\n",
                ),
                (
                    "consumer.cpp",
                    "#include \"types.hpp\"\nCompleteClass object;\nCompleteAlias alias;\n",
                ),
            ],
        );
        let analyzer =
            resolve_analyzer::<CppAnalyzer>(fixture.analyzer.analyzer()).expect("C++ analyzer");
        let file = ProjectFile::new(fixture.project_root(), "consumer.cpp");
        let source = String::from_utf8(
            brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
        )
        .unwrap();
        analyzer.reset_reconcile_counts_for_test();
        let requests = ["CompleteClass", "CompleteAlias"]
            .into_iter()
            .map(|name| {
                let start_byte = source.rfind(name).expect("type reference");
                DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start_byte),
                    end_byte: Some(start_byte + name.len()),
                }
            })
            .collect::<Vec<_>>();

        let outcomes = resolve_navigation_batch_with_source(
            fixture.analyzer.analyzer(),
            requests,
            file,
            Arc::from(source),
            NavigationOperation::Definition,
        );

        assert!(outcomes.iter().all(|outcome| {
            outcome.status == DefinitionLookupStatus::Resolved && !outcome.targets.is_empty()
        }));
        assert_eq!(
            analyzer.reconcile_candidate_scan_count_for_test(),
            0,
            "complete visible classes and aliases must not enter global FQN reconciliation"
        );
    }

    #[test]
    fn cpp_visible_forward_declaration_still_finds_external_definition() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[
                ("forward.hpp", "struct Forward;\n"),
                ("definition.cpp", "struct Forward { int value; };\n"),
                (
                    "consumer.cpp",
                    "#include \"forward.hpp\"\nForward *pointer;\n",
                ),
            ],
        );
        let analyzer =
            resolve_analyzer::<CppAnalyzer>(fixture.analyzer.analyzer()).expect("C++ analyzer");
        let file = ProjectFile::new(fixture.project_root(), "consumer.cpp");
        let source = String::from_utf8(
            brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
        )
        .unwrap();
        let start_byte = source.rfind("Forward").expect("forward reference");
        analyzer.reset_reconcile_counts_for_test();

        let outcome = resolve_navigation_batch_with_source(
            fixture.analyzer.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start_byte),
                end_byte: Some(start_byte + "Forward".len()),
            }],
            file,
            Arc::from(source),
            NavigationOperation::Definition,
        )
        .remove(0);

        assert_eq!(outcome.status, DefinitionLookupStatus::Resolved);
        assert!(outcome.targets.iter().any(|target| {
            target
                .code_unit
                .source()
                .rel_path()
                .ends_with("definition.cpp")
        }));
        assert!(
            analyzer.reconcile_candidate_scan_count_for_test() > 0,
            "a forward-only visible declaration must retain the global definition fallback"
        );
    }

    #[test]
    #[hardwon("#4512: buffered_file::close changed with unrelated C++ batch requests")]
    fn cpp_buffered_file_close_is_batch_size_and_order_independent() {
        let header = r#"
namespace fmt {
class buffered_file {
 public:
  void close();
  void helper();
  void assign() {
    close();
    helper();
  }
};
}
"#;
        let implementation = r#"
#include "../include/fmt/os.h"
void fmt::buffered_file::close() {}
void fmt::buffered_file::helper() {}
"#;
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[("include/fmt/os.h", header), ("src/os.cc", implementation)],
        );
        let analyzer = fixture.analyzer.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "include/fmt/os.h");
        let source = Arc::<str>::from(header);
        let close_start = source
            .match_indices("close")
            .nth(1)
            .map(|(start, _)| start)
            .expect("close call");
        let helper_start = source
            .match_indices("helper")
            .nth(1)
            .map(|(start, _)| start)
            .expect("helper call");
        let close_request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(close_start),
            end_byte: Some(close_start + "close".len()),
        };
        let helper_request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(helper_start),
            end_byte: Some(helper_start + "helper".len()),
        };
        let resolve = |requests| {
            let scope = AnalyzerQueryScope::new(analyzer);
            resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                requests,
                file.clone(),
                Arc::clone(&source),
                None,
            )
        };
        let singleton = resolve(vec![close_request.clone()]).remove(0);
        let close_first = resolve(vec![close_request.clone(), helper_request.clone()]).remove(0);
        let close_last = resolve(vec![helper_request, close_request]).remove(1);

        for outcome in [&singleton, &close_first, &close_last] {
            assert_eq!(outcome.outcome.status, DefinitionLookupStatus::Resolved);
            assert!(!outcome.truncated);
            let [target] = outcome.outcome.definitions.as_slice() else {
                panic!("expected one buffered_file::close definition: {outcome:?}");
            };
            assert_eq!(target.terminal_name(), "close");
            assert!(target.short_name().ends_with("buffered_file.close"));
            assert_eq!(
                target.source().rel_path(),
                std::path::Path::new("src/os.cc")
            );
        }
        assert_eq!(
            close_first.outcome.definitions,
            singleton.outcome.definitions
        );
        assert_eq!(
            close_last.outcome.definitions,
            singleton.outcome.definitions
        );
    }

    #[test]
    #[hardwon("#4512: C++ definition targets changed with batch size")]
    fn cpp_complete_visible_redeclarations_stay_collapsed_and_bounded() {
        let fixture = AnalyzerFixture::new_for_language(
            Language::Cpp,
            &[
                ("left.hpp", "struct Duplicate { int left; };\n"),
                ("right.hpp", "struct Duplicate { int right; };\n"),
                (
                    "consumer.cpp",
                    "#include \"left.hpp\"\n#include \"right.hpp\"\nDuplicate value;\n",
                ),
            ],
        );
        let analyzer =
            resolve_analyzer::<CppAnalyzer>(fixture.analyzer.analyzer()).expect("C++ analyzer");
        let file = ProjectFile::new(fixture.project_root(), "consumer.cpp");
        let source = String::from_utf8(
            brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
        )
        .unwrap();
        let start_byte = source.rfind("Duplicate").expect("ambiguous reference");
        analyzer.reset_reconcile_counts_for_test();

        let request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start_byte),
            end_byte: Some(start_byte + "Duplicate".len()),
        };
        let definition = resolve_navigation_batch_with_source(
            fixture.analyzer.analyzer(),
            vec![request.clone()],
            file.clone(),
            Arc::from(source.clone()),
            NavigationOperation::Definition,
        )
        .remove(0);
        let large_batch_definition = resolve_navigation_batch_with_source(
            fixture.analyzer.analyzer(),
            vec![request.clone(); 1024],
            file.clone(),
            Arc::from(source.clone()),
            NavigationOperation::Definition,
        )
        .remove(0);
        let declaration = resolve_navigation_batch_with_source(
            fixture.analyzer.analyzer(),
            vec![request],
            file,
            Arc::from(source),
            NavigationOperation::Declaration,
        )
        .remove(0);

        assert_eq!(definition.status, DefinitionLookupStatus::Ambiguous);
        assert_eq!(definition.targets.len(), 2);
        assert_eq!(
            large_batch_definition.status, definition.status,
            "C++ navigation status must not depend on unrelated batch size"
        );
        assert_eq!(
            large_batch_definition.targets, definition.targets,
            "C++ navigation targets must not depend on unrelated batch size"
        );
        assert_eq!(declaration.status, DefinitionLookupStatus::Ambiguous);
        assert_eq!(declaration.targets.len(), 2);
        assert_eq!(analyzer.reconcile_candidate_scan_count_for_test(), 0);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e19f76a305ff: C++ navigation failed to select the matching declaration body"
    )]
    fn cpp_navigation_selects_own_body_from_one_logical_symbol() {
        let fixture = InlineTestProject::with_language(Language::Cpp)
            .file("api.h", "int compute(int value);\n")
            .file(
                "api.cpp",
                "#include \"api.h\"\nint compute(int value) { return value; }\n",
            )
            .build();
        let analyzer = CppAnalyzer::new(fixture.project_dyn());
        let declarations = [fixture.file("api.h"), fixture.file("api.cpp")]
            .iter()
            .flat_map(|file| analyzer.get_declarations(file))
            .filter(|unit| unit.identifier() == "compute")
            .collect::<Vec<_>>();
        assert_eq!(declarations.len(), 2, "{declarations:#?}");
        let definition = candidates_outcome(declarations);
        // The C++ producer groups physical declarations before navigation. A
        // semantic ambiguity is therefore unnecessary to select the body's site.
        assert_eq!(definition.status, DefinitionLookupStatus::Resolved);
        for (operation, expected_file) in [
            (NavigationOperation::Definition, fixture.file("api.cpp")),
            (NavigationOperation::Declaration, fixture.file("api.h")),
        ] {
            let result = navigation(
                &analyzer,
                &fixture.file("api.cpp"),
                definition.clone(),
                operation,
            );
            assert_eq!(
                result.status,
                DefinitionLookupStatus::Resolved,
                "{result:#?}"
            );
            assert_eq!(result.targets.len(), 1, "{result:#?}");
            assert_eq!(result.targets[0].code_unit.source(), &expected_file);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e19f76a305ff: C++ bodiless overloads were lost beside defined overloads"
    )]
    fn cpp_navigation_keeps_bodiless_overload_beside_another_overloads_body() {
        let source = concat!(
            "#include MISSING_HEADER\n#include \"api.h\"\n",
            "static int compute(int a) { return a; }\n",
            "int caller(int value) { return compute(value, value); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Cpp)
            .file("api.h", "int compute(int a, int b);\n")
            .file("api.cpp", source)
            .build();
        let analyzer = CppAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("api.cpp");
        let start = source.rfind("compute").expect("overloaded call");
        let result = resolve_navigation_batch_with_source(
            &analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "compute".len()),
            }],
            file.clone(),
            Arc::from(source),
            NavigationOperation::Definition,
        )
        .remove(0);
        assert_eq!(
            result.status,
            DefinitionLookupStatus::Ambiguous,
            "{result:#?}"
        );
        assert_eq!(result.targets.len(), 2, "{result:#?}");
        assert!(
            result
                .targets
                .iter()
                .any(|target| target.code_unit.source() == &file)
        );
        assert!(
            result
                .targets
                .iter()
                .any(|target| target.code_unit.source() == &fixture.file("api.h"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e19f76a305ff: exhaustive C++ conditional definitions stayed ambiguous"
    )]
    fn cpp_navigation_selects_one_exhaustive_conditional_family_occurrence() {
        let fixture = InlineTestProject::with_language(Language::Cpp)
        .file(
            "api.cpp",
            "#if FEATURE\nint compute() { return 1; }\n#else\nint compute() { return 2; }\n#endif\n",
        )
        .build();
        let analyzer = CppAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("api.cpp");
        let definition = candidates_outcome(
            analyzer
                .get_declarations(&file)
                .into_iter()
                .filter(|unit| unit.identifier() == "compute")
                .collect(),
        );
        assert_eq!(definition.status, DefinitionLookupStatus::Resolved);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let occurrences = definition
            .definitions
            .iter()
            .flat_map(|unit| {
                brokk_bifrost_cpp::graph_support::CppSource::declaration_navigation_occurrences(
                    &analyzer,
                    scope.token(),
                    unit,
                )
                .expect("indexed conditional occurrences")
            })
            .collect::<Vec<_>>();
        assert!(occurrences.len() >= 2, "{occurrences:#?}");
        assert!(
            occurrences
                .iter()
                .all(|occurrence| occurrence.conditional_family.is_some())
        );
        for operation in [
            NavigationOperation::Definition,
            NavigationOperation::Declaration,
        ] {
            let result = navigation(&analyzer, &file, definition.clone(), operation);
            assert_eq!(
                result.status,
                DefinitionLookupStatus::Resolved,
                "{result:#?}"
            );
            assert_eq!(result.targets.len(), 1, "{result:#?}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e19f76a305ff: non-virtual diamond ambiguity was erased in navigation"
    )]
    fn cpp_navigation_preserves_same_declaration_nonvirtual_base_ambiguity() {
        let source = concat!(
            "struct Base { void run() {} };\n",
            "struct Left : Base {};\n",
            "struct Right : Base {};\n",
            "struct Diamond : Left, Right {};\n",
            "void caller(Diamond& receiver) { receiver.run(); }\n",
        );
        let fixture = InlineTestProject::with_language(Language::Cpp)
            .file("diamond.cpp", source)
            .build();
        let analyzer = CppAnalyzer::new(fixture.project_dyn());
        let file = fixture.file("diamond.cpp");
        let start = source.rfind("run").expect("member call");
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut context = DefinitionBatchContext::new(&analyzer, scope.token());
        let tree = context.tree(&file, Language::Cpp, source);
        let site = focused_reference_site(
            &mut context,
            &DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + "run".len()),
            },
            Language::Cpp,
            source,
            tree.as_ref(),
        )
        .expect("focused member reference");
        let definition = match cpp::resolve_cpp_bounded(
            &analyzer,
            &file,
            source,
            tree.as_ref(),
            &site,
            ReceiverAnalysisBudget::default(),
            None,
        ) {
            BoundedResolution::Complete { value, .. } => value,
            terminal => panic!("bounded C++ lookup did not complete: {terminal:?}"),
        };
        assert_eq!(definition.status, DefinitionLookupStatus::Ambiguous);
        assert_eq!(definition.definitions.len(), 1);
        assert!(
            definition
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.kind == "cpp_ambiguous_base_subobject" })
        );
        for operation in [
            NavigationOperation::Definition,
            NavigationOperation::Declaration,
        ] {
            let result = navigation(&analyzer, &file, definition.clone(), operation);
            assert_eq!(
                result.status,
                DefinitionLookupStatus::Ambiguous,
                "{result:#?}"
            );
            assert_eq!(result.targets.len(), 1, "{result:#?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| { diagnostic.kind == "cpp_ambiguous_base_subobject" })
            );
        }
    }
}

#[cfg(test)]
#[path = "cpp_receipt_tests.rs"]
mod cpp_receipt_tests;
