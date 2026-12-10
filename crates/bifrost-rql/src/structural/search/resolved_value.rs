//! Exact identity filtering for a value expression selected by a call argument,
//! a structured value match, or a resolved decorator structural match.

use super::*;
use crate::analyzer::usages::call_binding::{CallBindingCoverage, CallBindingMapping};
use crate::analyzer::usages::get_definition::{
    DefinitionLookupRequest, ResolvedValueIdentity, ResolvedValueIdentityKind,
    ValueIdentityFileContext,
    resolve_value_identity_with_source_outcome as resolve_value_identity_with_source,
};
use crate::query::{
    CallIdentity, ResolvedCallIdentityKind, ResolvedValueAccess, ResolvedValueFilter,
};
use brokk_bifrost_analysis::analyzer::structural::syntax_access::{
    AccessDisposition, syntax_access_disposition,
};
use brokk_bifrost_core::analyzer::tree_walk::expression_target_node;
use tree_sitter::Node;

#[cfg(test)]
thread_local! {
    static RESOLVED_VALUE_TREE_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_tree_parse_count() {
    RESOLVED_VALUE_TREE_PARSES.set(0);
}
#[cfg(test)]
pub(super) fn tree_parse_count() -> usize {
    RESOLVED_VALUE_TREE_PARSES.get()
}

pub(super) struct ValueIdentityStepContext<'a: 'token, 'token> {
    analyzer: &'a dyn IAnalyzer,
    token: crate::analyzer::QueryToken<'token>,
    syntax: Option<(
        ProjectFile,
        crate::analyzer::semantic::ContentIdentity,
        Option<tree_sitter::Tree>,
    )>,
    file_context: Option<(
        ProjectFile,
        crate::analyzer::semantic::ContentIdentity,
        ValueIdentityFileContext<'a, 'token>,
    )>,
}

impl<'a: 'token, 'token> ValueIdentityStepContext<'a, 'token> {
    pub(super) fn new(
        analyzer: &'a dyn IAnalyzer,
        token: crate::analyzer::QueryToken<'token>,
    ) -> Self {
        Self {
            analyzer,
            token,
            file_context: None,
            syntax: None,
        }
    }
    fn enter_file(
        &mut self,
        file: &ProjectFile,
        content: crate::analyzer::semantic::ContentIdentity,
    ) {
        if self
            .syntax
            .as_ref()
            .is_some_and(|(f, c, _)| f != file || *c != content)
        {
            self.syntax = None;
        }
        if self
            .file_context
            .as_ref()
            .is_some_and(|(f, c, _)| f != file || *c != content)
        {
            self.file_context = None;
        }
    }
    fn syntax_tree(
        &mut self,
        file: &ProjectFile,
        content: crate::analyzer::semantic::ContentIdentity,
        language: Language,
        source: &str,
    ) -> Option<tree_sitter::Tree> {
        if !self
            .syntax
            .as_ref()
            .is_some_and(|(f, c, _)| f == file && *c == content)
        {
            #[cfg(test)]
            RESOLVED_VALUE_TREE_PARSES.with(|count| count.set(count.get() + 1));
            let tree = parse_tree_for_language(file, language, source)
                .filter(|tree| !tree.root_node().has_error());
            self.syntax = Some((file.clone(), content, tree));
        }
        self.syntax
            .as_ref()
            .expect("syntax slot just installed")
            .2
            .clone()
    }
    fn resolve(
        &mut self,
        file: &ProjectFile,
        content: crate::analyzer::semantic::ContentIdentity,
        source: &str,
        request: DefinitionLookupRequest,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<ResolvedValueIdentity>, DerivationExecutionCause> {
        if !self
            .file_context
            .as_ref()
            .is_some_and(|(cached_file, cached_content, _)| {
                cached_file == file && *cached_content == content
            })
        {
            self.file_context = None;
            self.file_context = Some((
                file.clone(),
                content,
                ValueIdentityFileContext::new(
                    self.analyzer,
                    self.token,
                    file.clone(),
                    Arc::from(source),
                ),
            ));
        }
        self.file_context
            .as_mut()
            .expect("context just installed")
            .2
            .resolve_outcome(request, cancellation)
    }
}

enum FilterOutcome {
    Match,
    Different,
    Incomplete(Incompleteness, String),
}

enum AccessOutcome {
    Compatible,
    Incompatible,
    Undecided,
}

fn classify_access(
    filter: &ResolvedValueFilter,
    language: Language,
    node: Node<'_>,
    source: &str,
) -> AccessOutcome {
    let Some(access @ (ResolvedValueAccess::Read | ResolvedValueAccess::Write)) = filter.access
    else {
        return AccessOutcome::Compatible;
    };
    match (access, syntax_access_disposition(language, node, source)) {
        (ResolvedValueAccess::Read, AccessDisposition::Read | AccessDisposition::ReadWrite)
        | (
            ResolvedValueAccess::Write,
            AccessDisposition::Write
            | AccessDisposition::ReadWrite
            | AccessDisposition::WriteReadUndecided,
        ) => AccessOutcome::Compatible,
        (ResolvedValueAccess::Read, AccessDisposition::Write | AccessDisposition::Neither)
        | (ResolvedValueAccess::Write, AccessDisposition::Read | AccessDisposition::Neither) => {
            AccessOutcome::Incompatible
        }
        _ => AccessOutcome::Undecided,
    }
}

fn combine_access(access: AccessOutcome, identity: FilterOutcome) -> FilterOutcome {
    match (access, identity) {
        (AccessOutcome::Incompatible, _) => FilterOutcome::Different,
        // One fixed reason per file keeps diagnostic deduplication constant-time.
        (AccessOutcome::Undecided, FilterOutcome::Match) => FilterOutcome::Incomplete(
            Incompleteness::Content,
            "resolved-value access position is undecided".to_owned(),
        ),
        (_, outcome) => outcome,
    }
}

pub(super) fn call_binding_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    value: &CallBindingValue,
    filter: &ResolvedValueFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    failed_languages: &mut BTreeSet<Language>,
) -> Vec<PipelineExpansion> {
    let row = value.row();
    let outcome = if matches!(
        crate::analyzer::common::language_for_file(value.file()),
        crate::analyzer::Language::JavaScript | crate::analyzer::Language::TypeScript
    ) {
        FilterOutcome::Incomplete(
            Incompleteness::Content,
            "JS/TS resolved-value call arguments are not supported".to_owned(),
        )
    } else if row.argument_id.is_none()
        || row.terminal
        || row.mapping != CallBindingMapping::Exact
        || value.site.report.coverage != CallBindingCoverage::Exhaustive
    {
        FilterOutcome::Incomplete(
            Incompleteness::Content,
            "call actual does not have an exact, exhaustive formal binding".to_owned(),
        )
    } else {
        match analyzer.get_source(&CodeUnit::file_scope(value.file().clone()), false) {
            Some(source) => expression_filter_outcome(
                analyzer,
                environment_cache,
                value.file(),
                None,
                None,
                &source,
                row.range.start_byte,
                row.range.end_byte,
                filter,
                cancellation,
                diagnostics,
                failed_languages,
                None,
            ),
            None => FilterOutcome::Incomplete(
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                "source text is unavailable".to_owned(),
            ),
        }
    };
    match outcome {
        FilterOutcome::Match => vec![pipeline_expansion(PipelineValue::CallBinding(Box::new(
            value.clone(),
        )))],
        FilterOutcome::Different => Vec::new(),
        FilterOutcome::Incomplete(incompleteness, reason) => {
            record_incomplete(diagnostics, incompleteness, value.file(), reason);
            Vec::new()
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn structural_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    seed: &Arc<SeedMatch>,
    value_context: &mut ValueIdentityStepContext<'_, '_>,
    filter: &ResolvedValueFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    failed_languages: &mut BTreeSet<Language>,
) -> Vec<PipelineExpansion> {
    value_context.enter_file(&seed.file, seed.facts.source_identity());
    let fact = seed.facts.node(seed.fact_match.node);
    if fact.kind == crate::analyzer::structural::NormalizedKind::Decorator
        && matches!(
            seed.language,
            crate::analyzer::Language::Python | crate::analyzer::Language::CSharp
        )
    {
        return decorator_expansions(
            analyzer,
            environment_cache,
            seed,
            value_context,
            filter,
            cancellation,
            diagnostics,
            failed_languages,
        );
    }

    let source = seed.facts.source();
    if !matches!(
        seed.language,
        crate::analyzer::Language::Python
            | crate::analyzer::Language::CSharp
            | crate::analyzer::Language::JavaScript
            | crate::analyzer::Language::TypeScript
    ) {
        record_incomplete(
            diagnostics,
            Incompleteness::Content,
            &seed.file,
            "structural match is not a supported exact-value node".to_owned(),
        );
        return Vec::new();
    }

    let js_ts_syntax = if seed.language == crate::analyzer::Language::TypeScript {
        environment_cache.js_ts_resolved_value_syntax(
            analyzer,
            &seed.file,
            seed.facts.source_identity(),
            source,
        )
    } else {
        None
    };
    let prepared_tree = matches!(seed.language, Language::Python | Language::CSharp).then(|| {
        value_context.syntax_tree(
            &seed.file,
            seed.facts.source_identity(),
            seed.language,
            source,
        )
    });
    let outcome = expression_filter_outcome(
        analyzer,
        environment_cache,
        &seed.file,
        js_ts_syntax,
        prepared_tree,
        source,
        fact.range.start_byte,
        fact.range.end_byte,
        filter,
        cancellation,
        diagnostics,
        failed_languages,
        (seed.language == Language::TypeScript)
            .then_some((value_context, seed.facts.source_identity())),
    );
    match outcome {
        FilterOutcome::Match => vec![pipeline_expansion(PipelineValue::StructuralMatch(
            Arc::clone(seed),
        ))],
        FilterOutcome::Different => Vec::new(),
        FilterOutcome::Incomplete(incompleteness, reason) => {
            record_incomplete(diagnostics, incompleteness, &seed.file, reason);
            Vec::new()
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn decorator_expansions(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    seed: &Arc<SeedMatch>,
    value_context: &mut ValueIdentityStepContext<'_, '_>,
    filter: &ResolvedValueFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    failed_languages: &mut BTreeSet<Language>,
) -> Vec<PipelineExpansion> {
    let fact = seed.facts.node(seed.fact_match.node);
    if fact.kind != crate::analyzer::structural::NormalizedKind::Decorator {
        record_incomplete(
            diagnostics,
            Incompleteness::Content,
            &seed.file,
            "structural match is not a decorator node".to_owned(),
        );
        return Vec::new();
    }
    let source = seed.facts.source();
    let Some(tree) = value_context.syntax_tree(
        &seed.file,
        seed.facts.source_identity(),
        seed.language,
        source,
    ) else {
        record_incomplete(
            diagnostics,
            Incompleteness::Operational(DerivationExecutionCause::Provider),
            &seed.file,
            "decorator syntax is unavailable".to_owned(),
        );
        return Vec::new();
    };
    let Some(decorator) = exact_node(
        tree.root_node(),
        fact.range.start_byte,
        fact.range.end_byte,
        &["attribute", "decorator"],
    ) else {
        record_incomplete(
            diagnostics,
            Incompleteness::Content,
            &seed.file,
            "decorator node range is not unique in the syntax tree".to_owned(),
        );
        return Vec::new();
    };

    // C# attributes are declaration decorators, but their name is a type
    // reference rather than a Python-style value expression. Resolve the
    // complete attribute name through the C# resolver so aliases and the
    // `Attribute` suffix all share one declaration identity.
    if seed.language == crate::analyzer::Language::CSharp {
        let Some(name) = decorator.child_by_field_name("name") else {
            record_incomplete(
                diagnostics,
                Incompleteness::Content,
                &seed.file,
                "C# attribute has no structured name node".to_owned(),
            );
            return Vec::new();
        };
        let Some(terminal_name) = csharp_type_name_terminal_node(name) else {
            record_incomplete(
                diagnostics,
                Incompleteness::Content,
                &seed.file,
                "C# attribute name has no terminal type node".to_owned(),
            );
            return Vec::new();
        };
        let access = classify_access(filter, seed.language, terminal_name, source);
        if matches!(access, AccessOutcome::Incompatible) {
            return Vec::new();
        }
        let outcome = match resolve_csharp_type_name(
            analyzer,
            &seed.file,
            source,
            terminal_name,
            cancellation,
        ) {
            Ok(identity) if filter_matches(&identity, &filter.resolves_to) => FilterOutcome::Match,
            Ok(_) => FilterOutcome::Different,
            Err(incompleteness) => FilterOutcome::Incomplete(
                incompleteness,
                "C# attribute resolver could not prove one exact declaration identity".to_owned(),
            ),
        };
        return match combine_access(access, outcome) {
            FilterOutcome::Match => vec![pipeline_expansion(PipelineValue::StructuralMatch(
                Arc::clone(seed),
            ))],
            FilterOutcome::Different => Vec::new(),
            FilterOutcome::Incomplete(incompleteness, reason) => {
                record_incomplete(diagnostics, incompleteness, &seed.file, reason);
                Vec::new()
            }
        };
    }

    if seed.language != crate::analyzer::Language::Python {
        record_incomplete(
            diagnostics,
            Incompleteness::Content,
            &seed.file,
            "resolved decorator identity is unsupported for this language".to_owned(),
        );
        return Vec::new();
    }

    let Some(expression) = decorator.named_child(0) else {
        record_incomplete(
            diagnostics,
            Incompleteness::Content,
            &seed.file,
            "decorator has no expression".to_owned(),
        );
        return Vec::new();
    };
    let outcome = expression_filter_outcome(
        analyzer,
        environment_cache,
        &seed.file,
        None,
        Some(Some(tree.clone())),
        source,
        expression.start_byte(),
        expression.end_byte(),
        filter,
        cancellation,
        diagnostics,
        failed_languages,
        None,
    );
    match outcome {
        FilterOutcome::Match => vec![pipeline_expansion(PipelineValue::StructuralMatch(
            Arc::clone(seed),
        ))],
        FilterOutcome::Different => Vec::new(),
        FilterOutcome::Incomplete(incompleteness, reason) => {
            record_incomplete(diagnostics, incompleteness, &seed.file, reason);
            Vec::new()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expression_filter_outcome(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    file: &ProjectFile,
    js_ts_syntax: Option<(
        tree_sitter::Tree,
        Arc<brokk_bifrost_js_ts::syntax::JsTsImportBinder>,
    )>,
    prepared_tree: Option<Option<tree_sitter::Tree>>,
    source: &str,
    start_byte: usize,
    end_byte: usize,
    filter: &ResolvedValueFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    failed_languages: &mut BTreeSet<Language>,
    value_context: Option<(
        &mut ValueIdentityStepContext<'_, '_>,
        crate::analyzer::semantic::ContentIdentity,
    )>,
) -> FilterOutcome {
    let (request, access) = match prepare_value_request(
        analyzer,
        environment_cache,
        file,
        js_ts_syntax,
        prepared_tree,
        source,
        start_byte,
        end_byte,
        filter,
        cancellation,
        diagnostics,
    ) {
        Ok(prepared) => prepared,
        Err(outcome) => return outcome,
    };
    let identity = if let Some((context, content)) = value_context {
        context.resolve(file, content, source, request, cancellation)
    } else {
        resolve_value_identity_with_source(
            analyzer,
            request,
            file.clone(),
            Arc::from(source),
            cancellation,
        )
    };
    combine_access(
        access,
        finish_value_outcome(identity, file, filter, failed_languages),
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_value_request(
    analyzer: &dyn IAnalyzer,
    environment_cache: &mut EnvironmentTraversalCache,
    file: &ProjectFile,
    js_ts_syntax: Option<(
        tree_sitter::Tree,
        Arc<brokk_bifrost_js_ts::syntax::JsTsImportBinder>,
    )>,
    prepared_tree: Option<Option<tree_sitter::Tree>>,
    source: &str,
    start_byte: usize,
    end_byte: usize,
    filter: &ResolvedValueFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Result<(DefinitionLookupRequest, AccessOutcome), FilterOutcome> {
    let language = crate::analyzer::common::language_for_file(file);
    let (tree, js_imports) = if language == crate::analyzer::Language::TypeScript {
        let Some((tree, imports)) = js_ts_syntax else {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                "expression syntax is unavailable".to_owned(),
            ));
        };
        (tree, Some(imports))
    } else {
        let Some(tree) = prepared_tree.unwrap_or_else(|| {
            parse_tree_for_language(file, language, source)
                .filter(|tree| !tree.root_node().has_error())
        }) else {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Operational(DerivationExecutionCause::Provider),
                "expression syntax is unavailable".to_owned(),
            ));
        };
        (tree, None)
    };
    let accepted_kinds = match crate::analyzer::common::language_for_file(file) {
        crate::analyzer::Language::Python => &[
            "call",
            "attribute",
            "identifier",
            "string",
            "integer",
            "float",
            "true",
            "false",
            "none",
            "list",
            "tuple",
            "dictionary",
            "set",
            "keyword_argument",
            "parenthesized_expression",
        ][..],
        crate::analyzer::Language::CSharp => &[
            "member_access_expression",
            "conditional_access_expression",
            "element_access_expression",
            "identifier",
            "string_literal",
            "character_literal",
            "typeof_expression",
        ][..],
        crate::analyzer::Language::JavaScript | crate::analyzer::Language::TypeScript => {
            &["member_expression"][..]
        }
        _ => &[][..],
    };
    let Some(selected) = exact_node(tree.root_node(), start_byte, end_byte, accepted_kinds) else {
        return Err(FilterOutcome::Incomplete(
            Incompleteness::Content,
            "selected expression range has no unique structured value node".to_owned(),
        ));
    };
    let access = classify_access(filter, language, selected, source);
    if matches!(access, AccessOutcome::Incompatible) {
        return Err(FilterOutcome::Different);
    }
    let mut expression = selected;
    if matches!(
        crate::analyzer::common::language_for_file(file),
        crate::analyzer::Language::JavaScript | crate::analyzer::Language::TypeScript
    ) {
        // The shared syntax proof guarantees definition lookup takes the npm
        // proof-only path; generic definition fallback must not supply identity.
        let root = tree.root_node();
        let Some(imports) = js_imports.as_ref() else {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Content,
                "JS/TS field is unsupported".to_owned(),
            ));
        };
        let lexical = imports
            .lexical_bindings()
            .expect("source binder carries its lexical index");
        if crate::analyzer::common::language_for_file(file) != crate::analyzer::Language::TypeScript
            || brokk_bifrost_js_ts::ts_owners::ts_imported_parameter_field(
                root, source, expression, imports, lexical,
            )
            .is_none()
        {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Content,
                "JS/TS field is not a proven npm-model parameter read".to_owned(),
            ));
        }
    }
    while matches!(
        expression.kind(),
        "keyword_argument" | "parenthesized_expression"
    ) {
        let child = if expression.kind() == "keyword_argument" {
            expression.child_by_field_name("value")
        } else {
            expression.named_child(0)
        };
        let Some(child) = child else {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Content,
                "value wrapper has no expression child".to_owned(),
            ));
        };
        expression = child;
    }
    if matches!(
        expression.kind(),
        "string"
            | "integer"
            | "float"
            | "true"
            | "false"
            | "none"
            | "list"
            | "tuple"
            | "dictionary"
            | "set"
    ) {
        return Err(FilterOutcome::Different);
    }
    if let Some(operand) = csharp_type_literal_operand(expression, source) {
        let Some(terminal_name) =
            csharp_type_name_terminal_node(operand).filter(|name| name.kind() == "identifier")
        else {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Content,
                format!("typeof operand {} has no declaration name", operand.kind()),
            ));
        };
        let identity = match resolve_csharp_type_name(analyzer, file, source, terminal_name, cancellation) {
            Ok(identity) if filter_matches(&identity, &filter.resolves_to) => FilterOutcome::Match,
            Ok(_) => FilterOutcome::Different,
            Err(incompleteness) => FilterOutcome::Incomplete(
                incompleteness,
                "C# type resolver could not prove one exact declaration identity for a typeof operand".to_owned(),
            ),
        };
        return Err(combine_access(access, identity));
    }
    if !matches!(
        expression.kind(),
        "call"
            | "attribute"
            | "identifier"
            | "member_access_expression"
            | "member_expression"
            | "conditional_access_expression"
            | "element_access_expression"
    ) {
        return Err(FilterOutcome::Incomplete(
            Incompleteness::Content,
            format!(
                "{} expressions do not have a direct declaration identity",
                expression.kind()
            ),
        ));
    }

    if crate::analyzer::common::language_for_file(file) == crate::analyzer::Language::CSharp
        && let Some(expected_member) = expected_member_name(&filter.resolves_to)
        && let Some(actual_member) = csharp_member_access_name(expression, source)
        && actual_member != expected_member
    {
        return Err(FilterOutcome::Different);
    }

    let reference_expression = if expression.kind() == "call" {
        let Some(function) = expression.child_by_field_name("function") else {
            return Err(FilterOutcome::Incomplete(
                Incompleteness::Content,
                "constructor call has no function expression".to_owned(),
            ));
        };
        function
    } else {
        expression
    };
    if reference_expression.kind() == "identifier" {
        let identifier = reference_expression;
        match python_rule_facts::builtin_value_identity_at_range(
            analyzer,
            environment_cache,
            file,
            source,
            identifier.start_byte(),
            identifier.end_byte(),
            cancellation,
            diagnostics,
        ) {
            Ok(Some(identity)) => {
                let outcome = if filter_matches(
                    &ResolvedValueIdentity {
                        kind: ResolvedValueIdentityKind::ActiveSemanticModel,
                        identity,
                        aliases: Vec::new(),
                    },
                    &filter.resolves_to,
                ) {
                    FilterOutcome::Match
                } else {
                    FilterOutcome::Different
                };
                return Err(combine_access(access, outcome));
            }
            Err(reason) => {
                return Err(combine_access(
                    access,
                    FilterOutcome::Incomplete(
                        Incompleteness::Operational(DerivationExecutionCause::Provider),
                        reason,
                    ),
                ));
            }
            Ok(None) => {}
        }
    }

    let (focus_start_byte, focus_end_byte) = if crate::analyzer::common::language_for_file(file)
        == crate::analyzer::Language::Python
        && reference_expression.kind() == "attribute"
    {
        // Python's external import binder resolves a module-qualified member
        // from the complete attribute path (ssl.PROTOCOL_TLSv1). Focusing
        // only its terminal identifier loses the imported module identity.
        (
            reference_expression.start_byte(),
            reference_expression.end_byte(),
        )
    } else {
        definition_focus_range(reference_expression).unwrap_or((
            reference_expression.start_byte(),
            reference_expression.end_byte(),
        ))
    };
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(focus_start_byte),
        end_byte: Some(focus_end_byte),
    };
    Ok((request, access))
}

fn finish_value_outcome(
    identity_result: Result<Option<ResolvedValueIdentity>, DerivationExecutionCause>,
    file: &ProjectFile,
    filter: &ResolvedValueFilter,
    failed_languages: &mut BTreeSet<Language>,
) -> FilterOutcome {
    let identity = match identity_result {
        Ok(Some(identity)) => identity,
        result => {
            if matches!(&result, Ok(None) | Err(DerivationExecutionCause::Provider)) {
                failed_languages.insert(crate::analyzer::common::language_for_file(file));
            }
            let incompleteness = match result {
                Ok(None) => Incompleteness::Content,
                Err(cause) => Incompleteness::Operational(cause),
                Ok(Some(_)) => unreachable!("resolved identities returned above"),
            };
            return FilterOutcome::Incomplete(
                incompleteness,
                "resolver could not prove one unshadowed exact declaration identity".to_owned(),
            );
        }
    };
    if matches!(
        crate::analyzer::common::language_for_file(file),
        crate::analyzer::Language::JavaScript | crate::analyzer::Language::TypeScript
    ) && identity.kind != ResolvedValueIdentityKind::ActiveSemanticModel
    {
        return FilterOutcome::Incomplete(
            Incompleteness::Content,
            "JS/TS field did not resolve to a modeled declaration".to_owned(),
        );
    }
    if filter_matches(&identity, &filter.resolves_to) {
        FilterOutcome::Match
    } else {
        FilterOutcome::Different
    }
}

pub(super) fn record_model_type_id_conflict(
    analyzer: &dyn IAnalyzer,
    language: Language,
    filter: &ResolvedValueFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    use crate::analyzer::semantic_model::{ModelTypeOwnerAnswer, TypeRef, model_type_id_conflict};
    let CallIdentity::Qualified { value, .. } = &filter.resolves_to else {
        return;
    };
    let Some((owner, _)) = qualified_owner_member(&filter.resolves_to) else {
        return;
    };
    let (Some(active), Some(overlay)) = (
        analyzer.active_semantic_models(),
        analyzer.semantic_model_overlay_read().published(),
    ) else {
        return;
    };
    let default_cancellation = CancellationToken::new();
    let nominal = TypeRef::Named {
        name: owner.to_owned(),
        arguments: Vec::new(),
        nullable: false,
    };
    let Ok(ModelTypeOwnerAnswer::Ambiguous(owners)) = overlay.model_type_owner(
        language.config_label(),
        &nominal,
        &active.model_provider_selection(),
        cancellation.unwrap_or(&default_cancellation),
    ) else {
        return;
    };
    if let Ok(Some(detail)) = model_type_id_conflict(
        &overlay,
        language.config_label(),
        owner,
        &active.model_provider_selection(),
        &owners,
        cancellation.unwrap_or(&default_cancellation),
    ) {
        diagnostics.push(super::incomplete_diagnostic(
            CodeQueryDiagnosticCode::ModelTypeIdConflict,
            Incompleteness::Content,
            "workspace",
            brokk_bifrost_core::bounded_prose!("resolves-to target {value}: {detail}; no exact identity can be proven for its members"),
            Vec::new(),
        ));
    }
}

fn filter_matches(identity: &ResolvedValueIdentity, expected: &CallIdentity) -> bool {
    match expected {
        CallIdentity::Stable(expected) => {
            identity.identity == *expected || identity.aliases.iter().any(|alias| alias == expected)
        }
        CallIdentity::Qualified {
            resolved: Some(resolved),
            ..
        } => {
            let kind = match identity.kind {
                ResolvedValueIdentityKind::WorkspaceDeclaration => {
                    ResolvedCallIdentityKind::WorkspaceDeclaration
                }
                ResolvedValueIdentityKind::ActiveSemanticModel => {
                    ResolvedCallIdentityKind::ActiveSemanticModel
                }
            };
            resolved.kind == kind && identity.identity == resolved.identity
        }
        CallIdentity::Qualified { resolved: None, .. } => false,
    }
}

fn expected_member_name(identity: &CallIdentity) -> Option<&str> {
    qualified_owner_member(identity).map(|(_, member)| member)
}

fn qualified_owner_member(identity: &CallIdentity) -> Option<(&str, &str)> {
    let CallIdentity::Qualified { value, .. } = identity else {
        return None;
    };
    let (owner, member) = value.rsplit_once('.')?;
    (!owner.is_empty() && !member.is_empty()).then_some((owner, member))
}

fn csharp_member_access_name<'source>(
    node: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    let member = match node.kind() {
        "member_access_expression" => node.child_by_field_name("name")?,
        "conditional_access_expression" => node
            .named_children(&mut node.walk())
            .find_map(|child| child.child_by_field_name("name"))?,
        _ => return None,
    };
    member.utf8_text(source.as_bytes()).ok()
}

// Every named node with this exact range lies on the covering node's ancestor chain.
fn exact_node<'tree>(
    root: Node<'tree>,
    start_byte: usize,
    end_byte: usize,
    accepted_kinds: &[&str],
) -> Option<Node<'tree>> {
    if start_byte >= end_byte {
        return None;
    }
    let mut node = root.named_descendant_for_byte_range(start_byte, end_byte - 1)?;
    let mut selected = None;
    loop {
        if node.start_byte() == start_byte
            && node.end_byte() == end_byte
            && accepted_kinds.contains(&node.kind())
        {
            if selected.is_some() {
                return None;
            }
            selected = Some(node);
        }
        let Some(parent) = node.parent() else {
            break;
        };
        if parent.start_byte() < start_byte || parent.end_byte() > end_byte {
            break;
        }
        node = parent;
    }
    selected
}

fn definition_focus_range(node: Node<'_>) -> Option<(usize, usize)> {
    let mut focus = match node.kind() {
        "member_access_expression" => node.child_by_field_name("name")?,
        "member_expression" => node.child_by_field_name("property")?,
        "conditional_access_expression" => node
            .named_children(&mut node.walk())
            .find_map(|child| child.child_by_field_name("name"))?,
        "element_access_expression" => node.child_by_field_name("subscript")?,
        _ => node,
    };
    while let Some(child) = focus.named_child(0) {
        focus = child;
    }
    (focus.start_byte() < focus.end_byte()).then_some((focus.start_byte(), focus.end_byte()))
}

/// The type operand of a C# `typeof(T)` expression, or of a
/// `typeof(T).AssemblyQualifiedName` / `typeof(T).FullName` read: those
/// `System.Type` members name the type itself, so the string value carries
/// the operand's declaration identity.
fn csharp_type_literal_operand<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let literal = match node.kind() {
        "typeof_expression" => node,
        "member_access_expression" => {
            let name = node.child_by_field_name("name")?;
            if !matches!(
                name.utf8_text(source.as_bytes()).ok()?,
                "AssemblyQualifiedName" | "FullName"
            ) {
                return None;
            }
            let object = expression_target_node(node.child_by_field_name("expression")?);
            (object.kind() == "typeof_expression").then_some(object)?
        }
        _ => return None,
    };
    literal.child_by_field_name("type")
}

/// Resolve a C# type-name node to one exact declaration identity.
fn resolve_csharp_type_name(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
    name: Node<'_>,
    cancellation: Option<&CancellationToken>,
) -> Result<ResolvedValueIdentity, Incompleteness> {
    let request = DefinitionLookupRequest {
        file: file.clone(),
        line: None,
        column: None,
        start_byte: Some(name.start_byte()),
        end_byte: Some(name.end_byte()),
    };
    match resolve_value_identity_with_source(
        analyzer,
        request,
        file.clone(),
        Arc::<str>::from(source),
        cancellation,
    ) {
        Ok(Some(identity)) => Ok(identity),
        Ok(None) => Err(Incompleteness::Content),
        Err(cause) => Err(Incompleteness::Operational(cause)),
    }
}

fn csharp_type_name_terminal_node(mut name: Node<'_>) -> Option<Node<'_>> {
    loop {
        let next = match name.kind() {
            "qualified_name" | "alias_qualified_name" => name
                .child_by_field_name("name")
                .or_else(|| name.named_child(name.named_child_count().saturating_sub(1))),
            "generic_name" => name
                .child_by_field_name("name")
                .or_else(|| name.named_child(0)),
            _ => return Some(name),
        }?;
        name = next;
    }
}

fn record_incomplete(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    incompleteness: Incompleteness,
    file: &ProjectFile,
    reason: String,
) {
    record_incomplete_code(
        diagnostics,
        incompleteness,
        file,
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        reason,
    );
}

fn record_incomplete_code(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    incompleteness: Incompleteness,
    file: &ProjectFile,
    code: CodeQueryDiagnosticCode,
    reason: String,
) {
    let language = crate::analyzer::common::language_for_file(file).config_label();
    let message = brokk_bifrost_core::bounded_prose!("resolved_value: {reason}");
    if let Some(diagnostic) = diagnostics.iter_mut().find(|diagnostic| {
        diagnostic.code == code && diagnostic.language == language && diagnostic.message == message
    }) {
        diagnostic.incompleteness = diagnostic.incompleteness.combine(incompleteness);
        return;
    }
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness,
        related: Vec::new(),
        source: None,
        code,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language,
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_value_exact_range_rejects_ambiguous_ancestors() {
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path().to_path_buf(), "app.py");
        let tree = parse_tree_for_language(&file, Language::Python, "x").unwrap();
        let root = tree.root_node();
        assert!(exact_node(root, 0, 1, &["identifier", "expression_statement"]).is_none());
        assert_eq!(
            exact_node(root, 0, 1, &["identifier"]).unwrap().kind(),
            "identifier"
        );
        assert!(exact_node(root, 0, 0, &["identifier"]).is_none());
    }
}
