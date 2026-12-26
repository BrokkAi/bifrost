#[cfg(test)]
use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
use brokk_bifrost_analysis::analyzer::{
    AnalyzerQueryScope, CodeUnit, IAnalyzer, Language, ProjectFile, Range, resolve_analyzer,
};
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::usages::model::{ImportBinder, ImportKind};
use brokk_bifrost_core::analyzer::usages::reference_site::{
    ResolvedReferenceSite, smallest_named_node_covering,
};
use brokk_bifrost_core::analyzer::usages::resolution_session::{
    BoundedResolution, ResolutionSession,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_core::text_utils::{compute_line_starts, find_line_index_for_offset};
pub(crate) use brokk_bifrost_python::syntax::{
    python_attribute_callee_uses_self_or_cls_bounded,
    python_attribute_names_nested_class_through_current_receiver_bounded,
};
use std::sync::Arc;
#[cfg(test)]
use tree_sitter::Parser;
use tree_sitter::{Node, Tree};

use crate::analyzer::PythonAnalyzer;

use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;

pub(crate) fn definition_value_identity(
    analyzer: &dyn IAnalyzer,
    request: &DefinitionLookupRequest,
    file: &ProjectFile,
    source: &str,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ResolvedValueIdentity>, DerivationExecutionCause> {
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer)
        .expect("Python identity hook requires Python analyzer");
    let cancel = cancellation.cloned().unwrap_or_default();
    let mut retained =
        crate::analyzer::python::native_request::definition_lookup::PythonReceiverRequest::open(
            python, &cancel,
        );
    let scope = AnalyzerQueryScope::new(analyzer);
    let Some(tree) = definition_tree(analyzer, scope.token(), file, Language::Python, source)
    else {
        return Ok(None);
    };
    match python_external_value_identity_at_range(
        &mut retained,
        analyzer,
        request,
        file,
        source,
        &tree,
        cancellation,
    )? {
        Some(identity) => Ok(Some(identity)),
        None => python_attribute_value_identity_at_range(
            &mut retained,
            analyzer,
            request,
            file,
            source,
            &tree,
            cancellation,
        ),
    }
}

fn python_attribute_value_identity_at_range(
    retained: &mut crate::analyzer::python::native_request::definition_lookup::PythonReceiverRequest<'_>,
    analyzer: &dyn IAnalyzer,
    request: &DefinitionLookupRequest,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ResolvedValueIdentity>, DerivationExecutionCause> {
    let (Some(start_byte), Some(end_byte)) = (request.start_byte, request.end_byte) else {
        return Ok(None);
    };
    let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
        return Ok(None);
    };
    let Some((terminal_start_byte, terminal_end_byte)) =
        crate::analyzer::python::python_attribute_value_terminal_range(
            python, file, source, start_byte, end_byte,
        )
    else {
        return Ok(None);
    };
    let Some((outcome, _)) = crate::analyzer::python::native_request::definition_lookup::definition_at_range_with_request(retained, analyzer, file, source, tree, terminal_start_byte..terminal_end_byte, cancellation)? else { return Ok(None); };
    match outcome.status {
        DefinitionLookupStatus::Cancelled => return Err(DerivationExecutionCause::Cancelled),
        DefinitionLookupStatus::ExceededBudget(_) => return Err(DerivationExecutionCause::Budget),
        DefinitionLookupStatus::Unavailable | DefinitionLookupStatus::Incomplete => {
            return Err(DerivationExecutionCause::Provider);
        }
        _ => {}
    }
    if outcome.status != DefinitionLookupStatus::Resolved {
        return Ok(None);
    }
    let mut definitions = outcome.definitions;
    definitions.sort_by_key(|definition| definition.declaration_id());
    definitions.dedup_by(|left, right| left.declaration_id() == right.declaration_id());
    let mut modeled = outcome.modeled_definitions;
    modeled.sort_by(|left, right| left.id.cmp(&right.id));
    modeled.dedup_by(|left, right| left.id == right.id);
    Ok(match (definitions.as_slice(), modeled.as_slice()) {
        ([definition], []) => Some(ResolvedValueIdentity {
            kind: ResolvedValueIdentityKind::WorkspaceDeclaration,
            identity: definition.declaration_id().to_string(),
            aliases: Vec::new(),
        }),
        ([], [symbol]) if exact_semantic_model_value_identity(symbol) => {
            Some(ResolvedValueIdentity {
                kind: ResolvedValueIdentityKind::ActiveSemanticModel,
                identity: symbol.id.clone(),
                aliases: symbol.aliases.clone(),
            })
        }
        _ => None,
    })
}

fn python_external_value_identity_at_range(
    retained: &mut crate::analyzer::python::native_request::definition_lookup::PythonReceiverRequest<'_>,
    analyzer: &dyn IAnalyzer,
    request: &DefinitionLookupRequest,
    file: &ProjectFile,
    source: &str,
    tree: &Tree,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<ResolvedValueIdentity>, DerivationExecutionCause> {
    let (Some(start_byte), Some(end_byte)) = (request.start_byte, request.end_byte) else {
        return Ok(None);
    };
    let Some((outcome, _)) =
        crate::analyzer::python::native_request::definition_lookup::definition_at_range_with_request(
            retained,
            analyzer,
            file,
            source,
            tree,
            start_byte..end_byte,
            cancellation,
        )?
    else {
        return Ok(None);
    };
    match outcome.status {
        DefinitionLookupStatus::Cancelled => return Err(DerivationExecutionCause::Cancelled),
        DefinitionLookupStatus::ExceededBudget(_) => return Err(DerivationExecutionCause::Budget),
        DefinitionLookupStatus::Unavailable | DefinitionLookupStatus::Incomplete => {
            return Err(DerivationExecutionCause::Provider);
        }
        _ => {}
    }
    if outcome.status != DefinitionLookupStatus::Resolved
        || !outcome.definitions.is_empty()
        || outcome.lexical_definition.is_some()
    {
        return Ok(None);
    }
    let [symbol] = outcome.modeled_definitions.as_slice() else {
        return Ok(None);
    };
    if symbol.language != Language::Python.config_label()
        || !exact_semantic_model_value_identity(symbol)
    {
        return Ok(None);
    }
    Ok(Some(ResolvedValueIdentity {
        kind: ResolvedValueIdentityKind::ActiveSemanticModel,
        identity: symbol.id.clone(),
        aliases: symbol.aliases.clone(),
    }))
}

pub(crate) fn definition_tree(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    language: Language,
    source: &str,
) -> Option<Tree> {
    // Reuse only the exact analyzer snapshot matching the caller's source.
    if let Some(py) = resolve_analyzer::<PythonAnalyzer>(analyzer)
        && let Some(prepared) = py.prepared_syntax(token, file)
        && prepared.source() == source
    {
        return Some(prepared.tree().clone());
    }
    parse_tree_for_language(file, language, source)
}

use brokk_bifrost_core::analyzer::common::node_source_text as python_slice;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use crate::analyzer::python::lexical_scope::python_lexical_scope_inventory_bounded;

use brokk_bifrost_python::syntax::python_deferred_annotation_identifier_ranges;

use brokk_bifrost_core::analyzer::usages::model::ExportEntry;

use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;

use brokk_bifrost_python::source_support::resolve_module_code_unit;

use brokk_bifrost_python::source_support::{
    module_lookup_may_be_withheld, retain_named_modules_for_importer,
};

use crate::analyzer::python::module_binding_mutation::PythonModuleMutationRequestMemo;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_python::bindings::{
    PythonClassReferenceScope, PythonLexicalNameResolution,
    python_comprehension_binds_name_at_bounded, python_direct_scope_bindings_bounded,
    python_executable_scope_children, python_global_binding_is_untouched_bounded,
    python_type_parameter_binds_name_at_bounded, python_unambiguous_module_class_binding_bounded,
};
use brokk_bifrost_python::imports::{
    PythonImportBinding, PythonImportDetails, python_import_bindings_from_imports_bounded,
    python_import_details, python_import_infos_from_node, python_local_module_alias_path_before,
    resolve_python_module_specifier,
};
#[cfg(test)]
use brokk_bifrost_python::source_facts::PythonModuleMutationFacts;
use brokk_bifrost_python::source_support::PythonSource;
use brokk_bifrost_python::syntax::python_static_value_path_bounded;
#[cfg(test)]
use std::sync::atomic::Ordering;

pub(crate) struct PythonDefinitionProvider<'a> {
    python: &'a PythonAnalyzer,
    session: &'a ResolutionSession,
    module_mutations: Arc<PythonModuleMutationRequestMemo>,
}

impl<'a> PythonDefinitionProvider<'a> {
    pub(crate) fn new(python: &'a PythonAnalyzer, session: &'a ResolutionSession) -> Self {
        Self {
            python,
            session,
            // Choose once, before nested per-base scopes can change the registry.
            module_mutations: python
                .active_query_request_memo::<PythonModuleMutationRequestMemo>()
                .unwrap_or_else(|| python.standalone_request_memo()),
        }
    }

    pub(crate) fn analyzer(&self) -> &PythonAnalyzer {
        self.python
    }

    pub(crate) fn session(&self) -> &ResolutionSession {
        self.session
    }

    fn module_mutation_owner_syntax(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        if !self.scope_step() {
            return None;
        }
        let scope = AnalyzerQueryScope::new(self.python);
        // This read occurs for every owner, including byte-identical memo hits.
        let prepared = self
            .session
            .query(|| self.python.prepared_syntax(scope.token(), file))??;
        if prepared.source() != source || !self.python.indexed_source_matches(file, source) {
            return None;
        }
        self.scope_step().then_some(prepared)
    }

    pub(crate) fn module_binding_unmutated_at_bounded(
        &self,
        file: &ProjectFile,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        name: &str,
        reference: Node<'_>,
    ) -> Option<bool> {
        self.module_binding_unmutated_from_source_bounded(
            file,
            prepared.tree().root_node(),
            prepared.source(),
            name,
            reference,
        )
    }

    fn module_binding_unmutated_from_source_bounded(
        &self,
        file: &ProjectFile,
        root: Node<'_>,
        source: &str,
        name: &str,
        reference: Node<'_>,
    ) -> Option<bool> {
        let prepared = self.module_mutation_owner_syntax(file, source)?;
        let facts = self.module_mutations.facts(&prepared, self.session)?;
        let answer = facts
            .as_ref()?
            .binding_unmutated_at_bounded(root, name, reference, || self.scope_step())?;
        if !self.python.indexed_source_matches(file, source) {
            return None;
        }
        self.scope_step().then_some(answer)
    }

    pub(crate) fn fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        let units = self.session.query_limited_rows(|limit| {
            self.python
                .declaration_candidates_by_fqn_limited(fqn, limit, || {
                    self.session.observe_cancellation()
                })
        });
        brokk_bifrost_core::analyzer::definition_lookup::sort_dedup_units(units)
    }

    pub(crate) fn identifier(&self, identifier: &str) -> Vec<CodeUnit> {
        let units = self.session.query_limited_rows(|limit| {
            self.python
                .declaration_candidates_by_identifier_limited(identifier, limit, || {
                    self.session.observe_cancellation()
                })
        });
        brokk_bifrost_core::analyzer::definition_lookup::sort_dedup_units(units)
    }

    pub(crate) fn file_identifier(&self, file: &ProjectFile, identifier: &str) -> Vec<CodeUnit> {
        self.identifier(identifier)
            .into_iter()
            .filter(|unit| unit.source() == file)
            .collect()
    }

    /// Resolve one module identity through the request session. The source
    /// module surface is path-backed. An incomplete bounded path query must
    /// remain a session stop, not launch an allocating definition fallback.
    ///
    /// `importer` is the file whose import named `module`. Two sibling source
    /// roots can spell one module name, so the root that owns the importer is
    /// what says which of them its import means (#3475); a module no
    /// containing root owns keeps every candidate and therefore no unique
    /// identity, which is the honest answer for an interactive lookup.
    fn module_code_unit(&self, importer: &ProjectFile, module: &str) -> Option<CodeUnit> {
        let candidates = self.module_candidates(module);
        if !self.scope_step() {
            return None;
        }
        self.session.query(|| {
            retain_named_modules_for_importer(self.python, importer, module, candidates, || {
                self.scope_step()
            })
        })?
    }

    fn module_candidates(&self, module: &str) -> Vec<CodeUnit> {
        self.session.query_limited_rows(|limit| {
            self.python
                .module_candidates_by_fqn_limited(module, limit, || {
                    self.session.observe_cancellation()
                })
        })
    }

    pub(crate) fn ranges(&self, unit: &CodeUnit) -> Vec<Range> {
        self.session
            .query_limited_rows(|limit| self.python.ranges_limited(unit, limit))
    }

    /// The import bindings `file` declares, charged as one indexed query.
    fn import_binder(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>>> {
        self.session
            .query(|| self.python.import_binder_of(token, file))
    }

    fn scope_step(&self) -> bool {
        self.session.scope_step()
    }
}

fn python_smallest_named_node_covering_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    node: Node<'tree>,
    start: usize,
    end: usize,
) -> Option<Node<'tree>> {
    brokk_bifrost_core::analyzer::usages::reference_site::smallest_named_node_covering_with_scope(
        node,
        start,
        end,
        || support.scope_step(),
    )
}

fn python_named_children_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    node: Node<'tree>,
) -> Option<Vec<Node<'tree>>> {
    let mut children = Vec::new();
    let mut cursor = node.walk();
    brokk_bifrost_core::analyzer::tree_walk::push_bounded_nodes(
        node.named_children(&mut cursor),
        &mut children,
        || support.scope_step(),
    )
    .then_some(children)
}

pub(crate) fn python_namespace_imported_class_name_bounded(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    expression: Node<'_>,
) -> Option<String> {
    let path = python_static_value_path_bounded(expression, || support.scope_step()).flatten()?;
    if path.len() < 2 {
        return None;
    }
    let local_name = python_slice(path[0], source);
    if local_name.is_empty() {
        return None;
    }
    if let Some(module_path) = python_namespace_imported_module_path_bounded(
        support, token, file, source, root, expression,
    ) {
        return Some(module_path.join("."));
    }
    let mut support_context = support;
    let module_path = python_local_module_alias_path_before(
        expression,
        local_name,
        source,
        &mut support_context,
        |module_expression, support| {
            Ok(python_namespace_imported_module_path_bounded(
                support,
                token,
                file,
                source,
                root,
                module_expression,
            ))
        },
        |support| {
            if support.scope_step() {
                Ok(())
            } else {
                Err(())
            }
        },
    )
    .ok()?;
    let mut canonical = module_path?.to_vec();
    canonical.extend(
        path.into_iter()
            .skip(1)
            .map(|attribute| python_slice(attribute, source).to_owned().into_boxed_str()),
    );
    Some(
        canonical
            .iter()
            .map(Box::as_ref)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn python_namespace_imported_module_path_bounded(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    expression: Node<'_>,
) -> Option<Box<[Box<str>]>> {
    let path = python_static_value_path_bounded(expression, || support.scope_step()).flatten()?;
    let local_name = python_slice(*path.first()?, source);
    if local_name.is_empty()
        || python_namespace_root_shadowed_bounded(support, local_name, expression, source)?
    {
        return None;
    }
    let binder = support.import_binder(token, file)?;
    let binding = binder.bindings.get(local_name)?;
    if binding.kind != ImportKind::Namespace
        || !python_namespace_import_binding_is_unique_bounded(
            support,
            root,
            local_name,
            expression.start_byte(),
            source,
        )?
    {
        return None;
    }
    let mut canonical = binding
        .module_specifier
        .split('.')
        .map(str::to_owned)
        .map(String::into_boxed_str)
        .collect::<Vec<_>>();
    canonical.extend(
        path.into_iter()
            .skip(1)
            .map(|attribute| python_slice(attribute, source).to_owned().into_boxed_str()),
    );
    Some(canonical.into_boxed_slice())
}

/// Prove one imported external symbol's owner and member without requiring a
/// call node. Decorator applications have an implicit argument, so their bare
/// callee must use the same import and shadowing proofs as explicit calls.
pub(crate) fn python_external_imported_symbol_bounded(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    expression: Node<'_>,
) -> Option<(String, String)> {
    if !support.python.indexed_source_matches(file, source) {
        return None;
    }
    if let Some(selected) =
        python_local_imported_symbol_bounded(support, token, file, source, root, expression)?
    {
        return selected
            .external_symbol_bounded(support)
            .filter(|_| support.python.indexed_source_matches(file, source));
    }
    let path = python_static_value_path_bounded(expression, || support.scope_step()).flatten()?;
    let local_name = python_slice(*path.first()?, source);
    if !support
        .module_binding_unmutated_from_source_bounded(file, root, source, local_name, expression)?
    {
        return None;
    }
    let binder = support.import_binder(token, file)?;
    let binding = binder.bindings.get(local_name)?;
    let (module, member) = match binding.kind {
        ImportKind::Named if path.len() == 1 => (
            binding.module_specifier.clone(),
            binding.imported_name.as_ref()?.clone(),
        ),
        ImportKind::Namespace if path.len() >= 2 => {
            let mut module = binding.module_specifier.clone();
            if path.len() > 2 {
                python_complete_external_module(support, &module)?;
                for segment in &path[1..path.len() - 1] {
                    module.push('.');
                    module.push_str(python_slice(*segment, source));
                    python_complete_external_module(support, &module)?;
                }
            }
            (module, python_slice(*path.last()?, source).to_owned())
        }
        ImportKind::Named if path.len() >= 2 => {
            // A from-import can bind a submodule alias. Every additional
            // attribute before the callable must also be an activated,
            // complete module; otherwise a dotted value chain could borrow a
            // package identity from its spelling.
            let imported_name = binding.imported_name.as_ref()?;
            let mut module = format!("{}.{imported_name}", binding.module_specifier);
            python_complete_external_module(support, &module)?;
            for segment in &path[1..path.len() - 1] {
                module.push('.');
                module.push_str(python_slice(*segment, source));
                python_complete_external_module(support, &module)?;
            }
            (module, python_slice(*path.last()?, source).to_owned())
        }
        _ => return None,
    };
    if local_name.is_empty()
        || python_namespace_root_shadowed_bounded(support, local_name, expression, source)?
    {
        return None;
    }
    // An activated external model cannot stand in for a workspace module with
    // the same name, even when that module does not declare the requested member.
    let unique = python_import_binding_is_unique_bounded(
        support,
        root,
        local_name,
        expression.start_byte(),
        source,
    )?;
    if !unique
        && (!python_import_binding_is_unique_without_wildcards_bounded(
            support,
            root,
            local_name,
            expression.start_byte(),
            source,
        )? || !python_wildcard_imports_reexport_same_external_bounded(
            support, token, file, local_name, &module, &member,
        )?)
    {
        return None;
    }
    if !python_external_model_namespace_available(support, &module, &member)
        || !support.python.indexed_source_matches(file, source)
    {
        return None;
    }
    Some((module, member))
}

/// A model cannot replace a workspace module/member whose source does not
/// establish the requested external class object.
pub(crate) fn python_external_model_namespace_available(
    support: &PythonDefinitionProvider<'_>,
    module: &str,
    member: &str,
) -> bool {
    support.module_candidates(module).is_empty()
        && support.fqn(module).is_empty()
        && support.fqn(&format!("{module}.{member}")).is_empty()
        && support.scope_step()
        && support
            .session
            .query(|| {
                !module_lookup_may_be_withheld(support.python, module, || support.scope_step())
            })
            .unwrap_or(false)
}

fn python_complete_external_module(
    support: &PythonDefinitionProvider<'_>,
    module: &str,
) -> Option<()> {
    let overlay = support.python.semantic_model_overlay_read().published()?;
    let matched = overlay.symbols_named_for(module, "python");
    let [symbol] = matched.records.as_slice() else {
        return None;
    };
    if matched.disposition
        != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayDisposition::Unique
        || symbol.kind
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Module
        || symbol.language != brokk_bifrost_core::analyzer::model::Language::Python.config_label()
        || symbol.qualified_name != module
        || symbol.provenance.ambiguous
        || symbol.provenance.completeness
            != brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness::Complete
    {
        return None;
    }
    let workspace_modules = support
        .session
        .query(|| support.python.path_module_fqn(module))??;
    if !workspace_modules.is_empty() || !support.fqn(module).is_empty() || !support.scope_step() {
        return None;
    }
    if support
        .session
        .query(|| module_lookup_may_be_withheld(support.python, module, || support.scope_step()))?
    {
        return None;
    }
    Some(())
}

fn python_namespace_root_shadowed_bounded(
    support: &PythonDefinitionProvider<'_>,
    name: &str,
    reference: Node<'_>,
    source: &str,
) -> Option<bool> {
    if python_comprehension_binds_name_at_bounded(name, reference, source, || support.scope_step())?
        || python_type_parameter_binds_name_at_bounded(name, reference, source, || {
            support.scope_step()
        })?
    {
        return Some(true);
    }
    let mut current = reference;
    let mut crossed_callable_body = false;
    while let Some(parent) = current.parent() {
        if !support.scope_step() {
            return None;
        }
        let body = parent.child_by_field_name("body");
        let inside_body = body.is_some_and(|body| {
            body.start_byte() <= reference.start_byte() && reference.end_byte() <= body.end_byte()
        });
        if inside_body && matches!(parent.kind(), "function_definition" | "lambda") {
            let inventory =
                python_lexical_scope_inventory_bounded(parent, source, || support.scope_step())?;
            let resolution =
                inventory.name_resolution_at_bounded(name, reference, || support.scope_step())?;
            if resolution == PythonLexicalNameResolution::Global {
                return Some(!python_global_binding_is_untouched_bounded(
                    name,
                    reference,
                    parent,
                    source,
                    || support.scope_step(),
                )?);
            }
            if inventory
                .has_runtime_callable_binding_at_bounded(name, reference, || support.scope_step())?
                || matches!(
                    resolution,
                    PythonLexicalNameResolution::Local | PythonLexicalNameResolution::Nonlocal
                )
            {
                return Some(true);
            }
            crossed_callable_body = true;
        } else if parent.kind() == "class_definition" && !crossed_callable_body && inside_body {
            let class_scope =
                PythonClassReferenceScope::new_bounded(parent, reference, || support.scope_step())?;
            let inventory = class_scope.collect_bounded(source, || support.scope_step())?;
            let resolution =
                inventory.name_resolution_at_bounded(name, reference, || support.scope_step())?;
            if resolution == PythonLexicalNameResolution::Global {
                return Some(!python_global_binding_is_untouched_bounded(
                    name,
                    reference,
                    parent,
                    source,
                    || support.scope_step(),
                )?);
            }
            if resolution == PythonLexicalNameResolution::Nonlocal
                || class_scope.binds_name_bounded(name, source, || support.scope_step())?
            {
                return Some(true);
            }
            // Nested classes do not capture their enclosing class namespace.
            crossed_callable_body = true;
        }
        current = parent;
    }
    Some(false)
}

fn python_import_binding_is_unique_bounded(
    support: &PythonDefinitionProvider<'_>,
    root: Node<'_>,
    name: &str,
    reference_start: usize,
    source: &str,
) -> Option<bool> {
    let mut matched_import = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !support.scope_step() {
            return None;
        }
        if node.kind() == "wildcard_import" {
            return Some(false);
        }
        for direct in python_direct_scope_bindings_bounded(node, source, || support.scope_step())? {
            if python_slice(direct.declaration, source) != name {
                continue;
            }
            let mut declaration = direct.declaration;
            while !matches!(
                declaration.kind(),
                "import_statement" | "import_from_statement"
            ) {
                let Some(parent) = declaration.parent() else {
                    return Some(false);
                };
                if parent.kind() == "module" {
                    return Some(false);
                }
                declaration = parent;
            }
            if declaration
                .parent()
                .is_none_or(|parent| parent.kind() != "module")
                || declaration.start_byte() > reference_start
                || matched_import
            {
                return Some(false);
            }
            matched_import = true;
        }
        for child in python_executable_scope_children(node)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            stack.push(child);
        }
    }
    Some(matched_import)
}

/// Prove a namespace local is imported only by top-level imports that Python
/// binds to the same unaliased root. Repeating `import pkg` before or after
/// `import pkg.sub` still binds the same namespace root; the dotted import
/// facts below retain the longer path needed to qualify a class reference.
fn python_namespace_import_binding_is_unique_bounded(
    support: &PythonDefinitionProvider<'_>,
    root: Node<'_>,
    name: &str,
    reference_start: usize,
    source: &str,
) -> Option<bool> {
    let mut declarations = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !support.scope_step() {
            return None;
        }
        if node.kind() == "wildcard_import" {
            return Some(false);
        }
        for direct in python_direct_scope_bindings_bounded(node, source, || support.scope_step())? {
            if python_slice(direct.declaration, source) != name {
                continue;
            }
            let mut declaration = direct.declaration;
            while !matches!(
                declaration.kind(),
                "import_statement" | "import_from_statement"
            ) {
                let Some(parent) = declaration.parent() else {
                    return Some(false);
                };
                if parent.kind() == "module" {
                    return Some(false);
                }
                declaration = parent;
            }
            if declaration
                .parent()
                .is_none_or(|parent| parent.kind() != "module")
                || declaration.start_byte() > reference_start
            {
                return Some(false);
            }
            if !declarations
                .iter()
                .any(|existing: &Node<'_>| existing.id() == declaration.id())
            {
                declarations.push(declaration);
            }
        }
        let excluded_body = matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        )
        .then(|| node.child_by_field_name("body").map(|body| body.id()))
        .flatten();
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            if Some(child.id()) != excluded_body {
                stack.push(child);
            }
        }
    }
    if declarations.is_empty() {
        return Some(false);
    }
    let repeated_declarations = declarations.len() > 1;
    for declaration in declarations {
        let matching = python_import_infos_from_node(declaration, source)
            .into_iter()
            .filter(|import| import.local_name() == Some(name))
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Some(false);
        }
        if matching.len() == 1 && !repeated_declarations {
            continue;
        }
        if declaration.kind() != "import_statement"
            || matching.iter().any(|import| {
                import.alias.is_some()
                    || import.path.as_ref().is_none_or(|path| {
                        path.kind
                    != Some(
                        brokk_bifrost_core::analyzer::model::StructuredImportPathKind::Namespace,
                    )
                    || path.segments.first().is_none_or(|root| root != name)
                    })
            })
        {
            return Some(false);
        }
    }
    Some(true)
}

/// Whether the explicit import remains the same external binding through every
/// workspace wildcard import in the module. A wildcard is open evidence unless
/// its structured export surface proves that it reexports this exact symbol.
fn python_wildcard_imports_reexport_same_external_bounded(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    local_name: &str,
    expected_module: &str,
    expected_member: &str,
) -> Option<bool> {
    let imports = support
        .session
        .query(|| support.python.import_info_of(token, file))?;
    let mut saw_wildcard = false;
    for import in imports.iter().filter(|import| import.is_wildcard) {
        let Some(PythonImportDetails::FromImport {
            module,
            wildcard: true,
            ..
        }) = python_import_details(import)
        else {
            return Some(false);
        };
        let Some(module) = resolve_python_module_specifier(support.python.project(), file, &module)
        else {
            return Some(false);
        };
        let Some(module_unit) = support
            .session
            .query(|| resolve_module_code_unit(support.python, Some(file), &module))?
        else {
            return Some(false);
        };
        let exports = support
            .session
            .query(|| support.python.export_index_of(token, module_unit.source()))?;
        if !exports.reexport_stars.is_empty()
            || !matches!(
                exports.exports_by_name.get(local_name),
                Some(ExportEntry::ReexportedNamed {
                    module_specifier,
                    imported_name,
                }) if module_specifier == expected_module && imported_name == expected_member
            )
        {
            return Some(false);
        }
        saw_wildcard = true;
    }
    Some(saw_wildcard)
}

/// The ordinary import uniqueness check rejects every wildcard. This variant
/// proves the explicit binding independently so the caller can validate each
/// wildcard's actual export through `ExportIndex` instead of treating unrelated
/// stars as an automatic shadow.
fn python_import_binding_is_unique_without_wildcards_bounded(
    support: &PythonDefinitionProvider<'_>,
    root: Node<'_>,
    name: &str,
    reference_start: usize,
    source: &str,
) -> Option<bool> {
    let mut matched_import = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !support.scope_step() {
            return None;
        }
        if node.kind() == "wildcard_import" {
            continue;
        }
        for direct in python_direct_scope_bindings_bounded(node, source, || support.scope_step())? {
            if python_slice(direct.declaration, source) != name {
                continue;
            }
            let mut declaration = direct.declaration;
            while !matches!(
                declaration.kind(),
                "import_statement" | "import_from_statement"
            ) {
                let Some(parent) = declaration.parent() else {
                    return Some(false);
                };
                if parent.kind() == "module" {
                    return Some(false);
                }
                declaration = parent;
            }
            if declaration
                .parent()
                .is_none_or(|parent| parent.kind() != "module")
                || declaration.start_byte() > reference_start
                || matched_import
            {
                return Some(false);
            }
            matched_import = true;
        }
        let excluded_body = matches!(
            node.kind(),
            "function_definition" | "class_definition" | "lambda"
        )
        .then(|| node.child_by_field_name("body").map(|body| body.id()))
        .flatten();
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            if Some(child.id()) != excluded_body {
                stack.push(child);
            }
        }
    }
    Some(matched_import)
}

pub(crate) fn python_class_candidate_for_name(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    site: Node<'_>,
    name: &str,
) -> Option<CodeUnit> {
    python_class_candidate_for_name_with_import_admission(
        support,
        token,
        file,
        source,
        site,
        name,
        |_, _, _| Some(true),
    )
}

fn python_class_candidate_for_name_with_import_admission(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    site: Node<'_>,
    name: &str,
    mut admit_export: impl FnMut(
        &ProjectFile,
        &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        &str,
    ) -> Option<bool>,
) -> Option<CodeUnit> {
    if name.is_empty() {
        return None;
    }
    let mut file_candidates = support
        .file_identifier(file, name)
        .into_iter()
        .filter(CodeUnit::is_class)
        .collect::<Vec<_>>();
    file_candidates.retain(|candidate| {
        python_same_file_class_visible_at(support, source, site, candidate).unwrap_or(false)
    });
    if let Some(candidate) = unique_python_candidate(file_candidates) {
        return Some(candidate);
    }
    // A same-file declaration shadows an import, so the binder is consulted only
    // after the file's own classes cannot answer the name.
    if let Some(candidate) = python_imported_class_candidate_with_admission(
        support,
        token,
        file,
        source,
        site,
        name,
        &mut admit_export,
    ) {
        return Some(candidate);
    }
    if !name.contains('.') {
        return None;
    }
    let exact_candidates = support
        .fqn(name)
        .into_iter()
        .filter(CodeUnit::is_class)
        .collect::<Vec<_>>();
    unique_python_candidate(exact_candidates)
}

/// The class an imported local name binds to.
///
/// A named import may point directly at a class declaration or at a package
/// facade that re-exports it. Resolve that structured export identity before
/// applying the uniqueness/class gate. Namespace imports name modules, not
/// class declarations.
fn python_imported_class_candidate_with_admission(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    site: Node<'_>,
    name: &str,
    admit_export: impl FnMut(
        &ProjectFile,
        &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        &str,
    ) -> Option<bool>,
) -> Option<CodeUnit> {
    let binder = support.import_binder(token, file)?;
    let binding = binder.bindings.get(name)?;
    if binding.kind != ImportKind::Named || !support.python.indexed_source_matches(file, source) {
        return None;
    }
    let imported = binding.imported_name.as_ref()?;
    let mut root = site;
    while let Some(parent) = root.parent() {
        if !support.scope_step() {
            return None;
        }
        root = parent;
    }
    if !python_import_binding_is_unique_bounded(support, root, name, site.start_byte(), source)? {
        return None;
    }
    python_imported_class_from_module_with_admission(
        support,
        token,
        file,
        binding.module_specifier.clone(),
        imported.clone(),
        admit_export,
    )
}

fn python_imported_class_from_module_with_admission(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    importer: &ProjectFile,
    mut module: String,
    mut imported_name: String,
    mut admit_export: impl FnMut(
        &ProjectFile,
        &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        &str,
    ) -> Option<bool>,
) -> Option<CodeUnit> {
    let mut importer = importer.clone();
    let mut visited = HashSet::default();

    loop {
        if !support.scope_step() || !visited.insert((module.clone(), imported_name.clone())) {
            return None;
        }
        let module_unit = support.module_code_unit(&importer, &module)?;
        let prepared = support
            .session
            .query(|| support.python.prepared_syntax(token, module_unit.source()))??;
        if !matches!(prepared.backing(), PreparedSyntaxSource::Indexed(_))
            || !support
                .python
                .indexed_source_matches(module_unit.source(), prepared.source())
        {
            return None;
        }
        let target_root = prepared.tree().root_node();
        let target_source = prepared.source();
        // Runtime imports require mutation admission at every actual owner;
        // ordinary navigation retains its declaration-based export contract.
        if !admit_export(module_unit.source(), &prepared, &imported_name)? {
            return None;
        }
        let target_binder = support.import_binder(token, module_unit.source())?;

        if let Some(target_binding) = target_binder.bindings.get(&imported_name) {
            // A facade hop is safe only when the target module's complete
            // module-scope inventory proves one unconditional named import.
            // The ordinary binder is collapsed and therefore cannot establish
            // source order or reject a conditional/rebound import by itself.
            if target_binding.kind != ImportKind::Named
                || !python_import_binding_is_unique_bounded(
                    support,
                    target_root,
                    &imported_name,
                    usize::MAX,
                    target_source,
                )?
                || !support
                    .python
                    .indexed_source_matches(module_unit.source(), target_source)
            {
                return None;
            }
            importer = module_unit.source().clone();
            module = target_binding.module_specifier.clone();
            imported_name = target_binding.imported_name.as_ref()?.clone();
            continue;
        }

        // No import means this module must provide exactly one unconditional
        // class declaration. Keep all indexed declarations through the
        // uniqueness check so a class/function collision cannot be treated as
        // a type proof.
        if !python_unambiguous_module_class_binding_bounded(
            target_root,
            target_source,
            &imported_name,
            || support.scope_step(),
        )? {
            return None;
        }
        // The module's own module-scope inventory has already proven one
        // unconditional binding for this name, so the indexed lookup only has
        // to hand back that declaration's unit. Two sibling roots can share
        // one module FQN, so the uniqueness question is which declaration
        // *this* module file owns, not how many the workspace spells that way.
        let fqn = format!("{}.{}", module_unit.fq_name(), imported_name);
        let candidate = unique_python_candidate(
            support
                .fqn(&fqn)
                .into_iter()
                .filter(|candidate| candidate.source() == module_unit.source())
                .collect(),
        )?;
        if !support
            .python
            .indexed_source_matches(module_unit.source(), prepared.source())
        {
            return None;
        }
        return candidate.is_class().then_some(candidate);
    }
}

#[derive(Clone, Copy)]
struct PythonReferenceVisibility<'tree> {
    class_scope: Option<Node<'tree>>,
    deferred_body: bool,
}

#[derive(Clone, Copy)]
enum PythonClassDeclarationScope<'tree> {
    Module,
    Class(Node<'tree>),
    Other,
}

#[derive(Clone, Copy)]
enum PythonDeclarationScope<'tree> {
    Module,
    Class(Node<'tree>),
    Function,
    Other,
}

fn python_same_file_class_visible_at(
    support: &PythonDefinitionProvider<'_>,
    source: &str,
    site: Node<'_>,
    candidate: &CodeUnit,
) -> Option<bool> {
    let visibility = python_reference_visibility_bounded(support, site)?;
    let declaration = python_class_node_for_candidate_bounded(support, source, site, candidate)?;
    if !visibility.deferred_body && declaration.start_byte() > site.start_byte() {
        return Some(false);
    }
    let declaration_scope = python_class_declaration_scope_bounded(support, declaration)?;
    let visible = match declaration_scope {
        PythonClassDeclarationScope::Module => {
            let mut root = site;
            while let Some(parent) = root.parent() {
                if !support.scope_step() {
                    return None;
                }
                root = parent;
            }
            python_unambiguous_module_class_binding_bounded(
                root,
                source,
                candidate.identifier(),
                || support.scope_step(),
            )?
        }
        PythonClassDeclarationScope::Class(scope) => visibility
            .class_scope
            .is_some_and(|visible| visible == scope),
        PythonClassDeclarationScope::Other => false,
    };
    Some(visible)
}

fn python_reference_visibility_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    site: Node<'tree>,
) -> Option<PythonReferenceVisibility<'tree>> {
    let site_start = site.start_byte();
    let site_end = site.end_byte();
    let mut class_scope = None;
    let mut current = site;
    while let Some(parent) = current.parent() {
        if !support.scope_step() {
            return None;
        }
        if matches!(parent.kind(), "function_definition" | "lambda")
            && parent
                .child_by_field_name("body")
                .is_some_and(|body| body.start_byte() <= site_start && site_end <= body.end_byte())
        {
            return Some(PythonReferenceVisibility {
                class_scope: None,
                deferred_body: true,
            });
        }
        if class_scope.is_none() && parent.kind() == "class_definition" {
            class_scope = Some(parent);
        }
        current = parent;
    }
    Some(PythonReferenceVisibility {
        class_scope,
        deferred_body: false,
    })
}

fn python_class_node_for_candidate_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    source: &str,
    site: Node<'tree>,
    candidate: &CodeUnit,
) -> Option<Node<'tree>> {
    python_declaration_node_for_candidate_bounded(
        support,
        source,
        site,
        candidate,
        "class_definition",
    )
}

fn python_declaration_node_for_candidate_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    source: &str,
    site: Node<'tree>,
    candidate: &CodeUnit,
    declaration_kind: &str,
) -> Option<Node<'tree>> {
    let mut root = site;
    while let Some(parent) = root.parent() {
        if !support.scope_step() {
            return None;
        }
        root = parent;
    }
    for range in support.ranges(candidate) {
        if range.start_byte >= range.end_byte || range.end_byte > source.len() {
            continue;
        }
        let Some(mut node) = python_smallest_named_node_covering_bounded(
            support,
            root,
            range.start_byte,
            range.end_byte,
        ) else {
            continue;
        };
        loop {
            if node.kind() == declaration_kind
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| python_slice(name, source) == candidate.identifier())
            {
                return Some(node);
            }
            if node.kind() == "decorated_definition" {
                for child in python_named_children_bounded(support, node)? {
                    if child.kind() == declaration_kind
                        && child.child_by_field_name("name").is_some_and(|name| {
                            python_slice(name, source) == candidate.identifier()
                        })
                    {
                        return Some(child);
                    }
                }
            }
            let Some(parent) = node.parent() else {
                break;
            };
            if !support.scope_step() {
                return None;
            }
            node = parent;
        }
    }
    None
}

fn python_class_declaration_scope_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    declaration: Node<'tree>,
) -> Option<PythonClassDeclarationScope<'tree>> {
    match python_declaration_scope_bounded(support, declaration)? {
        PythonDeclarationScope::Module => Some(PythonClassDeclarationScope::Module),
        PythonDeclarationScope::Class(owner) => Some(PythonClassDeclarationScope::Class(owner)),
        PythonDeclarationScope::Function | PythonDeclarationScope::Other => {
            Some(PythonClassDeclarationScope::Other)
        }
    }
}

fn python_declaration_scope_bounded<'tree>(
    support: &PythonDefinitionProvider<'_>,
    declaration: Node<'tree>,
) -> Option<PythonDeclarationScope<'tree>> {
    let mut current = declaration;
    while let Some(parent) = current.parent() {
        if !support.scope_step() {
            return None;
        }
        match parent.kind() {
            "module" => return Some(PythonDeclarationScope::Module),
            "class_definition" => return Some(PythonDeclarationScope::Class(parent)),
            "function_definition" | "lambda" => {
                return Some(PythonDeclarationScope::Function);
            }
            "decorated_definition" => current = parent,
            "if_statement" | "for_statement" | "while_statement" | "try_statement"
            | "with_statement" | "match_statement" | "case_clause" => {
                return Some(PythonDeclarationScope::Other);
            }
            _ => current = parent,
        }
    }
    Some(PythonDeclarationScope::Other)
}

fn unique_python_candidate(mut candidates: Vec<CodeUnit>) -> Option<CodeUnit> {
    sort_units(&mut candidates);
    candidates.dedup();
    (candidates.len() == 1).then(|| candidates.remove(0))
}

fn python_nearest_enclosing_callable<'tree>(
    node: Node<'tree>,
    mut scope_step: impl FnMut() -> bool,
    mut accepts: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    let mut parent = node.parent();
    while let Some(candidate) = parent {
        if !scope_step() {
            return None;
        }
        if matches!(candidate.kind(), "function_definition" | "lambda") && accepts(candidate) {
            return Some(candidate);
        }
        parent = candidate.parent();
    }
    None
}

/// Restore the exact synthetic identifier selected inside a deferred annotation.
///
/// Tree-sitter represents the contents of `"Widget | Gadget"` as one
/// `string_content` leaf. The generic reference-site resolver therefore widens
/// either structured occurrence range to that whole leaf, even though the
/// Python adapter has parsed and validated two distinct identifier ranges
/// inside it. Narrow only ranges reproduced by that structured parser; ordinary
/// strings and arbitrary subranges retain the generic fail-closed behavior.
pub(crate) fn python_site_for_focus(
    mut site: ResolvedReferenceSite,
    tree: &Tree,
    source: &str,
    requested_start: Option<usize>,
    requested_end: Option<usize>,
) -> ResolvedReferenceSite {
    let (Some(start), Some(end)) = (requested_start, requested_end) else {
        return site;
    };
    let Some(node) = smallest_named_node_covering(tree.root_node(), start, end) else {
        return site;
    };
    if node.kind() != "string_content" {
        return site;
    }
    let Some(string) = node.parent() else {
        return site;
    };
    let exact_deferred_identifier =
        python_deferred_annotation_identifier_ranges(string, source, None).is_some_and(|ranges| {
            ranges
                .iter()
                .any(|range| range.start_byte == start && range.end_byte == end)
        });
    if !exact_deferred_identifier {
        return site;
    }
    let Some(text) = source.get(start..end) else {
        return site;
    };
    let line_starts = compute_line_starts(source);
    site.text = text.to_owned();
    site.range = Range {
        start_byte: start,
        end_byte: end,
        start_line: find_line_index_for_offset(&line_starts, start) + 1,
        end_line: find_line_index_for_offset(&line_starts, end.saturating_sub(1)) + 1,
    };
    site.focus_start_byte = start;
    site.focus_end_byte = end;
    site
}

/// An import path is not yet a class or callable declaration proof.
pub(crate) struct PythonImportedSymbolSelection {
    pub(crate) module: Vec<String>,
    pub(crate) member: String,
    import_kind: brokk_bifrost_core::analyzer::model::StructuredImportPathKind,
    // Selected structured namespace segments consumed before the final member.
    consumed_attributes: usize,
    requires_imported_module: bool,
}

impl PythonImportedSymbolSelection {
    /// Import selection alone cannot turn an imported value into a module.
    /// Share the original external intermediate-module admission across local
    /// class bases, decorators and other exact imported-symbol consumers.
    pub(crate) fn external_symbol_bounded(
        self,
        support: &PythonDefinitionProvider<'_>,
    ) -> Option<(String, String)> {
        let first_module = match self.import_kind {
            brokk_bifrost_core::analyzer::model::StructuredImportPathKind::ImportFrom
                if self.requires_imported_module =>
            {
                Some(self.module.len())
            }
            brokk_bifrost_core::analyzer::model::StructuredImportPathKind::Namespace
                if self.consumed_attributes > 0 =>
            {
                Some(self.module.len().checked_sub(self.consumed_attributes)?)
            }
            _ => None,
        };
        if let Some(first) = first_module {
            for end in first..=self.module.len() {
                if !support.scope_step() {
                    return None;
                }
                python_complete_external_module(support, &self.module[..end].join("."))?;
            }
        }
        let module = self.module.join(".");
        python_external_model_namespace_available(support, &module, &self.member)
            .then_some((module, self.member))
    }
}

enum PythonFunctionImportSelection<'a> {
    Selected(&'a PythonImportBinding),
    NotLocal,
    Blocked,
}

/// Shared import-binding proof for a selected expression, before source or
/// external declaration admission. None is a stopped walk, not an empty proof.
pub(crate) fn python_local_imported_symbol_bounded(
    support: &PythonDefinitionProvider<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    root: Node<'_>,
    expression: Node<'_>,
) -> Option<Option<PythonImportedSymbolSelection>> {
    if !support.python.indexed_source_matches(file, source) {
        return None;
    }
    let Some(path) =
        python_static_value_path_bounded(expression, || support.scope_step()).flatten()
    else {
        return if support.session.observe_cancellation() {
            Some(None)
        } else {
            None
        };
    };
    let reference = *path.first()?;
    // Module/class-body-only references keep their existing module gates;
    // no function-local import projection is needed for that route.
    let owner = python_nearest_enclosing_callable(
        reference,
        || support.scope_step(),
        |candidate| {
            candidate.child_by_field_name("body").is_some_and(|body| {
                body.start_byte() <= reference.start_byte()
                    && reference.end_byte() <= body.end_byte()
            })
        },
    );
    if owner.is_none() {
        return if support.session.observe_cancellation() {
            Some(None)
        } else {
            None
        };
    }
    let imports = support
        .session
        .query(|| support.python.import_info_of(token, file))?;
    let bindings =
        python_import_bindings_from_imports_bounded(&imports, root, source.len(), || {
            support.scope_step()
        })?;
    let binding = match python_visible_function_import_binding_bounded(
        &bindings,
        python_slice(reference, source),
        reference,
        source,
        || support.scope_step(),
    )? {
        PythonFunctionImportSelection::Selected(binding) => binding,
        PythonFunctionImportSelection::NotLocal | PythonFunctionImportSelection::Blocked => {
            return Some(None);
        }
    };
    let selected =
        python_imported_symbol_for_binding_bounded(binding, &path, &imports, source, || {
            support.scope_step()
        });
    if !support.python.indexed_source_matches(file, source) {
        return None;
    }
    if !support.session.observe_cancellation() {
        return None;
    }
    Some(selected)
}

fn python_imported_symbol_for_binding_bounded(
    binding: &PythonImportBinding,
    path: &[Node<'_>],
    imports: &[brokk_bifrost_core::analyzer::model::ImportInfo],
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<PythonImportedSymbolSelection> {
    let local_name = python_slice(*path.first()?, source);
    let final_segment = python_slice(*path.last()?, source);
    // A bare name is the imported binding itself; a dotted path names exactly
    // one member after the namespace segments the binding consumed.
    let selects_one_member = if path.len() == 1 {
        binding.consumed_attributes == 0
    } else {
        path.len() == binding.consumed_attributes + 2
    };
    if !selects_one_member {
        return None;
    }
    let mut matched = None;
    for import in imports {
        if !scope_step() {
            return None;
        }
        let Some(import_path) = &import.path else {
            continue;
        };
        for _ in &import_path.segments {
            if !scope_step() {
                return None;
            }
        }
        if import_path.declaration_start_byte == binding.start_byte
            && import_path.render_segments(".") == binding.qualified_name
            && import.local_name() == Some(local_name)
        {
            if matched.is_some() {
                return None;
            }
            matched = Some(import_path);
        }
    }
    let import = matched?;
    // An unaliased dotted namespace import consumes those exact receiver
    // segments, not any receiver prefix of the same length. Aliases consume
    // no attributes; their local token was checked against ImportInfo above.
    if binding.consumed_attributes > 0 {
        if import.kind
            != Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::Namespace)
            || import.segments.len() != binding.consumed_attributes + 1
        {
            return None;
        }
        for (node, segment) in path.iter().zip(&import.segments) {
            if !scope_step() || python_slice(*node, source) != segment {
                return None;
            }
        }
    }
    if path.len() == 1
        && import.kind
            != Some(brokk_bifrost_core::analyzer::model::StructuredImportPathKind::ImportFrom)
    {
        return None;
    }
    let (module, member) = if path.len() == 1 {
        let (member, module) = import.segments.split_last()?;
        (module.to_vec(), member.clone())
    } else {
        (import.segments.clone(), final_segment.to_owned())
    };
    if !scope_step() {
        return None;
    }
    Some(PythonImportedSymbolSelection {
        module,
        member,
        import_kind: import.kind?,
        consumed_attributes: binding.consumed_attributes,
        requires_imported_module: path.len() > 1,
    })
}

fn python_visible_function_import_binding_bounded<'a>(
    bindings: &'a [PythonImportBinding],
    local_name: &str,
    reference: Node<'_>,
    source: &str,
    mut scope_step: impl FnMut() -> bool,
) -> Option<PythonFunctionImportSelection<'a>> {
    use brokk_bifrost_core::analyzer::tree_walk::{
        WalkControl, try_walk_named_tree_preorder_with_parent,
    };
    if python_comprehension_binds_name_at_bounded(local_name, reference, source, &mut scope_step)?
        || python_type_parameter_binds_name_at_bounded(
            local_name,
            reference,
            source,
            &mut scope_step,
        )?
    {
        return Some(PythonFunctionImportSelection::Blocked);
    }
    let mut current = reference;
    let mut crossed_callable = false;
    let mut crossed_class_namespace = false;
    while let Some(parent) = current.parent() {
        if !scope_step() {
            return None;
        }
        let inside_body = parent.child_by_field_name("body").is_some_and(|body| {
            body.start_byte() <= reference.start_byte() && reference.end_byte() <= body.end_byte()
        });
        if parent.kind() == "class_definition"
            && inside_body
            && !crossed_callable
            && !crossed_class_namespace
        {
            let class_scope =
                PythonClassReferenceScope::new_bounded(parent, reference, &mut scope_step)?;
            let inventory = class_scope.collect_bounded(source, &mut scope_step)?;
            match inventory.name_resolution_at_bounded(local_name, reference, &mut scope_step)? {
                PythonLexicalNameResolution::Global => {
                    return Some(
                        if python_global_binding_is_untouched_bounded(
                            local_name,
                            reference,
                            parent,
                            source,
                            &mut scope_step,
                        )? {
                            PythonFunctionImportSelection::NotLocal
                        } else {
                            PythonFunctionImportSelection::Blocked
                        },
                    );
                }
                PythonLexicalNameResolution::Nonlocal | PythonLexicalNameResolution::Local => {
                    return Some(PythonFunctionImportSelection::Blocked);
                }
                PythonLexicalNameResolution::Unbound => {
                    if class_scope.binds_name_bounded(local_name, source, &mut scope_step)? {
                        return Some(PythonFunctionImportSelection::Blocked);
                    }
                    // A nested class does not capture an outer class namespace.
                    crossed_class_namespace = true;
                }
            }
        } else if inside_body && matches!(parent.kind(), "function_definition" | "lambda") {
            let inventory =
                python_lexical_scope_inventory_bounded(parent, source, &mut scope_step)?;
            match inventory.name_resolution_at_bounded(local_name, reference, &mut scope_step)? {
                PythonLexicalNameResolution::Global => {
                    return Some(
                        if python_global_binding_is_untouched_bounded(
                            local_name,
                            reference,
                            parent,
                            source,
                            &mut scope_step,
                        )? {
                            PythonFunctionImportSelection::NotLocal
                        } else {
                            PythonFunctionImportSelection::Blocked
                        },
                    );
                }
                PythonLexicalNameResolution::Nonlocal => {
                    return Some(PythonFunctionImportSelection::Blocked);
                }
                PythonLexicalNameResolution::Unbound => crossed_callable = true,
                PythonLexicalNameResolution::Local => {
                    if crossed_callable {
                        return Some(PythonFunctionImportSelection::Blocked);
                    }
                    let Some(declaration) = inventory.unique_import_declaration_bounded(
                        local_name,
                        reference,
                        &mut scope_step,
                    )?
                    else {
                        return Some(PythonFunctionImportSelection::Blocked);
                    };
                    let mut selected = None;
                    for binding in bindings {
                        if !scope_step() {
                            return None;
                        }
                        if binding.is_function_scoped()
                            && binding.local_name == local_name
                            && binding.scope_start_byte == parent.start_byte()
                            && binding.scope_end_byte == parent.end_byte()
                        {
                            if selected.is_some() {
                                return Some(PythonFunctionImportSelection::Blocked);
                            }
                            selected = Some(binding);
                        }
                    }
                    let Some(binding) = selected else {
                        return Some(PythonFunctionImportSelection::Blocked);
                    };
                    if !python_function_import_is_unconditional_bounded(
                        parent,
                        binding,
                        declaration,
                        reference,
                        &mut scope_step,
                    )? {
                        return Some(PythonFunctionImportSelection::Blocked);
                    }
                    // Nonlocal declarations expose this cell. A preceding
                    // nested callable can also capture it without a nonlocal
                    // statement; refuse that uncertainty without interpreting
                    // calls, closure objects or cell_contents writes. Bodies
                    // created by the selected class after its header are not
                    // preceding captures.
                    let mut exposed_cell = false;
                    try_walk_named_tree_preorder_with_parent(
                        parent.child_by_field_name("body")?,
                        true,
                        |node, node_parent| {
                            if !scope_step() {
                                return Err(());
                            }
                            if node.kind() != "identifier"
                                || python_slice(node, source) != local_name
                            {
                                return Ok(WalkControl::Continue);
                            }
                            let nonlocal = node_parent
                                .get()
                                .is_some_and(|p| p.kind() == "nonlocal_statement");
                            let preceding_capture = if !nonlocal
                                && node.start_byte() < reference.start_byte()
                            {
                                let owner = python_nearest_enclosing_callable(
                                    node,
                                    &mut scope_step,
                                    |candidate| {
                                        candidate.child_by_field_name("body").is_some_and(|body| {
                                            body.start_byte() <= node.start_byte()
                                                && node.end_byte() <= body.end_byte()
                                        })
                                    },
                                )
                                .ok_or(())?;
                                owner != parent
                            } else {
                                false
                            };
                            if nonlocal || preceding_capture {
                                exposed_cell = true;
                                return Ok(WalkControl::Break);
                            }
                            Ok(WalkControl::Continue)
                        },
                    )
                    .ok()?;
                    return Some(if exposed_cell {
                        PythonFunctionImportSelection::Blocked
                    } else {
                        PythonFunctionImportSelection::Selected(binding)
                    });
                }
            }
        }
        current = parent;
    }
    Some(PythonFunctionImportSelection::NotLocal)
}

fn python_function_import_is_unconditional_bounded(
    function: Node<'_>,
    binding: &PythonImportBinding,
    declaration: Node<'_>,
    reference: Node<'_>,
    mut scope_step: impl FnMut() -> bool,
) -> Option<bool> {
    let mut current = declaration;
    while !matches!(current.kind(), "import_statement" | "import_from_statement") {
        if !scope_step() {
            return None;
        }
        let Some(parent) = current.parent() else {
            return Some(false);
        };
        if parent == function {
            return Some(false);
        }
        current = parent;
    }
    if current.start_byte() != binding.start_byte || current.end_byte() > reference.start_byte() {
        return Some(false);
    }
    let Some(body) = function.child_by_field_name("body") else {
        return Some(false);
    };
    Some(current.parent() == Some(body) && body.parent() == Some(function))
}

/// Which same-file declarations a bare Python name written at `node` can bind
/// to: a binding of the class body the name is written in, otherwise a
/// module-level declaration. A method or an attribute of some other class is
/// absent, because Python has no implicit receiver -- `list(values)` inside a
/// class that declares `def list(self, ...)` is the builtin, never `self.list`.
///
/// The forward resolver answers same-file lookups with this, and the reference
/// census grades against the same notion of scope (#2054): a same-file
/// declaration this rejects is not evidence that forward lookup missed a target.
pub fn python_visible_same_file_candidates(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    node: Node<'_>,
    candidates: &[CodeUnit],
) -> Vec<CodeUnit> {
    let class_candidates =
        python_visible_class_binding_candidates(analyzer, file, node, candidates);
    if !class_candidates.is_empty() {
        return class_candidates;
    }
    candidates
        .iter()
        .filter(|candidate| {
            !candidate.is_module()
                && analyzer
                    .parent_of(candidate)
                    .is_some_and(|parent| parent.is_module())
        })
        .cloned()
        .collect()
}

fn python_visible_class_binding_candidates(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    node: Node<'_>,
    candidates: &[CodeUnit],
) -> Vec<CodeUnit> {
    let range = Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: 0,
        end_line: 0,
    };
    let enclosing_class = analyzer
        .enclosing_code_unit(file, &range)
        .and_then(|mut scope| {
            if scope.is_function() && !python_function_declaration_expression_is_class_scoped(node)
            {
                return None;
            }
            loop {
                if scope.is_class() {
                    break Some(scope);
                }
                if scope.is_module() {
                    break None;
                }
                scope = analyzer.parent_of(&scope)?;
            }
        });
    let Some(enclosing_class) = enclosing_class else {
        return Vec::new();
    };
    let latest_end = candidates
        .iter()
        .filter(|candidate| {
            analyzer
                .parent_of(candidate)
                .is_some_and(|parent| parent == enclosing_class)
        })
        .flat_map(|candidate| analyzer.ranges(candidate))
        .filter(|range| range.end_byte <= node.start_byte())
        .map(|range| range.end_byte)
        .max();
    let Some(latest_end) = latest_end else {
        return Vec::new();
    };
    candidates
        .iter()
        .filter(|candidate| {
            analyzer
                .parent_of(candidate)
                .is_some_and(|parent| parent == enclosing_class)
                && analyzer
                    .ranges(candidate)
                    .iter()
                    .any(|range| range.end_byte == latest_end)
        })
        .cloned()
        .collect()
}

fn python_function_declaration_expression_is_class_scoped(node: Node<'_>) -> bool {
    let site_start = node.start_byte();
    let site_end = node.end_byte();
    let mut current = node;
    while let Some(parent) = current.parent() {
        if parent.kind() == "function_definition" {
            return parent.child_by_field_name("body").is_none_or(|body| {
                !(body.start_byte() <= site_start && site_end <= body.end_byte())
            });
        }
        if parent.kind() == "decorated_definition" {
            return current.kind() == "decorator";
        }
        if parent.kind() == "class_definition" {
            break;
        }
        current = parent;
    }
    false
}

#[cfg(test)]
pub(crate) fn parse_python_tree(source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .ok()?;
    parser.parse(source, None)
}

pub(crate) fn python_call_reference_candidate(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "call" if parent.child_by_field_name("function") == Some(current) => return true,
            "attribute" if parent.child_by_field_name("attribute") == Some(current) => {
                current = parent;
            }
            _ => return false,
        }
    }
    false
}

/// One selected native operation kept across the points of a batch or file
/// window, as the Rust and Go batch operations keep theirs. Definition,
/// type and constructor-probe uses share this one owner. It opens on first
/// use, inside the caller's query, and every later use replays the receipt of
/// the reads that built it so each query records them. Only a clean answer keeps the operation:
/// a refusal, a budget stop or a store error reopens it for the next point, so
/// a transient failure is never reused as another query's answer (#8411).
pub(crate) struct PythonDefinitionBatchOperation<'a> {
    python: &'a PythonAnalyzer,
    request: Option<
        crate::analyzer::python::native_request::definition_lookup::PythonReceiverRequest<'a>,
    >,
    reads: Option<brokk_bifrost_analysis::analyzer::usages::common::RequestReadState>,
    /// Stops the lookups this operation runs; none by default.
    cancellation: Option<CancellationToken>,
}

/// Retained request state is read and written only inside a memo capture. Each
/// use replays the previous receipt, then builds, and shared admission decides
/// whether the products it described survive (`captured`).
impl<'a> PythonDefinitionBatchOperation<'a> {
    pub(crate) fn new(python: &'a PythonAnalyzer) -> Self {
        Self {
            python,
            request: None,
            reads: None,
            cancellation: None,
        }
    }

    /// The operation's lookups stop when `cancellation` does.
    pub(crate) fn with_cancellation(mut self, cancellation: Option<CancellationToken>) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// The retained request goes with its receipt, or not at all.
    pub(crate) fn release_request(&mut self) {
        self.request = None;
        self.reads = None;
    }

    #[cfg(test)]
    pub(crate) fn retains_request_with_receipt(&self) -> bool {
        assert!(
            self.request.is_some() || self.reads.is_none(),
            "a released Python request has no receipt"
        );
        self.request.is_some() && self.reads.is_some()
    }

    /// Run one use of the retained request under `owner`. Operational failure
    /// discards the request; a current-only refusal keeps its state and refuses
    /// each later consumer. `reads` lives only while the request is retained.
    pub(crate) fn captured<T>(
        &mut self,
        owner: brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner,
        analyzer: &dyn IAnalyzer,
        build: impl FnOnce(&mut Self) -> T,
    ) -> T {
        debug_assert!(
            self.request.is_some() || self.reads.is_none(),
            "a released Python request has no receipt"
        );
        let previous = self.reads.take();
        let (value, reads) =
            brokk_bifrost_analysis::analyzer::usages::common::capture_mutable_memo_reads(
                owner,
                analyzer,
                self,
                previous.as_ref(),
                Self::release_request,
                build,
            );
        if self.request.is_some() {
            self.reads = reads;
        }
        value
    }

    /// The retained request, opened on first use. Call only from the build
    /// closure of `captured`, which supplies the replay and admission.
    pub(crate) fn request_in_capture(
        &mut self,
        cancellation: Option<&CancellationToken>,
    ) -> &mut crate::analyzer::python::native_request::definition_lookup::PythonReceiverRequest<'a>
    {
        let python = self.python;
        self.request.get_or_insert_with(|| {
            let cancel = cancellation.cloned().unwrap_or_default();
            crate::analyzer::python::native_request::definition_lookup::PythonReceiverRequest::open(
                python, &cancel,
            )
        })
    }

    pub(crate) fn resolve_type_bounded(
        &mut self,
        query: brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome>
    {
        let analyzer = query.analyzer;
        let cancellation = query.cancellation;
        self.captured(
            brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::PythonType,
            analyzer,
            |state| {
                let result = state
                    .request_in_capture(cancellation)
                    .resolve_type_bounded(query);
                let clean = matches!(
                    &result,
                    BoundedResolution::Complete { value, .. }
                        if !value.diagnostics.iter().any(|diagnostic| {
                            brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(&diagnostic.kind)
                        })
                );
                if !clean {
                    state.release_request();
                }
                result
            },
        )
    }

    /// The definition selected at `range`, for a reader of its value: a member
    /// whose value is unproven is incomplete.
    pub(crate) fn definition_at_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
        range: std::ops::Range<usize>,
    ) -> Result<Option<Box<(DefinitionLookupOutcome, CallEvidence)>>, DerivationExecutionCause>
    {
        // The answer is boxed: the capture layers below this call are generic over it,
        // and each keeps a copy in its frame on the stack of every type-flow probe.
        self.captured(
            brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::PythonDefinition,
            analyzer,
            |state| {
                let cancellation = state.cancellation.clone();
                let result = crate::analyzer::python::native_request::definition_lookup::value_definition_at_range_with_request(
                    state.request_in_capture(cancellation.as_ref()), analyzer, file, source, tree, range, cancellation.as_ref(),
                );
                let clean = result.as_ref().is_ok_and(|value| {
                    value.as_ref().is_none_or(|(outcome, _)| {
                        !outcome.diagnostics.iter().any(|diagnostic| {
                            brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(
                                &diagnostic.kind,
                            )
                        })
                    })
                });
                if !clean {
                    state.release_request();
                }
                result.map(|answer| answer.map(Box::new))
            },
        )
    }

    /// The facts of each external import selected for the expression at `range`, from
    /// the native lookup's own reaching binding.
    pub(crate) fn selected_import_facts_at_range(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
        range: std::ops::Range<usize>,
    ) -> Result<
        Vec<crate::analyzer::python::native_request::definition_lookup::SelectedImportFacts>,
        DerivationExecutionCause,
    > {
        self.captured(
            brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::PythonDefinition,
            analyzer,
            |state| {
                let cancellation = state.cancellation.clone();
                let result = crate::analyzer::python::native_request::definition_lookup::selected_import_facts_at_range_with_request(
                    state.request_in_capture(cancellation.as_ref()), analyzer, file, source, tree, range, cancellation.as_ref(),
                );
                // A failed read keeps nothing: the retained request goes with its receipt.
                if result.is_err() {
                    state.release_request();
                }
                result
            },
        )
    }
}

pub(crate) fn definition_batch_resolver<'a>(
    analyzer: &'a dyn IAnalyzer,
) -> Option<Box<dyn DefinitionBatchResolver<'a> + 'a>> {
    let python = resolve_analyzer::<PythonAnalyzer>(analyzer)?;
    Some(Box::new(PythonDefinitionBatchOperation::new(python)))
}

impl<'a> DefinitionBatchResolver<'a> for PythonDefinitionBatchOperation<'a> {
    fn with_dependent_dispatch(
        &mut self,
        continuation: &mut DependentDispatchContinuation<'_>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        let mut constructor =
            |workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
             procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
             call: &brokk_bifrost_analysis::analyzer::semantic::SemanticCallSite| {
                crate::analyzer::python::python_external_class_call_identity_with_request(
                    self, workspace, procedure, call,
                )
            };
        continuation(None, &mut constructor);
        Ok(())
    }

    fn expand_imported_external_callee(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        file: &ProjectFile,
        callee_text: &str,
        site: Option<&brokk_bifrost_analysis::analyzer::languages::ExternalCalleeSite<'_>>,
    ) -> Result<
        Option<brokk_bifrost_analysis::analyzer::languages::ImportedExternalCallee>,
        DerivationExecutionCause,
    > {
        crate::analyzer::python::python_external_callee_identity_with(
            analyzer,
            file,
            callee_text,
            site,
            |python, site| {
                crate::analyzer::python::python_imported_model_call_identity_with_request(
                    analyzer, python, file, site, self,
                )
            },
        )
    }

    fn release_file_operation(&mut self) {
        self.release_request();
    }

    // Pooled readers remain reusable across independent store reads.
    fn release_before_store_read(&mut self) {}

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch(
        &mut self,
        analyzer: &'a dyn IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        _context: &mut DefinitionBatchContext<'a, '_>,
        request: &DefinitionLookupRequest,
        source: &Arc<str>,
        tree: &Option<Tree>,
        site: &ResolvedReferenceSite,
        _operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&CancellationToken>,
        _go_session: Option<&ResolutionSession>,
        _request_index: Option<usize>,
    ) -> std::ops::ControlFlow<DefinitionResolution, DefinitionResolution> {
        self.captured(
            brokk_bifrost_analysis::analyzer::usages::common::QueryMemoOwner::PythonDefinition,
            analyzer,
            |state| {
                let retained = state.request_in_capture(cancellation);
                let result = retained.resolve_definition_with_call_evidence_bounded(
                    brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery {
                        analyzer,
                        file: &request.file,
                        source,
                        tree: tree.as_ref(),
                        site,
                        budget: brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                        cancellation,
                    },
                );
                // Go's rule: only a stopped answer or a failed operation releases the
                // request; an incomplete or unprojectable answer keeps it.
                let clean = matches!(
                    &result,
                    BoundedResolution::Complete { value: (outcome, _), .. }
                        if !outcome.diagnostics.iter().any(|diagnostic| {
                            brokk_bifrost_analysis::analyzer::usages::common::is_native_operation_failure(
                                &diagnostic.kind,
                            )
                        })
                );
                if !clean {
                    state.release_request();
                }
                // Native points return a final answer, including their call evidence.
                std::ops::ControlFlow::Break(definition_resolution_from_bounded(
                    result,
                    Language::Python,
                    brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolutionAuthority::Incumbent,
                ))
            },
        )
    }
}

#[cfg(test)]
mod bounded_tests {
    use crate::analyzer::usages::get_definition::python::*;
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolve_definition_requests;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#10550: one call reopened native selection for its external type and definition proofs"
    )]
    fn python_complete_call_reuses_native_probes_and_preserves_receipts() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            PreparedCallDispatch, exact_call_range,
        };
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::source::SourceOutcomeQuality;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticRequest,
        };
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationService;
        use brokk_bifrost_analysis::test_support::AnalyzerFixture;

        let source = "from service import Service\n\ndef root():\n    value = Service()\n    return value.run()\n";
        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "service.py",
                    "class Service:\n    def run(self):\n        return self\n",
                ),
                ("app.py", source),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let workspace = &fixture.analyzer;
        crate::prepare_python_workspace_for_test(workspace);
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "app.py");
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let materialized = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("materialize Python caller");
        let artifact = materialized
            .available_value()
            .cloned()
            .expect("caller artifact");
        let caller = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("root"))
            .expect("root procedure");
        assert_eq!(caller.call_sites().len(), 2);
        let procedure = artifact.procedure_handle(caller.id()).expect("root handle");
        // Both arms consume the same materialized foreign target. Otherwise
        // only the first arm pays for lowering service.py, which compares
        // cold target preparation with a warm target instead of dispatch.
        let _service_artifact = workspace
            .materialize_program_semantics(
                &ProjectFile::new(fixture.project_root(), "service.py"),
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("materialize the shared foreign target");
        let oracle = workspace.semantic_oracle_provider();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut full_outcomes = Vec::new();
        let mut independent_receipts = Vec::new();
        let mut independent_semantics = Vec::new();
        for call in caller.call_sites() {
            let call = procedure.call_site_handle(call.id).expect("call handle");
            let range = exact_call_range(&call).expect("structured whole-call span");
            // Resolve the retained arm first: the independent arm must not
            // warm the constructor memo and hide an extra operation opening.
            let mut session =
                oracle.prepare_call_dispatch_session_retained_across_calls(Arc::clone(&artifact));
            brokk_bifrost_analysis::analyzer::native_points::reset_native_point_operation_open_count_for_test();
            let ((retained, retained_receipt), retained_reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                    QueryReadReceipt::capture(analyzer, || {
                        let mut budget = SemanticBudget::default();
                        session.resolve_call(
                            &call,
                            &mut SemanticRequest::new(&mut budget, &cancellation),
                        )
                    })
                });
            assert_eq!(
                brokk_bifrost_analysis::analyzer::native_points::native_point_operation_open_count_for_test(),
                1, "one selected operation covers a call and all its native identity probes",
            );
            // This public prepared-call surface consumes a completed lookup;
            // its definition operation is gone before generic continuation.
            let ((independent, independent_receipt), independent_reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                    QueryReadReceipt::capture(analyzer, || {
                        analyzer.record_read(ReadKey::semantic_artifact(artifact.key()));
                        let mut lookup =
                            CallRelationService::dispatch_session_retained_across_calls(
                                file.clone(),
                                Arc::from(source),
                            );
                        let lookup = lookup.dispatch_at_bounded(
                            analyzer,
                            scope.token(),
                            &range,
                            usize::MAX,
                            Some(&cancellation),
                        );
                        let mut budget = SemanticBudget::default();
                        oracle.resolve_prepared_call(
                            &call,
                            PreparedCallDispatch { lookup },
                            &mut SemanticRequest::new(&mut budget, &cancellation),
                        )
                    })
                });
            let independent = independent.expect("independent dispatch");
            let retained = retained.expect("retained dispatch");
            assert_eq!(retained_reads.keys(), independent_reads.keys());
            assert_eq!(retained_reads.channels(), independent_reads.channels());
            assert_eq!(
                format!("{:?}", retained_receipt.incomplete_reasons()),
                format!("{:?}", independent_receipt.incomplete_reasons()),
            );
            independent_semantics.push(format!(
                "{:?}: {:#?}",
                SourceOutcomeQuality::from_outcome(&independent),
                independent.available_value(),
            ));
            independent_receipts.push(independent_receipt);
            full_outcomes.push((format!("{retained:#?}"), format!("{independent:#?}")));
        }
        for (retained, independent) in full_outcomes {
            assert_eq!(retained, independent);
        }

        // Announcements already batch future callees into a scalar demand.
        // Compare all semantic answers and the complete union of their inputs;
        // the pool deliberately pays shared source preparation only once.
        let calls: Vec<_> = caller
            .call_sites()
            .iter()
            .map(|call| {
                procedure
                    .call_site_handle(call.id)
                    .expect("announced call handle")
            })
            .collect();
        let pool = oracle.prepare_workspace_dispatch_pool();
        // A new request: this arm counts the pool's own operations, not the
        // definition answers the arms above left in their request (#13847).
        let _pooled_request =
            AnalyzerQueryScope::with_new_outer_request_and_cancellation(analyzer, &cancellation);
        brokk_bifrost_analysis::analyzer::native_points::reset_native_point_operation_open_count_for_test();
        let ((pooled, pooled_receipt), pooled_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                QueryReadReceipt::capture(analyzer, || {
                    pool.expect_calls(calls.iter());
                    calls
                        .iter()
                        .map(|call| {
                            let mut budget = SemanticBudget::default();
                            let outcome = pool
                                .resolve_call(
                                    call,
                                    &mut SemanticRequest::new(&mut budget, &cancellation),
                                )
                                .expect("announced pooled call");
                            format!(
                                "{:?}: {:#?}",
                                SourceOutcomeQuality::from_outcome(&outcome),
                                outcome.available_value()
                            )
                        })
                        .collect::<Vec<_>>()
                })
            });
        assert_eq!(
            brokk_bifrost_analysis::analyzer::native_points::native_point_operation_open_count_for_test(),
            2, "announced calls retain one selected operation through each complete call",
        );
        let (((), independent_receipt), independent_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                QueryReadReceipt::capture(analyzer, || {
                    for receipt in independent_receipts {
                        receipt.replay(analyzer);
                    }
                })
            });
        assert_eq!(pooled, independent_semantics);
        assert_eq!(pooled_reads.keys(), independent_reads.keys());
        assert_eq!(pooled_reads.channels(), independent_reads.channels());
        assert_eq!(
            format!("{:?}", pooled_receipt.incomplete_reasons()),
            format!("{:?}", independent_receipt.incomplete_reasons()),
        );
    }

    #[test]
    #[hardwon(
        "#13847: each dispatch path re-resolved one Python callee site on a fresh native operation"
    )]
    fn python_definition_answers_are_shared_within_one_outer_request() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticRequest,
        };

        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "service.py",
                    "class Service:\n    def run(self):\n        return self\n",
                ),
                (
                    "app.py",
                    "from service import Service\n\ndef root():\n    value = Service()\n    return value.run()\n",
                ),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let workspace = &fixture.analyzer;
        crate::prepare_python_workspace_for_test(workspace);
        let analyzer = workspace.analyzer();
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &ProjectFile::new(fixture.project_root(), "app.py"),
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("materialize Python caller")
            .available_value()
            .cloned()
            .expect("caller artifact");
        let caller = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("root"))
            .expect("root procedure");
        let procedure = artifact.procedure_handle(caller.id()).expect("root handle");
        // Every pass consumes the same lowered callee, so their work compares
        // dispatch alone, not a cold lowering of service.py.
        let _service_artifact = workspace
            .materialize_program_semantics(
                &ProjectFile::new(fixture.project_root(), "service.py"),
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("materialize the shared callee");
        let calls = caller
            .call_sites()
            .iter()
            .map(|call| procedure.call_site_handle(call.id).expect("call handle"))
            .collect::<Vec<_>>();
        let oracle = workspace.semantic_oracle_provider();
        // Each resolution has its own dispatch session, as value-flow
        // discovery and ICFG call transfers do. Returns the opened native
        // operations, the answers and their complete receipt.
        let resolve_all = || {
            brokk_bifrost_analysis::analyzer::native_points::reset_native_point_operation_open_count_for_test();
            let ((answers, receipt), reads) =
                brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                    QueryReadReceipt::capture(analyzer, || {
                        calls
                            .iter()
                            .map(|call| {
                                let mut session = oracle
                                    .prepare_call_dispatch_session_retained_across_calls(
                                        Arc::clone(&artifact),
                                    );
                                let mut budget = SemanticBudget::default();
                                format!(
                                    "{:#?}",
                                    session
                                        .resolve_call(
                                            call,
                                            &mut SemanticRequest::new(&mut budget, &cancellation),
                                        )
                                        .expect("dispatch")
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                });
            (
                brokk_bifrost_analysis::analyzer::native_points::native_point_operation_open_count_for_test(),
                answers,
                reads.keys(),
                reads.channels(),
                format!("{:?}", receipt.incomplete_reasons()),
            )
        };
        let answers = || {
            crate::analyzer::python::native_request::definition_lookup::request_definition_answers()
                .expect("an open outer request")
        };
        let request =
            AnalyzerQueryScope::with_new_outer_request_and_cancellation(analyzer, &cancellation);
        let first = resolve_all();
        let fills = answers().fills();
        assert!(fills > 0, "the first dispatch computes its definitions");
        let second = resolve_all();
        assert_eq!(
            answers().fills(),
            fills,
            "the same request reuses every definition answer"
        );
        assert!(
            second.0 < first.0,
            "a reused answer opens no operation: {} then {}",
            first.0,
            second.0
        );
        assert_eq!(
            first.1, second.1,
            "a replayed answer equals the computed one"
        );
        assert_eq!(first.2, second.2, "a replay names every read of its fill");
        assert_eq!(first.3, second.3);
        assert_eq!(first.4, second.4);
        drop(request);
        // The answers belong to the request: the next one computes its own.
        let _next =
            AnalyzerQueryScope::with_new_outer_request_and_cancellation(analyzer, &cancellation);
        let third = resolve_all();
        assert_eq!(answers().fills(), fills);
        assert_eq!(first.0, third.0);
        assert_eq!(first.1, third.1);
        assert_eq!(first.2, third.2);
    }

    #[test]
    #[hardwon(
        "c3db46f1308d: retained Python definition request held the writer-only store reader across lookups"
    )]
    #[hardwon("#10550: stateless native points bypassed the retained definition batch")]
    fn python_definition_batch_on_pooled_store() {
        // This regression now runs on the pooled store.
        let source = "from service import Service\n\ndef handle(service: Service):\n    service.run()\n    service.stop()\n";
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("service.py", "class Service:\n    def run(self):\n        pass\n    def stop(self):\n        pass\n")
            .file("app.py", source)
            .build();
        let project = fixture.project_dyn();
        let store =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .expect("writer-only store");
        let python =
            PythonAnalyzer::new_with_config_store_context(project, Default::default(), store, None)
                .expect("Python analyzer");
        crate::prepare_python_analyzer_for_test(&python);
        let scope = AnalyzerQueryScope::new(&python);
        let mut context = DefinitionBatchContext::new(&python, scope.token());
        let requests: Vec<_> = ["run", "stop"]
            .into_iter()
            .map(|name| {
                let start =
                    source.find(&format!("service.{name}()")).expect("call") + "service.".len();
                DefinitionLookupRequest {
                    file: fixture.file("app.py"),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + name.len()),
                }
            })
            .collect();
        let (single_outcomes, single_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                requests
                    .iter()
                    .flat_map(|request| {
                        resolve_definition_requests(
                            &python,
                            scope.token(),
                            &mut context,
                            vec![request.clone()],
                            None,
                            None,
                        )
                    })
                    .collect::<Vec<_>>()
            });
        let mut context = DefinitionBatchContext::new(&python, scope.token());
        // A new request: the batch must open its own operation rather than
        // reuse the single requests' answers (#13847).
        let _batch_request = AnalyzerQueryScope::with_new_outer_request_and_cancellation(
            &python,
            &CancellationToken::default(),
        );
        brokk_bifrost_analysis::analyzer::native_points::reset_native_point_operation_open_count_for_test();
        let (outcomes, batch_reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                resolve_definition_requests(
                    &python,
                    scope.token(),
                    &mut context,
                    requests,
                    None,
                    None,
                )
            });
        assert_eq!(
            brokk_bifrost_analysis::analyzer::native_points::native_point_operation_open_count_for_test(),
            1,
            "one selected operation serves both public point requests"
        );
        assert_eq!(format!("{outcomes:#?}"), format!("{single_outcomes:#?}"));
        assert_eq!(batch_reads.keys(), single_reads.keys());
        assert_eq!(batch_reads.channels(), single_reads.channels());
        assert_eq!(outcomes.len(), 2);
        for (outcome, expected) in outcomes
            .iter()
            .zip(["service.Service.run", "service.Service.stop"])
        {
            assert_eq!(
                outcome.status,
                DefinitionLookupStatus::Resolved,
                "{outcome:?}"
            );
            let [definition] = outcome.definitions.as_slice() else {
                panic!("expected one definition: {outcome:?}");
            };
            assert_eq!(definition.fq_name(), expected);
        }
    }

    #[test]
    #[hardwon("#11516: request-read memo hits dropped the fill's overlay-membership read")]
    fn python_definition_receipts_replay_in_both_query_orders() {
        // This regression now runs on the pooled store.
        let source = "from service import Service\n\ndef handle(service: Service):\n    service.run()\n    service.stop()\n";
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("service.py", "class Service:\n    def run(self):\n        pass\n    def stop(self):\n        pass\n")
            .file("app.py", source)
            .build();
        let project = fixture.project_dyn();
        let store =
            brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context(
                project.as_ref(),
            )
            .expect("writer-only store");
        let python =
            PythonAnalyzer::new_with_config_store_context(project, Default::default(), store, None)
                .expect("Python analyzer");
        crate::prepare_python_analyzer_for_test(&python);
        let requests: Vec<_> = ["run", "stop"]
            .into_iter()
            .map(|name| {
                let start =
                    source.find(&format!("service.{name}()")).expect("call") + "service.".len();
                DefinitionLookupRequest {
                    file: fixture.file("app.py"),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + name.len()),
                }
            })
            .collect();
        let singletons = || {
            let scope = AnalyzerQueryScope::new(&python);
            let mut context = DefinitionBatchContext::new(&python, scope.token());
            brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                requests
                    .iter()
                    .flat_map(|request| {
                        resolve_definition_requests(
                            &python,
                            scope.token(),
                            &mut context,
                            vec![request.clone()],
                            None,
                            None,
                        )
                    })
                    .collect::<Vec<_>>()
            })
        };
        let batch = || {
            let scope = AnalyzerQueryScope::new(&python);
            let mut context = DefinitionBatchContext::new(&python, scope.token());
            brokk_bifrost_analysis::analyzer::capture_query_reads(&python, || {
                resolve_definition_requests(
                    &python,
                    scope.token(),
                    &mut context,
                    requests.clone(),
                    None,
                    None,
                )
            })
        };
        let cases = [
            {
                let single = singletons();
                let grouped = batch();
                ("fresh-single-first", single, grouped)
            },
            {
                let grouped = batch();
                let single = singletons();
                ("fresh-batch-first", single, grouped)
            },
            {
                let _outer = AnalyzerQueryScope::new(&python);
                let single = singletons();
                let grouped = batch();
                ("shared-single-first", single, grouped)
            },
            {
                let _outer = AnalyzerQueryScope::new(&python);
                let grouped = batch();
                let single = singletons();
                ("shared-batch-first", single, grouped)
            },
        ];
        for (label, (single, single_reads), (grouped, grouped_reads)) in cases {
            for (outcome, expected) in single
                .iter()
                .zip(["service.Service.run", "service.Service.stop"])
            {
                assert_eq!(
                    outcome.status,
                    DefinitionLookupStatus::Resolved,
                    "{outcome:?}"
                );
                assert_eq!(outcome.definitions[0].fq_name(), expected);
            }
            assert_eq!(format!("{single:#?}"), format!("{grouped:#?}"), "{label}");
            assert_eq!(single_reads.keys(), grouped_reads.keys(), "{label}");
            assert_eq!(single_reads.channels(), grouped_reads.channels(), "{label}");
        }
    }

    #[test]
    #[hardwon("#9575: named Python import reads cannot discard the mutation evidence receipt")]
    fn unindexed_import_identity_keeps_named_reads_and_the_mutation_scope_receipt() {
        let source = "from unavailable.package import ImmutableDict\nvalue = ImmutableDict\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("a.py", source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let start = source.rfind("ImmutableDict").unwrap();
        let (answer, reads) =
            brokk_bifrost_analysis::analyzer::capture_query_reads(analyzer, || {
                resolve_value_identity_with_source_outcome(
                    analyzer,
                    DefinitionLookupRequest {
                        file: project.file("a.py"),
                        line: None,
                        column: None,
                        start_byte: Some(start),
                        end_byte: Some(start + "ImmutableDict".len()),
                    },
                    project.file("a.py"),
                    Arc::from(source),
                    None,
                )
            });
        assert!(matches!(answer, Ok(None)), "{answer:?}");
        // #9751: completed mutation evidence is certified by the whole Python
        // scope instead of refusing reuse.
        assert!(
            reads
                .keys()
                .contains(&analyzer.workspace_scope_read_key(&[Language::Python])),
            "missing Python mutation scope receipt: {:?}",
            reads.keys()
        );
        assert!(reads.is_bounded(), "{reads:?}");
        assert_eq!(reads.unattributed_reads(), 0);
        assert_eq!(reads.execution_dependences(), 0);
        assert!(
            reads.keys().contains(&ReadKey::index(
                brokk_bifrost_analysis::analyzer::read_ledger::IndexFamily::PackageMembership,
                "unavailable.package",
            )),
            "missing package membership: {:?}",
            reads.keys()
        );
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::WorkspaceFact,
                    question: brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::WorkspaceFact {
                        family: brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily::PythonModuleSpellings,
                        ..
                    },
                    ..
                }
            )),
            "missing module spelling authority: {:?}",
            reads.keys()
        );
    }

    #[test]
    #[hardwon("#18463: escaped globals invalidate module binding proofs")]
    fn escaped_globals_refuse_module_binding_proof() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;
        for (body, expected) in [
            ("helper(globals() or {})", false),
            ("x, d = 1, globals()", false),
            ("helper((d := globals()))", false),
            ("globals().get('A')", true),
            ("'A' in globals()", true),
        ] {
            let source = format!("class A: pass\n{body}\nclass C(A): pass\n");
            let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
                .file("a.py", &source)
                .build();
            let workspace = project.workspace_analyzer(
                brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            );
            let analyzer = workspace.analyzer();
            let py = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
            let prepared = {
                let scope = AnalyzerQueryScope::new(analyzer);
                py.prepared_syntax(scope.token(), &project.file("a.py"))
                    .unwrap()
            };
            let root = prepared.tree().root_node();
            let base = root
                .named_child(root.named_child_count() - 1)
                .unwrap()
                .child_by_field_name("superclasses")
                .unwrap()
                .named_child(0)
                .unwrap();
            let session = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);
            let provider = PythonDefinitionProvider::new(py, &session);
            assert_eq!(
                provider.module_binding_unmutated_at_bounded(
                    &project.file("a.py"),
                    &prepared,
                    "A",
                    base
                ),
                Some(expected),
                "{body}"
            );
        }
    }

    #[test]
    #[hardwon("#19008: cold mutation collection exhausted receiver work")]
    fn mutation_file_budget_boundary_is_memoized_and_stops_each_session() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;
        let source = "import os\ndef f():\n    os.chmod('x', 0)\n";
        let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("a.py", source)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let py = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let prepared = py
            .prepared_syntax(scope.token(), &project.file("a.py"))
            .unwrap();
        let mut steps = 0;
        PythonModuleMutationFacts::collect_bounded(prepared.tree().root_node(), source, || {
            steps += 1;
            true
        })
        .unwrap();
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 24);
        let memo: PythonModuleMutationRequestMemo =
            brokk_bifrost_core::domain_memo::DomainMemo::new(&owner);
        for _ in 0..2 {
            let session = ResolutionSession::bounded_with_total_work(
                INTERACTIVE_TYPE_LOOKUP_BUDGET,
                200_000,
                None,
            );
            assert!(
                memo.facts_with_limit(&prepared, &session, steps - 1)
                    .is_none()
            );
            let stopped = session.finish(());
            assert!(matches!(
                stopped,
                BoundedResolution::Unavailable {
                    reason: "python_module_mutation_facts_file_budget",
                    ..
                }
            ));
            use brokk_bifrost_core::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
            assert!(matches!(
                stopped.reuse_verdict(),
                ReuseVerdict::ExecutionDependent(_)
            ));
        }
        assert_eq!(memo.collections.load(Ordering::Relaxed), 1);
        let cancelled_memo: PythonModuleMutationRequestMemo =
            brokk_bifrost_core::domain_memo::DomainMemo::new(&owner);
        let token = CancellationToken::cancel_after_checks_for_test(10);
        let cancelled = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, Some(&token));
        assert!(
            cancelled_memo
                .facts_with_limit(&prepared, &cancelled, steps)
                .is_none()
        );
        assert!(matches!(
            cancelled.finish(()),
            BoundedResolution::Cancelled { .. }
        ));
        assert_eq!(cancelled_memo.facts.stats().entries, 0);
        let fresh: PythonModuleMutationRequestMemo =
            brokk_bifrost_core::domain_memo::DomainMemo::new(&owner);
        let session = ResolutionSession::bounded_with_total_work(
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
            200_000,
            None,
        );
        assert!(fresh.facts_with_limit(&prepared, &session, steps).is_some());
        assert!(matches!(
            session.finish(()),
            BoundedResolution::Complete { .. }
        ));
        assert_eq!(session.scope_step_calls(), 1);
    }

    #[test]
    #[hardwon(
        "#5745: repeated module guards exhausted hierarchy work and memo hits must retain current owner reads"
    )]
    fn module_mutation_operation_memo_preserves_stops_sources_and_owner_reads() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;
        let source = "class A: pass\nclass B: pass\nclass C(A, B): pass\n";
        let changed = format!("{source}\ndef writer():\n    global A\n    A = B\n");
        let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("a.py", source)
            .file("b.py", source)
            .file("changed.py", &changed)
            .build();
        let workspace = project
            .workspace_analyzer(brokk_bifrost_core::analyzer::config::AnalyzerConfig::default());
        crate::prepare_python_workspace_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let py = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let prepared = {
            let scope = AnalyzerQueryScope::new(analyzer);
            py.prepared_syntax(scope.token(), &project.file("a.py"))
                .unwrap()
        };
        let base = prepared
            .tree()
            .root_node()
            .named_child(2)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let funded = || ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, None);

        // No outer query: nested owner reads must not replace the provider's memo.
        assert!(
            py.active_query_request_memo::<PythonModuleMutationRequestMemo>()
                .is_none()
        );
        let session = funded();
        let provider = PythonDefinitionProvider::new(py, &session);
        for _ in 0..2 {
            assert_eq!(
                provider.module_binding_unmutated_at_bounded(
                    &project.file("a.py"),
                    &prepared,
                    "A",
                    base
                ),
                Some(true)
            );
            assert_eq!(
                provider.module_binding_unmutated_at_bounded(
                    &project.file("a.py"),
                    &prepared,
                    "B",
                    base
                ),
                Some(true)
            );
        }
        assert_eq!(
            provider
                .module_mutations
                .collections
                .load(Ordering::Relaxed),
            1
        );
        let fresh_session = funded();
        let fresh = PythonDefinitionProvider::new(py, &fresh_session);
        assert!(!Arc::ptr_eq(
            &provider.module_mutations,
            &fresh.module_mutations
        ));

        // An active query shares only syntax facts. A warm identical-byte owner
        // must record its own file dependency, never replay the first owner's.
        let scope = AnalyzerQueryScope::new(analyzer);
        let session = funded();
        let active = PythonDefinitionProvider::new(py, &session);
        let sibling = PythonDefinitionProvider::new(py, &session);
        assert!(Arc::ptr_eq(
            &active.module_mutations,
            &sibling.module_mutations
        ));
        assert_eq!(
            active.module_binding_unmutated_at_bounded(&project.file("a.py"), &prepared, "A", base),
            Some(true)
        );
        let other = py
            .prepared_syntax(scope.token(), &project.file("b.py"))
            .unwrap();
        let other_base = other
            .tree()
            .root_node()
            .named_child(2)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        let (answer, reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, || {
                sibling.module_binding_unmutated_at_bounded(
                    &project.file("b.py"),
                    &other,
                    "A",
                    other_base,
                )
            });
        assert_eq!(answer, Some(true));
        let keys = reads.keys();
        assert!(
            keys.iter().any(|key| matches!(key,
            ReadKey::File { rel_path, .. } if rel_path.as_ref() == "b.py")),
            "{keys:?}"
        );
        assert!(
            !keys.iter().any(|key| matches!(key,
            ReadKey::File { rel_path, .. } if rel_path.as_ref() == "a.py")),
            "{keys:?}"
        );
        assert_eq!(
            active.module_mutations.collections.load(Ordering::Relaxed),
            1
        );
        let changed = py
            .prepared_syntax(scope.token(), &project.file("changed.py"))
            .unwrap();
        assert_ne!(prepared.source_sha256(), changed.source_sha256());
        let changed_base = changed
            .tree()
            .root_node()
            .named_child(2)
            .unwrap()
            .child_by_field_name("superclasses")
            .unwrap()
            .named_child(0)
            .unwrap();
        assert_eq!(
            active.module_binding_unmutated_at_bounded(
                &project.file("changed.py"),
                &changed,
                "A",
                changed_base
            ),
            Some(false)
        );
        assert_eq!(
            active.module_binding_unmutated_at_bounded(
                &project.file("changed.py"),
                &changed,
                "B",
                changed_base
            ),
            Some(true)
        );
        assert_eq!(
            active.module_mutations.collections.load(Ordering::Relaxed),
            2
        );
        assert_eq!(
            active.module_binding_unmutated_at_bounded(
                &project.file("changed.py"),
                &prepared,
                "A",
                base
            ),
            None,
            "a warm digest cannot substitute for a changed owner's current bytes"
        );

        // Partial collection is not published; a funded caller can fill later.
        let memo: PythonModuleMutationRequestMemo =
            brokk_bifrost_core::domain_memo::DomainMemo::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 24),
            );
        let stopped =
            ResolutionSession::bounded_with_total_work(INTERACTIVE_TYPE_LOOKUP_BUDGET, 0, None);
        assert!(memo.facts(&prepared, &stopped).is_none());
        assert_eq!(memo.facts.stats().entries, 0);
        assert!(memo.facts(&prepared, &funded()).is_some());
        assert_eq!(memo.collections.load(Ordering::Relaxed), 1);
        assert!(
            memo.facts(&prepared, &stopped).is_none(),
            "a warm hit cannot repair exhaustion"
        );
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let cancelled =
            ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, Some(&cancellation));
        assert!(memo.facts(&prepared, &cancelled).is_none());
        let late = CancellationToken::cancel_after_checks_for_test(2);
        let cancelled = ResolutionSession::bounded(INTERACTIVE_TYPE_LOOKUP_BUDGET, Some(&late));
        assert!(
            memo.facts(&prepared, &cancelled).is_none(),
            "cancellation after hit entry is still terminal"
        );
        assert!(matches!(
            cancelled.finish(()),
            BoundedResolution::Cancelled { .. }
        ));
        assert_eq!(memo.collections.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn external_decorator_binding_distinguishes_absence_and_lexical_shadowing() {
        for (body, expected) in [
            ("@decorator\nclass Expected: pass\n", true),
            (
                "def outer():\n    from external import decorator\n    @decorator\n    class Expected: pass\n",
                true,
            ),
            (
                "def outer():\n    from external import value\n    @value.decorator\n    class Expected: pass\n",
                false,
            ),
            (
                "def outer():\n    import external.value\n    @external.value.decorator\n    class Expected: pass\n",
                false,
            ),
            (
                "def outer():\n    @decorator\n    class Expected: pass\n",
                true,
            ),
            (
                "def outer():\n    def decorator(cls): return cls\n    @decorator\n    class Expected: pass\n",
                false,
            ),
            (
                "def outer():\n    class decorator: pass\n    @decorator\n    class Expected: pass\n",
                false,
            ),
            (
                "def outer():\n    decorator = replacement\n    def inner():\n        nonlocal decorator\n        @decorator\n        class Expected: pass\n",
                false,
            ),
        ] {
            let source = format!("from external import decorator\n{body}");
            let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
                .file("app.py", &source)
                .build();
            let workspace = project.workspace_analyzer(
                brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            );
            crate::prepare_python_workspace_for_test(&workspace);
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let tree = parse_python_tree(&source).unwrap();
            let mut stack = vec![tree.root_node()];
            let expression = loop {
                let node = stack.pop().expect("fixture contains a decorator");
                if node.kind() == "decorator" {
                    break node.named_child(0).unwrap();
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            };
            let scope = AnalyzerQueryScope::new(python);
            let session = ResolutionSession::bounded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                None,
            );
            let support = PythonDefinitionProvider::new(python, &session);
            let actual = python_external_imported_symbol_bounded(
                &support,
                scope.token(),
                &project.file("app.py"),
                &source,
                tree.root_node(),
                expression,
            );
            assert_eq!(
                actual,
                expected.then(|| ("external".to_owned(), "decorator".to_owned())),
                "{source}"
            );
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "6c7b92f9623b: modeled Python wildcard imports were incorrectly left uncertain across same-target reexports"
    )]
    #[test]
    fn external_import_survives_only_same_target_workspace_wildcard_reexports() {
        let interface = concat!(
            "from abc import ABC\n",
            "from registry.models import *\n",
            "\n",
            "class Registry(ABC):\n",
            "    pass\n",
        );
        for (models, expected) in [
            (
                "from abc import ABC\nclass ToDict(ABC):\n    pass\n",
                Some(("abc".to_owned(), "ABC".to_owned())),
            ),
            ("class ABC:\n    pass\n", None),
        ] {
            let project = crate::inline_project::InlineTestProject::with_language(Language::Python)
                .file("registry/__init__.py", "")
                .file("registry/interface.py", interface)
                .file("registry/models.py", models)
                .build();
            let workspace = project.workspace_analyzer(
                brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
            );
            crate::prepare_python_workspace_for_test(&workspace);
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let scope = AnalyzerQueryScope::new(python);
            let file = project.file("registry/interface.py");
            let tree = parse_python_tree(interface).unwrap();
            let mut stack = vec![tree.root_node()];
            let base = loop {
                let node = stack.pop().expect("fixture contains Registry(ABC)");
                if node.kind() == "class_definition"
                    && node
                        .child_by_field_name("name")
                        .is_some_and(|name| python_slice(name, interface) == "Registry")
                {
                    break node
                        .child_by_field_name("superclasses")
                        .and_then(|bases| bases.named_child(0))
                        .expect("Registry has one base");
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            };
            let session = ResolutionSession::bounded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET,
                None,
            );
            let support = PythonDefinitionProvider::new(python, &session);
            let actual = python_external_imported_symbol_bounded(
                &support,
                scope.token(),
                &file,
                interface,
                tree.root_node(),
                base,
            );
            assert_eq!(actual, expected, "models source:\n{models}");
        }
    }
}

#[cfg(test)]
mod batch_context_tests {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::resolve_definition_requests;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11234: Python batch request hits lost opening completion and retained operational fills"
    )]
    fn native_definition_batch_memo_completion_conformance() {
        use brokk_bifrost_analysis::analyzer::usages::common::{
            QueryMemoOwner, assert_memo_owner_conformance_for_test,
        };
        let source = Arc::<str>::from(
            "from service import Service\n\ndef handle(service: Service):\n    service.run()\n",
        );
        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "service.py",
                    "class Service:\n    def run(self):\n        pass\n",
                ),
                ("app.py", &source),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let file = ProjectFile::new(fixture.project_root(), "app.py");
        let analyzer = fixture.analyzer.analyzer();
        let python = resolve_analyzer::<PythonAnalyzer>(analyzer).unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let prepared = python.prepared_syntax(scope.token(), &file).unwrap();
        let tree = Some(prepared.tree().clone());
        let start = source.rfind("run").unwrap();
        let site = ResolvedReferenceSite {
            path: "app.py".into(),
            text: "run".into(),
            range: Range {
                start_byte: start,
                end_byte: start + 3,
                start_line: 4,
                end_line: 4,
            },
            focus_start_byte: start,
            focus_end_byte: start + 3,
        };
        let request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(start),
            end_byte: Some(start + 3),
        };
        assert_memo_owner_conformance_for_test(
            QueryMemoOwner::PythonDefinition,
            analyzer,
            || PythonDefinitionBatchOperation::new(python),
            |operation| {
                let mut context = DefinitionBatchContext::new(analyzer, scope.token());
                let answer = operation.resolve_definition_dispatch(
                    analyzer,
                    scope.token(),
                    &mut context,
                    &request,
                    &source,
                    &tree,
                    &site,
                    None,
                    None,
                    None,
                    None,
                );
                let (std::ops::ControlFlow::Continue(answer)
                | std::ops::ControlFlow::Break(answer)) = answer;
                format!("{:?}", answer.outcome)
            },
            |operation| operation.retains_request_with_receipt(),
        );
        // Releasing the native operation must release the matching receipt.
        let gap = brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap(
            "released batch receipt".into(),
        );
        let mut operation = PythonDefinitionBatchOperation::new(python);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        let first =
            brokk_bifrost_analysis::analyzer::usages::common::with_memo_fill_reason_for_test(
                QueryMemoOwner::PythonDefinition,
                gap.clone(),
                || {
                    operation.resolve_definition_dispatch(
                        analyzer,
                        scope.token(),
                        &mut context,
                        &request,
                        &source,
                        &tree,
                        &site,
                        None,
                        None,
                        None,
                        None,
                    )
                },
            );
        assert!(matches!(first, std::ops::ControlFlow::Break(_)));
        assert!(operation.reads.is_some());
        operation.release_file_operation();
        assert!(operation.request.is_none());
        assert!(operation.reads.is_none());
        let completion = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let reopened = operation.resolve_definition_dispatch(
            analyzer,
            scope.token(),
            &mut context,
            &request,
            &source,
            &tree,
            &site,
            None,
            None,
            None,
            None,
        );
        assert!(matches!(reopened, std::ops::ControlFlow::Break(_)));
        assert!(!completion.captured_read_incompleteness().contains(&gap));
    }

    use crate::analyzer::usages::get_definition::python::*;

    use brokk_bifrost_analysis::test_support::AnalyzerFixture;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#3164: one-call Python batches repeatedly rebuilt scope facts and parsed prepared source"
    )]
    fn python_call_target_batches_reuse_request_context_and_prepared_syntax() {
        let source = Arc::<str>::from(
            "from service import Service\n\ndef handle(service: Service):\n    service.run()\n",
        );
        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "service.py",
                    "class Service:\n    def run(self):\n        pass\n",
                ),
                ("app.py", source.as_ref()),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let file = ProjectFile::new(fixture.project_root(), "app.py");
        let analyzer = fixture.analyzer.analyzer();
        let py = resolve_analyzer::<PythonAnalyzer>(analyzer).expect("Python analyzer");
        let member_start = source.rfind("run").expect("receiver member in source");
        let request = DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(member_start),
            end_byte: Some(member_start + "run".len()),
        };
        let scope = AnalyzerQueryScope::new(analyzer);
        let prepared = py
            .prepared_syntax(scope.token(), &file)
            .expect("prepared Python syntax");
        assert_eq!(prepared.source(), source.as_ref());
        let mut ledgers = Vec::new();

        for _ in 0..2 {
            let ledger = Arc::new(brokk_bifrost_analysis::analyzer::read_ledger::ReadLedger::new());
            let ledger_scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            let outcomes = resolve_call_target_batch_with_source(
                analyzer,
                scope.token(),
                vec![request.clone()],
                file.clone(),
                Arc::clone(&source),
                None,
            );
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].outcome.status, DefinitionLookupStatus::Resolved);
            assert_eq!(
                outcomes[0].outcome.definitions[0].fq_name(),
                "service.Service.run"
            );
            drop(ledger_scope);
            ledgers.push(ledger);
        }

        assert_eq!(py.prepared_syntax_parse_count_for_test(&file), 1);
        assert!(ledgers.iter().all(|ledger| !ledger.is_empty()));
    }

    /// Both readers share one memoized answer for the same token. Neither order
    /// may let the call reader see the value as proven, or the definition
    /// reader see the declaration as open.
    #[test]
    #[hardwon("#21554: a call through a class-body value dispatched to its field as proven")]
    fn definition_and_call_target_disagree_about_a_class_body_value() {
        use DefinitionLookupStatus::{Incomplete, Resolved};
        let source = Arc::<str>::from(
            "class Tool: pass\nclass K:\n    factory = Tool\n    def work(self): pass\nk = K()\nK.factory()\nk.factory()\nk.work()\n",
        );
        for call_first in [false, true] {
            let fixture =
                AnalyzerFixture::new_for_language(Language::Python, &[("app.py", source.as_ref())]);
            crate::prepare_python_workspace_for_test(&fixture.analyzer);
            let file = ProjectFile::new(fixture.project_root(), "app.py");
            let analyzer = fixture.analyzer.analyzer();
            let requests = ["K.factory()", "k.factory()", "k.work()"].map(|call| {
                let end = source.rfind(call).unwrap() + call.len() - "()".len();
                let start = source[..end].rfind('.').unwrap() + 1;
                DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(end),
                }
            });
            let scope = AnalyzerQueryScope::new(analyzer);
            let project = |outcome: &DefinitionLookupOutcome| {
                let [definition] = outcome.definitions.as_slice() else {
                    panic!("one definition: {outcome:#?}");
                };
                (outcome.status, definition.fq_name().to_string())
            };
            let calls = || {
                resolve_call_target_batch_with_source(
                    analyzer,
                    scope.token(),
                    requests.to_vec(),
                    file.clone(),
                    Arc::clone(&source),
                    None,
                )
                .iter()
                .map(|target| project(&target.outcome))
                .collect::<Vec<_>>()
            };
            let definitions = || {
                resolve_definition_batch_with_source(
                    analyzer,
                    requests.to_vec(),
                    file.clone(),
                    Arc::clone(&source),
                )
                .iter()
                .map(project)
                .collect::<Vec<_>>()
            };
            let (calls, definitions) = if call_first {
                let calls = calls();
                (calls, definitions())
            } else {
                let definitions = definitions();
                (calls(), definitions)
            };
            let expected = |value| {
                [
                    (value, "app.K.factory".to_owned()),
                    (value, "app.K.factory".to_owned()),
                    (Resolved, "app.K.work".to_owned()),
                ]
            };
            assert_eq!(definitions, expected(Resolved), "call first: {call_first}");
            assert_eq!(calls, expected(Incomplete), "call first: {call_first}");
        }
    }

    /// #3496: one call-target batch keeps whatever its resolver proved about
    /// the call, whichever language wrote it.
    ///
    /// The route used to send a hand-kept list of languages through the branch
    /// that retains `exact_external_call` and `external_callee_identity`, and
    /// flattened every other language's evidence to `None` one layer above the
    /// resolver that produced it. Ruby's boundary proof was discarded that way
    /// for as long as Ruby was absent from the list (#3459). These rows read
    /// the languages that publish a proof today back through the production
    /// entry point, beside one that publishes none, so an absent proof stays
    /// the resolver's own answer rather than the route's.

    #[test]
    fn python_batch_context_resolves_explicit_reexports_without_generic_imports() {
        let source =
            "from facade import Service\n\ndef handle(service: Service):\n    service.run()\n";
        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "service.py",
                    "class Service:\n    def run(self):\n        pass\n",
                ),
                ("facade.py", "from service import Service\n"),
                ("app.py", source),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let file = ProjectFile::new(fixture.project_root(), "app.py");
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        let start_byte = source.rfind("run").expect("receiver member in source");

        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let outcomes = resolve_definition_requests(
            analyzer,
            token,
            &mut context,
            vec![DefinitionLookupRequest {
                file,
                line: None,
                column: None,
                start_byte: Some(start_byte),
                end_byte: Some(start_byte + "run".len()),
            }],
            None,
            None,
        );

        assert_eq!(outcomes[0].status, DefinitionLookupStatus::Resolved);
        assert_eq!(outcomes[0].definitions[0].fq_name(), "service.Service.run");
    }

    #[test]
    #[hardwon("#5658: supported lexical Python declarations were marked as unsupported binders")]
    fn python_native_lexical_definitions_present_parameters_and_temporal_writes() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_core::analyzer::model::DeclarationKind;

        for (source, needle, identifier, kind, declaration_start) in [
            (
                "def handle(service: Service):\n    service.run()\n",
                "service.run",
                "service",
                DeclarationKind::Parameter,
                11,
            ),
            (
                "def f(x):\n    x = 2\n    x\n",
                "x\n",
                "x",
                DeclarationKind::LocalVariable,
                14,
            ),
        ] {
            let fixture = InlineTestProject::with_language(Language::Python)
                .file("app.py", source)
                .build();
            let workspace = fixture.workspace_analyzer(Default::default());
            crate::prepare_python_workspace_for_test(&workspace);
            let analyzer = workspace.analyzer();
            let scope = AnalyzerQueryScope::new(analyzer);
            let mut context = DefinitionBatchContext::new(analyzer, scope.token());
            let start = source.rfind(needle).expect("lexical reference in fixture");
            let outcomes = resolve_definition_requests(
                analyzer,
                scope.token(),
                &mut context,
                vec![DefinitionLookupRequest {
                    file: fixture.file("app.py"),
                    line: None,
                    column: None,
                    start_byte: Some(start),
                    end_byte: Some(start + identifier.len()),
                }],
                None,
                None,
            );
            assert_eq!(
                outcomes[0].status,
                DefinitionLookupStatus::Resolved,
                "{outcomes:#?}"
            );
            let lexical = outcomes[0]
                .lexical_definition
                .as_ref()
                .expect("presented lexical declaration");
            assert_eq!(lexical.identifier, identifier);
            assert_eq!(lexical.kind, kind);
            assert_eq!(lexical.name_range.start_byte, declaration_start);
        }
    }

    #[test]
    fn python_batch_context_preserves_reexport_source_order_across_facades() {
        let source = "from facade_import_wins import Service as ImportedWins\nfrom facade_local_wins import Service as LocalWins\n\ndef handle(imported: ImportedWins, local: LocalWins):\n    imported.leaf_only()\n    local.local_only()\n";
        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "leaf.py",
                    "class Service:\n    def leaf_only(self):\n        pass\n",
                ),
                (
                    "middle_import_wins.py",
                    "class Service:\n    pass\n\nfrom leaf import Service\n",
                ),
                (
                    "middle_local_wins.py",
                    "from leaf import Service\n\nclass Service:\n    def local_only(self):\n        pass\n",
                ),
                (
                    "facade_import_wins.py",
                    "from middle_import_wins import Service\n",
                ),
                (
                    "facade_local_wins.py",
                    "from middle_local_wins import Service\n",
                ),
                ("app.py", source),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let file = ProjectFile::new(fixture.project_root(), "app.py");
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        let requests = ["leaf_only", "local_only"]
            .into_iter()
            .map(|needle| {
                let start_byte = source.rfind(needle).expect("receiver member in source");
                DefinitionLookupRequest {
                    file: file.clone(),
                    line: None,
                    column: None,
                    start_byte: Some(start_byte),
                    end_byte: Some(start_byte + needle.len()),
                }
            })
            .collect();

        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let outcomes =
            resolve_definition_requests(analyzer, token, &mut context, requests, None, None);

        assert_eq!(
            outcomes[0].definitions[0].fq_name(),
            "leaf.Service.leaf_only"
        );
        assert_eq!(
            outcomes[1].definitions[0].fq_name(),
            "middle_local_wins.Service.local_only"
        );
    }

    #[test]
    fn python_batch_context_keeps_receiver_types_isolated_by_file() {
        let source_a =
            "from service_a import Service\n\ndef handle(service: Service):\n    service.run()\n";
        let source_b =
            "from service_b import Service\n\ndef handle(service: Service):\n    service.stop()\n";
        let fixture = AnalyzerFixture::new_for_language(
            Language::Python,
            &[
                (
                    "service_a.py",
                    "class Service:\n    def run(self):\n        pass\n",
                ),
                (
                    "service_b.py",
                    "class Service:\n    def stop(self):\n        pass\n",
                ),
                ("app_a.py", source_a),
                ("app_b.py", source_b),
            ],
        );
        crate::prepare_python_workspace_for_test(&fixture.analyzer);
        let file_a = ProjectFile::new(fixture.project_root(), "app_a.py");
        let file_b = ProjectFile::new(fixture.project_root(), "app_b.py");
        let analyzer = fixture.analyzer.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let mut context = DefinitionBatchContext::new(analyzer, scope.token());
        let requests = [(file_a, source_a, "run"), (file_b, source_b, "stop")]
            .into_iter()
            .map(|(file, source, needle)| {
                let start_byte = source.rfind(needle).expect("receiver member in source");
                DefinitionLookupRequest {
                    file,
                    line: None,
                    column: None,
                    start_byte: Some(start_byte),
                    end_byte: Some(start_byte + needle.len()),
                }
            })
            .collect();

        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let outcomes =
            resolve_definition_requests(analyzer, token, &mut context, requests, None, None);

        assert_eq!(
            outcomes[0].definitions[0].fq_name(),
            "service_a.Service.run"
        );
        assert_eq!(
            outcomes[1].definitions[0].fq_name(),
            "service_b.Service.stop"
        );
    }
}
