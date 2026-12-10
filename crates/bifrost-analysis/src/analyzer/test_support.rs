use tree_sitter::Node;

use crate::analyzer::semantic::{SourceMapping, SourceSpan};
use crate::analyzer::semantic_model::{AuthoredPayload, MemberFact, RelationFact, TypeFact};
use crate::analyzer::usages::inverted_edges::UsageEdgesCache;

#[doc(hidden)]
pub fn authored_declaration_facts(
    payload: &AuthoredPayload,
) -> Option<(&[TypeFact], &[MemberFact], &[RelationFact])> {
    match payload {
        AuthoredPayload::DeclarationFacts {
            types,
            members,
            relations,
            ..
        } => Some((types, members, relations)),
        AuthoredPayload::GeneratorRules { .. } | AuthoredPayload::ProcedureSummaries { .. } => None,
    }
}

#[doc(hidden)]
#[track_caller]
pub fn assert_dead_code_cache_reset_after_update_paths<A>(
    analyzer: &A,
    key: &std::sync::Arc<[String]>,
    cache_for: impl for<'a> Fn(&'a A) -> &'a UsageEdgesCache,
    update: impl Fn(&A) -> A,
    update_all: impl Fn(&A) -> A,
    overlay_clone: impl Fn(&A) -> A,
) {
    let updated = update(analyzer);
    assert!(cache_for(&updated).get(key).is_none());
    let rebuilt = update_all(analyzer);
    assert!(cache_for(&rebuilt).get(key).is_none());
    let overlay = overlay_clone(analyzer);
    assert!(cache_for(&overlay).get(key).is_none());
}

#[doc(hidden)]
pub fn python_package_project(
    module_sources: impl IntoIterator<Item = String>,
) -> (
    tempfile::TempDir,
    std::sync::Arc<dyn crate::analyzer::Project>,
) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    std::fs::create_dir_all(root.join("pkg")).expect("create pkg");
    std::fs::write(root.join("pkg/__init__.py"), "").expect("write package marker");
    for (index, source) in module_sources.into_iter().enumerate() {
        std::fs::write(root.join(format!("pkg/mod_{index}.py")), source).expect("write module");
    }
    let project: std::sync::Arc<dyn crate::analyzer::Project> = std::sync::Arc::new(
        crate::analyzer::TestProject::new(root, crate::analyzer::Language::Python),
    );
    (temp, project)
}

#[doc(hidden)]
pub fn source_mapping_span(mapping: &SourceMapping) -> SourceSpan {
    mapping.locator.anchor().span()
}

#[doc(hidden)]
pub fn source_mapping_text<'source>(mapping: &SourceMapping, source: &'source str) -> &'source str {
    let span = source_mapping_span(mapping);
    source
        .get(span.start_byte() as usize..span.end_byte() as usize)
        .expect("semantic source mapping must index its fixture")
}

#[doc(hidden)]
pub fn graph_reaches<T>(
    source: T,
    target: T,
    mut append_successors: impl FnMut(T, &mut Vec<T>),
) -> bool
where
    T: Copy + Eq + std::hash::Hash,
{
    let mut pending = vec![source];
    let mut visited = crate::hash::HashSet::default();
    while let Some(current) = pending.pop() {
        if current == target {
            return true;
        }
        if !visited.insert(current) {
            continue;
        }
        append_successors(current, &mut pending);
    }
    false
}

#[doc(hidden)]
pub fn first_named_node_matching_reverse_preorder<'tree>(
    root: Node<'tree>,
    mut matches: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches(node) {
            return Some(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    None
}

#[doc(hidden)]
pub fn first_named_kind<'tree>(
    root: tree_sitter::Node<'tree>,
    kind: &str,
) -> tree_sitter::Node<'tree> {
    crate::analyzer::test_support::first_named_node_matching_reverse_preorder(root, |node| {
        node.kind() == kind
    })
    .unwrap_or_else(|| panic!("missing `{kind}` node"))
}

/// A retention budget sized like the default analyzer configuration's, for
/// tests that build a workspace directly instead of through a service.
#[doc(hidden)]
pub fn workspace_test_budget() -> brokk_bifrost_core::retention_budget::RetentionBudget {
    brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
        crate::analyzer::AnalyzerConfig::default().retention_budget_bytes(),
    )
}

/// The declarations `name` resolves to in `workspace`, under one query scope.
#[doc(hidden)]
pub fn definitions_of(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    name: &str,
) -> Vec<crate::CodeUnit> {
    let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    workspace.analyzer().definitions(name).collect()
}

/// The indexed source of `file` in `workspace`, under one query scope.
#[doc(hidden)]
pub fn indexed_source_of(
    workspace: &crate::analyzer::WorkspaceAnalyzer,
    file: &crate::analyzer::ProjectFile,
) -> Option<String> {
    let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
    workspace.analyzer().indexed_source(file)
}

/// A real tree-sitter language delegate for fixtures that need one language's
/// parsing, listings and source reads without the engine's registered language
/// analyzers.
///
/// The parser, the shared analyzer state, the store publications and every
/// query funnel are the production ones: this supplies only the declaration
/// walk, which reads the parser's own function and class nodes. That keeps the
/// fixture honest for anything that is about workspace, view, cache or
/// cancellation ownership rather than about one language's declaration rules.
///
/// It registers itself as [`FIXTURE_LANGUAGE`] in this crate's test-only
/// language tables (`src/language_registry.rs`), so a workspace build on a
/// spawned build thread -- where no thread-local fixture overlay exists --
/// still finds a support. The Ruby slot is deliberate: no unit test in this
/// crate builds a Ruby workspace (it could not, before this support existed),
/// so supplying the only delegate for that language cannot change another
/// test's answer.
#[cfg(any(test, feature = "test-support"))]
pub mod pinned_view_fixture {
    use crate::analyzer::multi_analyzer::AnalyzerDelegate;
    use crate::analyzer::tree_sitter_analyzer::{
        AnalyzerStoreContext, LanguageAdapter, ParsedFile,
    };
    use crate::analyzer::{AnalyzerConfig, BuildProgress, Language, Project, ProjectFile, Range};
    use crate::analyzer::{CodeUnit, CodeUnitType};
    use brokk_bifrost_core::analyzer::tree_walk::LineDataKinds;
    use brokk_bifrost_store::analyzer::store::StoreLanguageAdapter;
    use std::sync::Arc;

    /// The fixture's language. Every pinned-view test works in one language;
    /// two of these are never built in one process at the same time.
    pub const FIXTURE_LANGUAGE: Language = Language::Ruby;

    pub struct FixtureAdapter;

    impl StoreLanguageAdapter for FixtureAdapter {
        fn language(&self) -> Language {
            FIXTURE_LANGUAGE
        }
    }

    impl LanguageAdapter for FixtureAdapter {
        fn parse_time_semantic_lowerer(
            &self,
        ) -> Option<crate::analyzer::semantic::service::ParseTimeSemanticLowerer> {
            None
        }

        fn line_data_kinds(&self) -> LineDataKinds {
            LineDataKinds {
                literals: &[],
                interpolations: &[],
                composites: &[],
            }
        }

        fn query_directory(&self) -> &'static str {
            "ruby"
        }

        fn file_extension(&self) -> &'static str {
            "rb"
        }

        fn parse_file(
            &self,
            file: &ProjectFile,
            source: &str,
            tree: &tree_sitter::Tree,
        ) -> ParsedFile {
            let mut parsed = ParsedFile::new(String::new());
            parsed.add_file_scope(file, source);
            // Iterative walk: fixture sources can nest arbitrarily deep.
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                let declaration = match node.kind() {
                    "method" | "singleton_method" => Some(CodeUnitType::Function),
                    "class" => Some(CodeUnitType::Class),
                    "module" => Some(CodeUnitType::Module),
                    _ => None,
                };
                if let Some(kind) = declaration
                    && let Some(name) = node.child_by_field_name("name")
                {
                    let declared = name.utf8_text(source.as_bytes()).unwrap_or_default();
                    let unit = CodeUnit::new(file.clone(), kind, "", declared);
                    parsed.add_code_unit_with_range(
                        unit,
                        Range {
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                            start_line: node.start_position().row + 1,
                            end_line: node.end_position().row + 1,
                        },
                        None,
                        None,
                    );
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            parsed
        }
    }

    pub struct FixtureSupport;

    impl crate::analyzer::store::StoreLanguageSupport for FixtureSupport {}

    impl crate::analyzer::languages::LanguageSupport for FixtureSupport {
        fn build_analyzer(
            &self,
            project: Arc<dyn Project>,
            config: AnalyzerConfig,
            store_context: AnalyzerStoreContext,
            progress: Option<BuildProgress>,
        ) -> Result<AnalyzerDelegate, crate::analyzer::store::StoreError> {
            Ok(
                AnalyzerDelegate::new(crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer::<
                    FixtureAdapter,
                >::new_with_config_storage_context_and_progress(
                    project,
                    FixtureAdapter,
                    config,
                    store_context,
                    progress,
                )?),
            )
        }

        fn forward_query_provider<'a>(
            &self,
            _analyzer: &'a dyn crate::analyzer::IAnalyzer,
        ) -> Option<&'a dyn crate::analyzer::ForwardQueryProvider> {
            None
        }

        fn declaration_ranges_limited(
            &self,
            _analyzer: &dyn crate::analyzer::IAnalyzer,
            _unit: &CodeUnit,
            _limit: usize,
        ) -> Option<crate::analyzer::store::LimitedQueryRows<Range>> {
            None
        }

        fn knowledge(
            &self,
        ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge
        {
            &brokk_bifrost_ruby::RubyKnowledge
        }

        fn ecosystem(&self) -> crate::analyzer::usages::workspace_graph::UsageEcosystem {
            crate::analyzer::usages::workspace_graph::UsageEcosystem::Unknown
        }

        fn reference_usage_strategy(
            &self,
        ) -> &'static dyn crate::analyzer::usages::GraphUsageAnalyzer {
            unimplemented!("the pinned-view fixture runs no usage queries")
        }

        fn reference_graph_backend(&self) -> crate::analyzer::languages::LanguageGraphBackend {
            unimplemented!("the pinned-view fixture runs no graph queries")
        }
    }

    pub static FIXTURE_SUPPORT: FixtureSupport = FixtureSupport;

    /// Install the fixture's rules overlays for [`FIXTURE_LANGUAGE`] on this
    /// thread until the returned guard drops.
    ///
    /// The linked test table already supplies this support on build threads;
    /// this additionally supplies the store-side precedence rules a query on
    /// the calling thread reads, and states the fixture's language explicitly
    /// in each test that depends on it.
    pub fn install() -> crate::analyzer::languages::neutral_fixture::NeutralRulesFixture {
        crate::analyzer::languages::neutral_fixture::language_rules_fixture(&FIXTURE_SUPPORT)
    }

    /// The delegate the fixture installs, for a test that must reach the
    /// concrete tree-sitter methods (`file_source`, retained states).
    pub fn delegate_analyzer(
        delegate: &AnalyzerDelegate,
    ) -> &crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer<FixtureAdapter> {
        delegate
            .as_any()
            .downcast_ref::<crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer<FixtureAdapter>>()
            .expect("the fixture builds its own tree-sitter delegate")
    }

    /// The concrete analyzer behind a workspace delegate, when this workspace
    /// was built by [`install`].
    pub fn pinned_analyzer(
        workspace: &crate::analyzer::WorkspaceAnalyzer,
    ) -> Option<&crate::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer<FixtureAdapter>> {
        let crate::analyzer::WorkspaceAnalyzer::Multi(multi) = workspace else {
            return None;
        };
        multi
            .delegates()
            .get(&FIXTURE_LANGUAGE)
            .map(delegate_analyzer)
    }
}
