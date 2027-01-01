//! The analysis-side wrappers over [`brokk_bifrost_cpp::graph`].
//!
//! The scans themselves moved with the language knowledge -- the forward
//! extractor, the visibility/macro/include resolver, the hit builder and the
//! per-file inverted walk are one body of code and crossed together. What stays
//! here is the downcast that produces their arguments, the dispatching
//! analyzer's side of a scan ([`CppDispatch`]), the `GraphUsageAnalyzer` /
//! `UsageQueryResolver` / `UsageAnalyzer` strategy shells (all analysis-owned
//! traits), the inverted pass's fan-out -- `build_edge_output` and
//! `parse_and_collect` are the shared, language-agnostic driver -- the
//! dead-code bulk eligibility split at the downcast, and
//! [`CppAuthoritativeUsageBatch`], whose public path the root crate's
//! reference differential depends on.

use crate::analyzer::CppAnalyzer;
pub use crate::analyzer::usages::cpp_graph::shared::CppAuthoritativeUsageBatch;
use crate::analyzer::usages::cpp_graph::shared::CppEdgeResolver;
use crate::analyzer::usages::cpp_graph::shared::CppQueryResolver;
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::usages::common::language_for_target;
use brokk_bifrost_analysis::analyzer::usages::inverted_edges::RootedUsageEdges;
use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer;
use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageDispatchSpec;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdgeWeights;
use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;
use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;
use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_cpp::graph::resolver::{TargetKind, TargetSpec};
use brokk_bifrost_cpp::graph::{CppGraphSource, CppWorkspaceSource};
use brokk_bifrost_cpp::graph_support::CppSource;
#[cfg(test)]
mod extractor_tests;
pub mod macro_lexical;
#[cfg(test)]
mod resolver_tests;
mod shared;

/// The *dispatching* analyzer, in the shape [`brokk_bifrost_cpp::graph`] asks
/// for.
///
/// Not the C++ analyzer: in a mixed workspace the query is issued against a
/// `MultiAnalyzer`, whose `definitions` merges every language's shards and
/// whose `import_statements` and provider accessors cross language boundaries,
/// and the C++ walks depend on that reach. The C++ analyzer that answers the
/// C++-only questions is resolved once here rather than at each of the nine
/// `resolve_analyzer::<CppAnalyzer>` sites the scans used to carry.
///
/// A borrowed newtype rather than a bare `&dyn IAnalyzer` because the dispatch
/// carries capabilities that cannot be combined into one trait object.
pub(crate) struct CppDispatch<'a> {
    analyzer: &'a dyn IAnalyzer,
    cpp: Option<&'a CppAnalyzer>,
    /// Proof that the request scope this dispatch serves is open (issue #2414
    /// step 3). Every C++ graph walk below reaches syntax through it.
    token: QueryToken<'a>,
    frontier: Option<&'a dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier>,
}

impl<'a> CppDispatch<'a> {
    pub(crate) fn new(analyzer: &'a dyn IAnalyzer, token: QueryToken<'a>) -> Self {
        Self {
            analyzer,
            cpp: resolve_analyzer::<CppAnalyzer>(analyzer),
            token,
            frontier: None,
        }
    }

    pub(crate) fn with_frontier(
        analyzer: &'a dyn IAnalyzer,
        token: QueryToken<'a>,
        frontier: &'a dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier,
    ) -> Self {
        Self {
            analyzer,
            cpp: resolve_analyzer::<CppAnalyzer>(analyzer),
            token,
            frontier: Some(frontier),
        }
    }

    pub(crate) fn source(&self) -> CppGraphSource<'_> {
        CppGraphSource {
            index: self.analyzer,
            cpp: self.cpp.map(|cpp| cpp as &dyn CppSource),
            aliases: self.analyzer.type_alias_provider(),
            hierarchy: self.analyzer.type_hierarchy_provider(),
            workspace: self,
            token: self.token,
        }
    }
}

impl CppWorkspaceSource for CppDispatch<'_> {
    fn import_statements(&self, file: &ProjectFile) -> Vec<String> {
        self.analyzer.import_statements(file)
    }

    fn definitions_by_name(
        &self,
        _token: QueryToken<'_>,
        name: &brokk_bifrost_core::analyzer::fq_name::FqName,
    ) -> Vec<CodeUnit> {
        self.definitions(
            name,
            brokk_bifrost_core::analyzer::RelationalDefinitionQuery::ExactName,
        )
    }

    fn definitions_by_identifier(
        &self,
        _token: QueryToken<'_>,
        name: &brokk_bifrost_core::analyzer::fq_name::FqName,
    ) -> Vec<CodeUnit> {
        self.definitions(name, workspace_identifier_query())
    }
}

impl CppDispatch<'_> {
    fn definitions(
        &self,
        name: &brokk_bifrost_core::analyzer::fq_name::FqName,
        query: brokk_bifrost_core::analyzer::RelationalDefinitionQuery,
    ) -> Vec<CodeUnit> {
        if let Some(frontier) = self.frontier {
            return definitions_from_frontier(frontier, name, query);
        }
        relational_definitions(self.analyzer, name, query)
    }
}

pub(crate) fn relational_exact_definitions(
    analyzer: &dyn IAnalyzer,
    name: &brokk_bifrost_core::analyzer::fq_name::FqName,
) -> Vec<CodeUnit> {
    relational_definitions(
        analyzer,
        name,
        brokk_bifrost_core::analyzer::RelationalDefinitionQuery::ExactName,
    )
}

pub(crate) fn relational_identifier_definitions(
    analyzer: &dyn IAnalyzer,
    name: &brokk_bifrost_core::analyzer::fq_name::FqName,
) -> Vec<CodeUnit> {
    relational_definitions(analyzer, name, workspace_identifier_query())
}

fn workspace_identifier_query() -> brokk_bifrost_core::analyzer::RelationalDefinitionQuery {
    brokk_bifrost_core::analyzer::RelationalDefinitionQuery::Identifier { file: None }
}

pub(crate) fn relational_structural_members(
    analyzer: &dyn IAnalyzer,
    owner: &brokk_bifrost_core::analyzer::fq_name::FqName,
    identifier: &str,
) -> Vec<CodeUnit> {
    relational_definitions(
        analyzer,
        owner,
        brokk_bifrost_core::analyzer::RelationalDefinitionQuery::StructuralMembers {
            identifier: identifier.to_string(),
        },
    )
}

fn definitions_from_frontier(
    frontier: &dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier,
    name: &brokk_bifrost_core::analyzer::fq_name::FqName,
    query: brokk_bifrost_core::analyzer::RelationalDefinitionQuery,
) -> Vec<CodeUnit> {
    let question = brokk_bifrost_core::analyzer::RelationalDefinitionQuestion {
        language_scope: brokk_bifrost_core::analyzer::DefinitionLanguageScope::Workspace,
        name: brokk_bifrost_core::analyzer::RelationalName::stable(name.clone()),
        query,
    };
    match frontier.ask(&question) {
        brokk_bifrost_core::analyzer::RelationalDefinitionValue::Definitions(units) => units,
        _ => panic!("definition question returned the wrong result shape"),
    }
}

fn relational_definitions(
    analyzer: &dyn IAnalyzer,
    name: &brokk_bifrost_core::analyzer::fq_name::FqName,
    query: brokk_bifrost_core::analyzer::RelationalDefinitionQuery,
) -> Vec<CodeUnit> {
    let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
    match brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier(
        analyzer,
        &cancellation,
        |frontier| definitions_from_frontier(frontier, name, query.clone()),
    ) {
        brokk_bifrost_core::analyzer::RelationalFrontierOutcome::Complete(units) => units,
        brokk_bifrost_core::analyzer::RelationalFrontierOutcome::Cancelled => {
            analyzer.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
            );
            Vec::new()
        }
        brokk_bifrost_core::analyzer::RelationalFrontierOutcome::Failed(error) => {
            analyzer.record_query_failure(
                brokk_bifrost_analysis::analyzer::store::StoreError::new(error.message()),
            );
            Vec::new()
        }
    }
}

/// The dispatching source for a call that has no [`CppDispatch`] to hand.
///
/// Every entry point below builds one per call, exactly where the moved code
/// used to run its own `resolve_analyzer` downcast.
pub(crate) fn with_cpp_graph_source<T>(
    analyzer: &dyn IAnalyzer,
    body: impl FnOnce(CppGraphSource<'_>) -> T,
) -> T {
    // The C++ graph's request boundary for callers that reach it without one
    // of their own; nested inside a caller-owned scope it shares that scope's
    // memoization (issue #2414 step 3).
    let scope = AnalyzerQueryScope::new(analyzer);
    let dispatch = CppDispatch::new(analyzer, scope.token());
    body(dispatch.source())
}

#[cfg(any(test, feature = "test-support"))]
pub fn cpp_type_owner_for_test(analyzer: &dyn IAnalyzer, unit: &CodeUnit) -> Option<CodeUnit> {
    with_cpp_graph_source(analyzer, |source| {
        brokk_bifrost_cpp::graph::resolver::type_owner_of(&source, unit)
    })
}

pub(crate) fn build_cpp_usage_edges<F>(
    analyzer: &dyn IAnalyzer,
    nodes: &HashSet<String>,
    keep_file: F,
) -> Option<UsageEdges>
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let resolver = CppEdgeResolver::try_new(analyzer)?;
    resolver.build_edges(analyzer, nodes, keep_file)
}

pub(crate) fn build_rooted_cpp_usage_edges<F>(
    analyzer: &dyn IAnalyzer,
    callers: &HashSet<String>,
    cancellation: &brokk_bifrost_core::CancellationToken,
    keep_file: F,
) -> Option<UsageEdges>
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let _scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    let resolver = CppEdgeResolver::try_new(analyzer)?;
    resolver.build_rooted_edges(
        analyzer,
        callers,
        keep_file,
        |output: RootedUsageEdges, dispatch, visibility| {
            let source = dispatch.source();
            output.resolve_with(analyzer, cancellation, |filter, key| {
                Some(
                    brokk_bifrost_cpp::graph::inverted::keep_pack_arity_candidate(
                        &source, visibility, filter, key,
                    ),
                )
            })
        },
    )
}

pub(crate) fn build_cpp_usage_edge_weights<F>(
    analyzer: &dyn IAnalyzer,
    nodes: &HashSet<String>,
    keep_file: F,
) -> Option<UsageEdgeWeights>
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let resolver = CppEdgeResolver::try_new(analyzer)?;
    resolver.build_edge_weights(analyzer, nodes, keep_file)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CppDeadCodeBulkEligibility {
    BulkSafe,
    NeedsPrecise,
}

pub(crate) fn dead_code_bulk_eligibility(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    overloaded_fqns: &HashSet<String>,
) -> CppDeadCodeBulkEligibility {
    let Some(spec) =
        with_cpp_graph_source(analyzer, |source| TargetSpec::from_target(&source, target))
    else {
        return CppDeadCodeBulkEligibility::NeedsPrecise;
    };
    match spec.kind {
        TargetKind::Type => CppDeadCodeBulkEligibility::BulkSafe,
        TargetKind::FreeFunction | TargetKind::Method if cpp_effectively_free_function(&spec) => {
            if overloaded_fqns.contains(target.fq_name().as_str()) || cpp_global_main(&spec) {
                CppDeadCodeBulkEligibility::NeedsPrecise
            } else {
                CppDeadCodeBulkEligibility::BulkSafe
            }
        }
        TargetKind::Constructor
        | TargetKind::FreeFunction
        | TargetKind::Method
        | TargetKind::GlobalField
        | TargetKind::MemberField
        | TargetKind::Macro => CppDeadCodeBulkEligibility::NeedsPrecise,
    }
}

#[doc(hidden)]
pub fn is_cpp_global_main(analyzer: &dyn IAnalyzer, target: &CodeUnit) -> bool {
    with_cpp_graph_source(analyzer, |source| TargetSpec::from_target(&source, target))
        .is_some_and(|spec| cpp_global_main(&spec))
}

fn cpp_effectively_free_function(spec: &TargetSpec) -> bool {
    spec.target.is_function() && spec.owner.as_ref().is_none_or(|owner| owner.is_module())
}

fn cpp_global_main(spec: &TargetSpec) -> bool {
    spec.target.is_function()
        && spec.target.identifier() == "main"
        && spec.target.package_name().is_empty()
        && spec.owner.is_none()
}

#[derive(Default)]
pub struct CppUsageGraphStrategy {
    _private: (),
}

impl CppUsageGraphStrategy {
    pub const fn new() -> Self {
        Self { _private: () }
    }

    pub fn can_handle(target: &CodeUnit) -> bool {
        language_for_target(target) == Language::Cpp
    }
}

impl GraphUsageAnalyzer for CppUsageGraphStrategy {
    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        brokk_bifrost_analysis::analyzer::usages::traits::dispatch_graph_usage_query::<
            CppQueryResolver<'_>,
        >(
            analyzer,
            overloads,
            scan_scope,
            max_usages,
            GraphUsageDispatchSpec {
                target_language: Language::Cpp,
                unsupported_target: "target is not C/C++",
                missing_analyzer: "analyzer does not expose CppAnalyzer",
                strategy: "CppUsageGraphStrategy",
            },
        )
    }
}

#[cfg(test)]
mod bare_implicit_this_inverted_edge_tests {

    use crate::analyzer::usages::cpp_graph::*;

    use crate::analyzer::usages::cpp_graph::build_cpp_usage_edges;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::TestProject;

    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    use brokk_bifrost_core::hash::HashSet;
    use std::sync::Arc;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22198: each unresolved C++ bare call rebuilt every file's macro-composed fields"
    )]
    fn rooted_bare_calls_do_not_build_macro_fields() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        ProjectFile::new(root.clone(), "donor.h")
            .write("#define FIELDS int target;\n")
            .unwrap();
        ProjectFile::new(root.clone(), "owner.cpp")
            .write("#include \"donor.h\"\nstruct Owner { FIELDS };\n")
            .unwrap();
        ProjectFile::new(root.clone(), "main.cpp")
            .write("void caller() { target(1); target(2); }\n")
            .unwrap();
        ProjectFile::new(root.clone(), "other.cpp")
            .write("namespace remote { void target(int) {} }\n")
            .unwrap();
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let analyzer = workspace.analyzer();
        let cpp = resolve_analyzer::<CppAnalyzer>(analyzer).expect("C++ analyzer");
        use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;
        use brokk_bifrost_cpp::graph::resolver::VisibilityIndex;
        let scope = AnalyzerQueryScope::new(analyzer);
        let dispatch = CppDispatch::new(analyzer, scope.token());
        let file = ProjectFile::new(root, "main.cpp");
        let roots = HashSet::from_iter([file.clone()]);
        let visibility = VisibilityIndex::build(
            cpp.read_capability(),
            cpp,
            scope.token(),
            &dispatch.source(),
            &roots,
        );
        let callers = HashSet::from_iter(["caller".to_owned()]);
        let _: RootedUsageEdges = shared::build_cpp_edges(
            analyzer,
            scope.token(),
            &[],
            &visibility,
            EdgeNodeDomain::Rooted(&callers),
            |_| true,
        )
        .expect("uncancelled scan");
        cpp.reset_macro_composed_fields_build_count_for_test();
        let pending: RootedUsageEdges = shared::build_cpp_edges(
            analyzer,
            scope.token(),
            &[file],
            &visibility,
            EdgeNodeDomain::Rooted(&callers),
            |_| true,
        )
        .expect("uncancelled scan");
        let builds = cpp.macro_composed_fields_build_count_for_test();
        let edges = pending.resolve(analyzer, &brokk_bifrost_core::CancellationToken::default());
        assert!(
            edges.unproven_inbound.contains_key("remote.target"),
            "fallback candidate missing: {:?}",
            edges.unproven_inbound
        );
        assert_eq!(builds, 0, "bare calls must not build macro fields");
    }

    /// The bare-call fallback reads the graph inventory, so a candidate added by
    /// an incremental update must appear exactly as in a cold build, and a
    /// cancelled scan must not report a complete graph.
    #[test]
    fn rooted_bare_call_inventory_after_update_matches_cold() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        ProjectFile::new(root.clone(), "main.cpp")
            .write("void caller() { target(1); }\n")
            .unwrap();
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project.clone(), AnalyzerConfig::default())
                .unwrap();
        let callers = HashSet::from_iter(["caller".to_owned()]);
        let scan = |workspace: &WorkspaceAnalyzer| {
            build_rooted_cpp_usage_edges(
                workspace.analyzer(),
                &callers,
                &brokk_bifrost_core::CancellationToken::default(),
                |file| file.rel_path() == std::path::Path::new("main.cpp"),
            )
            .expect("C++ graph")
        };
        let cancelled = brokk_bifrost_core::CancellationToken::default();
        cancelled.cancel();
        let stopped =
            build_rooted_cpp_usage_edges(workspace.analyzer(), &callers, &cancelled, |_| true);
        assert!(cancelled.cancellation_observed());
        assert!(stopped.is_none(), "cancelled scan must discard its graph");
        let before = scan(&workspace);
        assert!(!before.unproven_inbound.contains_key("remote.target"));
        let added = ProjectFile::new(root, "other.cpp");
        added
            .write("namespace remote { void target(int) {} }\n")
            .unwrap();
        let updated = workspace.update(&std::collections::BTreeSet::from([added]));
        let warm = scan(&updated);
        let cold =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let fresh = scan(&cold);
        assert!(
            warm.unproven_inbound.contains_key("remote.target"),
            "new candidate missing: {:?}",
            warm.unproven_inbound
        );
        assert_eq!(warm.unproven_inbound, fresh.unproven_inbound);
        assert_eq!(warm.unproven_sites, fresh.unproven_sites);
        assert_eq!(warm.edges, fresh.edges);
        assert_eq!(warm.unproven_sites_complete, fresh.unproven_sites_complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22202: qualified argument-pack calls made rooted withheld references incomplete"
    )]
    fn rooted_pack_sites_match_closed_inventory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "main.cpp");
        file.write(r#"
namespace ns { struct T {}; void adl(T, int) {} void kept(int, int) {} void refuted() {} void same(int, int) {} }
namespace other { void adl() {} void same() {} }
struct collision {}; void collision(int, int) {}
#define PARAM int
void macro_fn(PARAM, int = 0);
template<class... A> void caller(ns::T t, A... args) {
    ns::kept(1, args...); ns::refuted(1, args...);
    ns::same(1, args...); collision(1, args...);
    adl(t, args...); macro_fn(1, args...);
}
template<class... A> void recursive(A... args) { recursive(args...); }
"#).unwrap();
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        use brokk_bifrost_analysis::analyzer::usages::workspace_graph::is_selected_graph_declaration;
        let nodes = analyzer
            .get_all_declarations()
            .into_iter()
            .filter(|unit| is_selected_graph_declaration(analyzer, unit))
            .map(|unit| unit.fq_name())
            .collect::<HashSet<_>>();
        let closed = build_cpp_usage_edges(analyzer, &nodes, |_| true).unwrap();
        let resolver = CppEdgeResolver::try_new(analyzer).unwrap();
        let plain = resolver
            .build_rooted_edges(
                analyzer,
                &nodes,
                |_| true,
                |pending, _, _| {
                    pending.resolve(analyzer, &brokk_bifrost_core::CancellationToken::default())
                },
            )
            .expect("uncancelled scan");
        assert!(!plain.unproven_sites_complete);
        assert!(!plain.unproven_sites.keys().any(|(_, name)| name == "kept"));
        let rooted = build_rooted_cpp_usage_edges(
            analyzer,
            &nodes,
            &brokk_bifrost_core::CancellationToken::default(),
            |_| true,
        )
        .unwrap();
        assert_eq!(closed.unproven_sites, rooted.unproven_sites);
        assert_eq!(
            closed.unproven_sites_complete,
            rooted.unproven_sites_complete
        );
        assert!(rooted.unproven_sites_complete);
        let names: HashSet<_> = rooted
            .unproven_sites
            .keys()
            .map(|(_, name)| name.as_str())
            .collect();
        assert!(names.contains("kept"), "{names:?}");
        assert!(names.contains("adl"), "{names:?}");
        assert!(names.contains("same"), "{names:?}");
        assert!(names.contains("collision"), "{names:?}");
        assert!(names.contains("macro_fn"), "{names:?}");
        assert!(!names.contains("refuted"), "{names:?}");
        assert!(!names.contains("recursive"), "{names:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#1161: bare C++ implicit-this calls were dropped instead of retained as unproven inbound edges"
    )]
    fn bare_implicit_this_call_is_recorded_as_unproven_inbound_not_dropped() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("class Foo {\npublic:\n  void target() {}\n  void caller() { target(); }\n};\n")
            .expect("write foo.cpp");

        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("ephemeral workspace should build");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);

        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "target")
            .expect("Foo::target declaration");
        let target_fqn = target.fq_name();

        let nodes: HashSet<String> = HashSet::from_iter([target_fqn.clone()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true)
            .expect("C++ edge resolver must be available for a C++ analyzer");

        assert_eq!(
            edges.unproven_inbound.get(target_fqn.as_str()).copied(),
            Some(1),
            "bare implicit-this call to Foo::target must be recorded as \
             unproven inbound, not dropped: {:?}",
            edges.unproven_inbound
        );
        assert!(
            edges
                .edges
                .keys()
                .all(|(_caller, callee)| callee != &target_fqn),
            "a same-owner call must never become a proven inbound edge: {:?}",
            edges.edges
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: pack-call refutation is independent of requested nodes"
    )]
    fn zero_survivor_pack_call_refutes_graph_target() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("void target() {}\ntemplate<class... A> void caller(A... args) { target(1, args...); }\n")
            .expect("write foo.cpp");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("ephemeral workspace should build");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "target")
            .expect("target declaration");
        let target_fqn = target.fq_name();
        let nodes = HashSet::from_iter([target_fqn.clone()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("C++ edge resolver");
        assert_eq!(
            edges.unproven_inbound.get(target_fqn.as_str()).copied(),
            None
        );
        assert!(edges.edges.keys().all(|(_, callee)| callee != &target_fqn));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: ADL pack calls retain possible associated namespace targets"
    )]
    fn pack_call_adl_target_has_unproven_inbound() {
        // Rooted whole-graph scans lose name-only sites separately; see #19696.
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("namespace ns { struct T {}; void f(T, int) {} }\nnamespace other { void f() {} template<class... A> void caller(ns::T t, A... args) { f(t, args...); } }\n").expect("write fixture");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("workspace");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_function() && unit.fq_name() == "ns.f")
            .expect("ADL target");
        let target_fqn = target.fq_name();
        let nodes = HashSet::from_iter([target_fqn.clone()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("edge resolver");
        assert_eq!(
            edges.unproven_inbound.get(target_fqn.as_str()).copied(),
            Some(1),
            "{:?}",
            edges.unproven_inbound
        );
        assert!(edges.edges.keys().all(|(_, callee)| callee != &target_fqn));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19696: exact ADL call loses unproven inbound in closed graph"
    )]
    fn repro_19696_exact_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write(
            "namespace ns { struct T {}; void f(T, int) {} }\nvoid caller(ns::T t) { f(t, 1); }\n",
        )
        .unwrap();
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default()).unwrap();
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let nodes = HashSet::from_iter(["ns.f".to_owned()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true).unwrap();
        assert_eq!(
            edges.unproven_inbound.get("ns.f").copied(),
            Some(1),
            "{:?}",
            edges.unproven_inbound
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: qualified pack calls cannot prove an arity-refuted edge"
    )]
    fn qualified_pack_refutes_inverted_edge() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("namespace n { void f() {} void g(int) {} }\ntemplate<class... A> void caller(A... args) { n::f(1, args...); n::g(1); }\n").expect("write fixture");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("workspace");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let nodes = HashSet::from_iter(["n.f".to_owned(), "n.g".to_owned(), "caller".to_owned()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("edge resolver");
        assert!(
            edges
                .edges
                .keys()
                .any(|(caller, callee)| caller == "caller" && callee == "n.g"),
            "{:?}",
            edges.edges
        );
        assert!(
            edges.edges.keys().all(|(_, callee)| callee != "n.f"),
            "{:?}",
            edges.edges
        );
        assert_eq!(edges.unproven_inbound.get("n.f"), None);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: bare pack calls preserve member lookup precedence"
    )]
    fn pack_call_member_hides_free_function() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("void f(int) {}\nstruct C { void f(int); template<class... A> void caller(A... args) { f(1, args...); } };\n").expect("write fixture");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("workspace");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let nodes = HashSet::from_iter(["f".to_owned(), "C.f".to_owned(), "C.caller".to_owned()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("edge resolver");
        assert!(
            edges.edges.keys().all(|(_, callee)| callee != "f"),
            "{:?}",
            edges.edges
        );
        assert_eq!(
            edges.unproven_inbound.get("C.f").copied(),
            Some(1),
            "{:?}",
            edges.unproven_inbound
        );
    }
    fn r1_pack_edges() -> brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("namespace n { struct T {}; void f(T, int) {} void zero(int) {} }\nvoid zero() {}\ntemplate<class... A> void zero_caller(A... args) { zero(1, args...); }\n#define ATTRIBUTE(a,b)\nvoid compatible(int) {} void variadic(int, ...) {} template<class... T> void packed(int, T...) {} void mystery(ATTRIBUTE(int, double) int x) {}\ntemplate<class... A> void survivors(A... args) { compatible(1, args...); variadic(1, args...); packed(1, args...); mystery(1, args...); }\nvoid f(int) {}\ntemplate<class... A> void bare(n::T t, A... args) { f(t, args...); }\nnamespace a { namespace n { void relative(int) {} } template<class... T> void relative_caller(T... t) { n::relative(t...); } }\nnamespace m = a::n;\ntemplate<class... A> void alias_caller(A... args) { m::relative(1, args...); }\nstruct C { static void member(); };\ntemplate<class... A> void member_caller(A... args) { C::member(1, args...); }\n").expect("write fixture");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("workspace");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let nodes = HashSet::from_iter(
            [
                "f",
                "n.f",
                "zero",
                "n.zero",
                "zero_caller",
                "compatible",
                "variadic",
                "packed",
                "mystery",
                "survivors",
                "a.n.relative",
                "C.member",
                "bare",
                "a.relative_caller",
                "alias_caller",
                "member_caller",
            ]
            .map(str::to_owned),
        );
        build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("edge resolver")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#19666: r1 review - bare pack calls retain ADL targets")]
    fn r1_bare_pack_adl() {
        let edges = r1_pack_edges();
        assert_eq!(
            edges.unproven_inbound.get("n.f").copied(),
            Some(1),
            "{:?}",
            edges.unproven_inbound
        );
        assert!(
            edges
                .edges
                .keys()
                .all(|(caller, callee)| caller != "bare" || callee != "f"),
            "{:?}",
            edges.edges
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r1 review - relative namespace pack calls retain unproven sites"
    )]
    fn r1_relative_namespace_pack() {
        let edges = r1_pack_edges();
        assert!(
            edges
                .unproven_sites
                .contains_key(&(Some("a.relative_caller".to_owned()), "relative".to_owned())),
            "{:?}",
            edges.unproven_sites
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r1 review - namespace alias pack calls retain unproven sites"
    )]
    fn r1_namespace_alias_pack() {
        let edges = r1_pack_edges();
        assert!(
            edges
                .unproven_sites
                .contains_key(&(Some("alias_caller".to_owned()), "relative".to_owned())),
            "{:?}",
            edges.unproven_sites
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r1 review - static member pack calls retain base evidence"
    )]
    fn r1_static_member_pack() {
        // The pre-existing proven edge for the refuted member is tracked by #19705.
        let edges = r1_pack_edges();
        assert!(
            edges
                .edges
                .keys()
                .any(|(caller, callee)| caller == "member_caller" && callee == "C.member"),
            "{:?}",
            edges.edges
        );
        assert_eq!(
            edges.unproven_inbound.get("C.member").copied(),
            Some(1),
            "{:?}",
            edges.unproven_inbound
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r1 review - pack lower bounds remove refuted names with surviving candidates"
    )]
    fn r1_pack_fanout_refutes_small_arity() {
        let edges = r1_pack_edges();
        assert_eq!(
            edges.unproven_inbound.get("zero"),
            None,
            "{:?}",
            edges.unproven_inbound
        );
        assert_eq!(
            edges.unproven_inbound.get("n.zero").copied(),
            Some(1),
            "{:?}",
            edges.unproven_inbound
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r1 review - pack fanout preserves compatible and unknown arities"
    )]
    fn r1_pack_survivors_remain_unproven() {
        let edges = r1_pack_edges();
        for name in ["compatible", "variadic", "packed", "mystery"] {
            assert_eq!(
                edges.unproven_inbound.get(name).copied(),
                Some(1),
                "{name}: {:?}",
                edges.unproven_inbound
            );
            assert!(
                edges
                    .edges
                    .keys()
                    .all(|(caller, callee)| caller != "survivors" || callee != name),
                "{:?}",
                edges.edges
            );
        }
    }
    fn r2_edges(
        source: &str,
        names: &[&str],
    ) -> brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("root");
        ProjectFile::new(root.clone(), "foo.cpp")
            .write(source)
            .expect("fixture");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("workspace");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let nodes = HashSet::from_iter(names.iter().map(|name| (*name).to_owned()));
        build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("edge resolver")
    }
    #[test]
    fn r2_nonpack_qualified_namespace() {
        let edges = r2_edges(
            "namespace n { void f() {} } namespace a { namespace n { void f() {} } void g() { n::f(); } }",
            &["n.f", "a.n.f", "a.g"],
        );
        // Base resolves this relative qualified call to the global target; see #19709.
        assert!(
            edges
                .edges
                .keys()
                .any(|(caller, callee)| caller == "a.g" && callee == "n.f"),
            "{:?}",
            edges.edges
        );
        assert!(
            edges
                .edges
                .keys()
                .all(|(caller, callee)| caller != "a.g" || callee == "n.f"),
            "{:?}",
            edges.edges
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r2 review - relative qualified pack calls retain local compatible target"
    )]
    fn r2_pack_qualified_namespace() {
        let edges = r2_edges(
            "namespace n { void f() {} } namespace a { namespace n { void f(int, ...) {} } template<class... T> void g(T... t) { n::f(1, t...); } }",
            &["n.f", "a.n.f", "a.g"],
        );
        assert!(
            edges
                .edges
                .keys()
                .any(|(caller, callee)| caller == "a.g" && callee == "a.n.f")
                || edges.unproven_inbound.contains_key("a.n.f"),
            "{:?} {:?}",
            edges.edges,
            edges.unproven_inbound
        );
        assert!(
            !edges.unproven_inbound.contains_key("n.f")
                && edges
                    .edges
                    .keys()
                    .all(|(caller, callee)| caller != "a.g" || callee != "n.f"),
            "{:?} {:?}",
            edges.edges,
            edges.unproven_inbound
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19666: r2 review - arity refutation does not depend on requested graph nodes"
    )]
    fn r2_pack_node_selection_independent() {
        let source = "void f() {} namespace n { void f(int) {} } template<class... T> void g(T... t) { f(1, t...); }";
        let one = r2_edges(source, &["f"]);
        let two = r2_edges(source, &["f", "n.f"]);
        assert_eq!(one.unproven_inbound.get("f"), two.unproven_inbound.get("f"));
        assert_eq!(one.unproven_inbound.get("f"), None);
        assert_eq!(two.unproven_inbound.get("n.f").copied(), Some(1));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19624: parenthesized member calls disappeared from inverted edges"
    )]
    fn parenthesized_member_call_is_an_inverted_edge() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let file = ProjectFile::new(root.clone(), "foo.cpp");
        file.write("struct S { void target(int); }; void caller(S obj) { (obj.target)(1); }")
            .expect("write fixture");
        let project = Arc::new(TestProject::new(&root, Language::Cpp));
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(project, AnalyzerConfig::default())
                .expect("workspace");
        let analyzer = workspace.analyzer();
        let _scope = AnalyzerQueryScope::new(analyzer);
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "target")
            .expect("target");
        let target_fqn = target.fq_name();
        let caller = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_function() && unit.identifier() == "caller")
            .expect("caller");
        let nodes = HashSet::from_iter([target_fqn.clone(), caller.fq_name()]);
        let edges = build_cpp_usage_edges(analyzer, &nodes, |_| true).expect("edges");
        assert!(
            edges.edges.keys().any(|(_, callee)| callee == &target_fqn)
                || edges.unproven_inbound.contains_key(target_fqn.as_str()),
            "missing edge: {:?} {:?}",
            edges.edges,
            edges.unproven_inbound
        );
    }
}
