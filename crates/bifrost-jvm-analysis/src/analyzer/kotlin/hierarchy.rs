//! Kotlin native hierarchy and external member-family support.

use crate::analyzer::jvm::hierarchy::JvmHierarchyFact;

use brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyAnswer;

use brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyIncompleteReason;

use brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyStatus;

use brokk_bifrost_jvm::realm::JvmExternalMemberIdentity;

use brokk_bifrost_jvm::realm::JvmReceiverSemantics;

use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFacts;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::CodeUnitType;

use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_jvm::kotlin::hierarchy::{
    KotlinExternalRootHierarchyAnswer, KotlinExternalRootHierarchyIncompleteReason,
    KotlinExternalRootHierarchyStatus, build_kotlin_external_root_hierarchy,
};

use crate::analyzer::kotlin::KotlinAnalyzer;
use brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

impl TypeHierarchyProvider for KotlinAnalyzer {
    fn with_hierarchy_query(
        &self,
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        self.native_hierarchy_query(
            None,
            &[Language::Java, Language::Kotlin, Language::Scala],
            run,
        );
    }

    fn with_hierarchy_query_for(
        &self,
        root: &CodeUnit,
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        self.native_hierarchy_query(
            Some(root),
            &[Language::Java, Language::Kotlin, Language::Scala],
            run,
        );
    }

    fn get_direct_ancestors(&self, unit: &CodeUnit) -> HierarchyAnswer {
        crate::analyzer::jvm::native_hierarchy::request_direct_ancestors(
            self.tree_sitter_analyzer(),
            self,
            unit,
        )
    }

    fn member_family_ancestors(
        &self,
        unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
        crate::analyzer::jvm::native_hierarchy::project_member_family(
            crate::analyzer::jvm::native_hierarchy::request_direct_ancestors(
                self.tree_sitter_analyzer(),
                self,
                unit,
            ),
        )
    }

    fn get_direct_descendants(&self, unit: &CodeUnit) -> HierarchyAnswer {
        let token = CancellationToken::default();
        self.get_direct_descendants_within(unit, &DescendantIndexScope::whole_workspace(&token))
            .expect("uncancelled hierarchy query")
    }

    fn get_direct_descendants_within(
        &self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        if scope.cancellation().is_cancelled() {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        let mut answer = None;
        self.with_hierarchy_query_for(unit, &mut |query| {
            answer = Some(query.direct_descendants_within(unit, scope))
        });
        answer.expect("hierarchy query runs once")
    }
}

impl KotlinAnalyzer {
    /// Resolve workspace implementations of a Kotlin member whose owner is an
    /// external root. This is the Kotlin arm of the JVM external member-family
    /// seam (#2580); the Java analyzer owns the Java arm, and each answers only
    /// for its own call-site language.
    pub(crate) fn resolve_external_member_family(
        &self,
        analyzer: &dyn IAnalyzer,
        identity: &JvmExternalMemberIdentity,
        max_visits: usize,
        cancellation: Option<&CancellationToken>,
    ) -> ExternalMemberFamilyAnswer {
        assert_eq!(
            identity.language(),
            Language::Kotlin,
            "the Kotlin analyzer answers only Kotlin call sites; the composite routes the rest"
        );
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return ExternalMemberFamilyAnswer::stopped(ExternalMemberFamilyStatus::Cancelled, 0);
        }
        if identity.receiver() == JvmReceiverSemantics::Static {
            return ExternalMemberFamilyAnswer {
                status: ExternalMemberFamilyStatus::Complete,
                candidates: Vec::new(),
                visited: 0,
            };
        }

        let hierarchy =
            self.external_root_hierarchy(analyzer, identity.owner_fqn(), max_visits, cancellation);
        let status = match hierarchy.status {
            KotlinExternalRootHierarchyStatus::Complete => None,
            KotlinExternalRootHierarchyStatus::Incomplete(
                KotlinExternalRootHierarchyIncompleteReason::HierarchyFactsUnavailable,
            ) => Some(ExternalMemberFamilyStatus::Incomplete(
                ExternalMemberFamilyIncompleteReason::HierarchyFactsUnavailable,
            )),
            KotlinExternalRootHierarchyStatus::Incomplete(
                KotlinExternalRootHierarchyIncompleteReason::AmbiguousSupertype,
            ) => Some(ExternalMemberFamilyStatus::Incomplete(
                ExternalMemberFamilyIncompleteReason::ExternalRootUnresolved,
            )),
            // The proven descendants still answer; the family stays open below.
            KotlinExternalRootHierarchyStatus::Incomplete(
                KotlinExternalRootHierarchyIncompleteReason::UnresolvedSupertype,
            ) => None,
            KotlinExternalRootHierarchyStatus::Cancelled => {
                Some(ExternalMemberFamilyStatus::Cancelled)
            }
            KotlinExternalRootHierarchyStatus::BudgetExhausted => {
                Some(ExternalMemberFamilyStatus::BudgetExhausted)
            }
        };
        if let Some(status) = status {
            return ExternalMemberFamilyAnswer::stopped(status, hierarchy.visited);
        }
        let open = matches!(
            hierarchy.status,
            KotlinExternalRootHierarchyStatus::Incomplete(
                KotlinExternalRootHierarchyIncompleteReason::UnresolvedSupertype
            )
        );
        MemberFacts::external_descendant_family(
            analyzer,
            MemberFacts::universal_or_static_exclusion,
            &hierarchy.descendants,
            hierarchy.visited,
            open,
            identity.member(),
            identity.arity(),
            max_visits,
            cancellation,
        )
    }

    fn external_root_hierarchy(
        &self,
        analyzer: &dyn IAnalyzer,
        external_root_fqn: &str,
        max_visits: usize,
        cancellation: Option<&CancellationToken>,
    ) -> KotlinExternalRootHierarchyAnswer {
        let Some(candidates) = self
            .inner
            .hierarchy_declaration_facts_by_kind(CodeUnitType::Class)
        else {
            return KotlinExternalRootHierarchyAnswer {
                status: KotlinExternalRootHierarchyStatus::Incomplete(
                    KotlinExternalRootHierarchyIncompleteReason::HierarchyFactsUnavailable,
                ),
                descendants: Vec::new(),
                visited: 0,
            };
        };
        let query_scope = AnalyzerQueryScope::new(self);
        let token = query_scope.token();
        let external = match self.external_declarations(
            crate::analyzer::jvm::external::ConsumedJvmModels::read(analyzer),
        ) {
            Ok(external) => external,
            Err(_) => {
                return KotlinExternalRootHierarchyAnswer {
                    status: match crate::analyzer::jvm::hierarchy::provider_stop_family_status(
                        cancellation,
                    ) {
                        ExternalMemberFamilyStatus::Cancelled => {
                            KotlinExternalRootHierarchyStatus::Cancelled
                        }
                        _ => KotlinExternalRootHierarchyStatus::Incomplete(
                            KotlinExternalRootHierarchyIncompleteReason::HierarchyFactsUnavailable,
                        ),
                    },
                    descendants: Vec::new(),
                    visited: 0,
                };
            }
        };
        let recorder = crate::analyzer::jvm::external::QueryGapRecorder::new(analyzer);
        let mut closure = brokk_bifrost_jvm::ExternalSupertypeClosure::default();
        build_kotlin_external_root_hierarchy(
            candidates.into_iter().map(JvmHierarchyFact).collect(),
            |batch| {
                self.inner
                    .hydrate_hierarchy_declaration_facts(batch)
                    .is_some()
            },
            self,
            token,
            external_root_fqn,
            max_visits,
            cancellation,
            |_descendant, scope, raw, visited| {
                closure.reaches_root(
                    raw,
                    external_root_fqn,
                    visited,
                    max_visits,
                    cancellation,
                    |raw| {
                        use brokk_bifrost_jvm::kotlin::types::{
                            KotlinTypeName, resolve_kotlin_type_name,
                        };
                        let misses = crate::analyzer::jvm::external::LadderMisses::default();
                        let resolution = resolve_kotlin_type_name(raw, scope, |candidate| {
                            misses.probe(external.get(&recorder, candidate)).is_some()
                        });
                        external.finish_ladder(
                            &recorder,
                            &misses,
                            matches!(resolution, KotlinTypeName::Resolved(_)),
                        );
                        match resolution {
                            KotlinTypeName::Resolved(fqn) => Some(fqn),
                            _ => None,
                        }
                    },
                    |identity| external.hierarchy_supertypes(&recorder, identity),
                )
            },
        )
    }

    pub(super) fn kotlin_direct_descendants_within(
        &self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        if scope.cancellation().is_cancelled() {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        let mut answer = None;
        self.native_hierarchy_query(Some(unit), &[Language::Kotlin], &mut |query| {
            answer = Some(query.direct_descendants_within(unit, scope));
        });
        answer.expect("hierarchy query runs once")
    }

    fn native_hierarchy_query(
        &self,
        root: Option<&CodeUnit>,
        candidate_languages: &[Language],
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        let _scope = AnalyzerQueryScope::new(self);
        crate::analyzer::jvm::native_hierarchy::with_native_query(
            self.tree_sitter_analyzer(),
            root,
            candidate_languages,
            &mut |_, _| {},
            &mut |_, _| {},
            run,
        );
    }
}

/// Kotlin's half of the #1477 member-family capability.
///
/// The workspace member's own family stays `unsupported` for the reason the
/// total support table states: Kotlin's ancestor walk does not distinguish an
/// interface edge from a superclass edge, so an edge's relation would be
/// unstatable. What Kotlin does answer is the *external-root* question (#2580):
/// the workspace declarations that implement one exact JDK member, enumerated
/// from the JVM realm's own supertype facts. Publishing the provider with that
/// one answered half is what lets the composite route the external identity to
/// this analyzer instead of refusing the whole JVM realm.
impl brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyProvider
    for KotlinAnalyzer
{
    fn member_family_capability(
        &self,
        _member: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability {
        brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyCapability::Unsupported
    }

    fn member_family(
        &self,
        _member: &CodeUnit,
        _cancellation: Option<&CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer {
        brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer::unsupported_answer()
    }

    fn external_member_family(
        &self,
        identity: &JvmExternalMemberIdentity,
        max_visits: usize,
        cancellation: Option<&CancellationToken>,
    ) -> ExternalMemberFamilyAnswer {
        self.resolve_external_member_family(self, identity, max_visits, cancellation)
    }
}

#[cfg(test)]
mod external_closure_tests {
    use super::*;
    use crate::analyzer::jvm::external::{TestClassFile, write_test_class_jar};
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::config::{
        AnalyzerConfig, JvmAnalyzerConfig, JvmExternalArtifact, JvmExternalDependencies,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#10497: Kotlin dropped unresolved external intermediates from closed families")]
    fn kotlin_external_intermediate_jar_closure() {
        for present in [true, false] {
            let project = InlineTestProject::with_language(Language::Kotlin)
                .file(
                    "app/Foo.kt",
                    "package app\nclass Foo : org.example.Base() { override fun close() {} }",
                )
                .build();
            let dir = tempfile::tempdir().unwrap();
            let jar = dir.path().join("dependency.jar");
            if present {
                write_test_class_jar(
                    &jar,
                    &[TestClassFile {
                        internal_name: "org/example/Base",
                        super_internal_name: "java/io/InputStream",
                        methods: &[],
                        private_nested: false,
                    }],
                );
            }
            let kotlin = KotlinAnalyzer::new_with_config(
                project.project_dyn(),
                AnalyzerConfig {
                    jvm: JvmAnalyzerConfig {
                        external_dependencies: JvmExternalDependencies {
                            artifact_paths: vec![JvmExternalArtifact {
                                artifact_path: jar,
                                ..Default::default()
                            }],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            let answer =
                kotlin.external_root_hierarchy(&kotlin, "java.io.InputStream", usize::MAX, None);
            if present {
                assert_eq!(answer.status, KotlinExternalRootHierarchyStatus::Complete);
                assert_eq!(
                    answer
                        .descendants
                        .iter()
                        .map(CodeUnit::fq_name)
                        .collect::<Vec<_>>(),
                    ["app.Foo"]
                );
            } else {
                assert_eq!(
                    answer.status,
                    KotlinExternalRootHierarchyStatus::Incomplete(
                        KotlinExternalRootHierarchyIncompleteReason::UnresolvedSupertype
                    )
                );
            }
        }
    }
}
