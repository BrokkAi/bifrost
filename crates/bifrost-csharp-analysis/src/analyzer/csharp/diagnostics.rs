//! The analysis-side entry point for C#'s semantic diagnostics.
//!
//! The language logic lives in [`brokk_bifrost_csharp::diagnostics`]. What
//! stays here is what that crate cannot name: the downcast that produces the
//! C# analysis source, and the retained external surface -- the assembly
//! declaration index plus the dependency-discovery evidence -- that answers
//! what the workspace's compiled references prove about a name.
//!
//! Every read below is a *peek*. [`CSharpAnalyzer::retained_external_index`]
//! only peeks at a retained cell, because
//! `CSharpExternalDeclarationIndex::build_for_project` walks the project for
//! `project.assets.json` files and decodes assembly metadata, and #1615 forbids
//! that work inside a diagnostic request. An index no earlier resolution or
//! [`IAnalyzer::warm_query_indexes`] pass has built is an unknown boundary, not
//! a reason to go and build one.
//!
//! Both call sites pass the *dispatching* analyzer, because the retained
//! discovery evidence is published on the analyzer a host ran discovery
//! against, which in a workspace is the composite one and not the C# delegate.

use std::sync::{Arc, OnceLock};

use brokk_bifrost_analysis::analyzer::semantic_model::CatalogError;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyBoundaryEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::dependency_discovery_incomplete_reasons;

use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

use crate::analyzer::CSharpAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticIncompleteReason;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_csharp::diagnostics::{
    CSharpExternalEvidence, CSharpExternalNamespace, CSharpExternalTypes, CSharpMemberSurface,
};

use crate::analyzer::csharp::external::{
    CSharpExternalDeclarationIndex, csharp_type_reference_keys,
};
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::analyzer::query_token::QueryScope;

pub(crate) fn collect_csharp_semantic_diagnostics(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
) -> SemanticDiagnosticReport {
    let Some(csharp) = resolve_analyzer::<CSharpAnalyzer>(analyzer) else {
        let mut report = SemanticDiagnosticReport::new();
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: "no C# analyzer serves this file".to_string(),
            }],
        );
        return report;
    };
    let external = RetainedCSharpExternal {
        analyzer,
        csharp,
        index: csharp.retained_external_index(),
        overlay: analyzer.semantic_model_overlay_read().published(),
        forward_sources_complete: OnceLock::new(),
        evidence: analyzer.dependency_discovery_evidence(Language::CSharp),
    };
    let limit = brokk_bifrost_csharp::diagnostics::MAX_CSHARP_SEMANTIC_DIAGNOSTIC_BYTES;
    if source.len() > limit {
        let mut report = SemanticDiagnosticReport::new();
        report.push_incomplete(None, vec![SemanticDiagnosticIncompleteReason::Truncated]);
        return report;
    }
    // Diagnostics have a bounded syntax-only contract. Index admission can
    // decline this source independently, so use the same configured scan with
    // the diagnostic parser rather than requiring a published file state.
    let snapshot = csharp
        .inner
        .source_snapshot_limited(file, limit)
        .ok()
        .flatten();
    if snapshot
        .as_ref()
        .is_none_or(|(_, snapshot)| snapshot.source() != source)
    {
        let mut report = SemanticDiagnosticReport::new();
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: "diagnostic source differs from the selected source snapshot".to_owned(),
            }],
        );
        return report;
    }
    let oid = snapshot.as_ref().expect("matching source snapshot").1.oid();
    let parse = match csharp
        .inner
        .path_parse_for_source_with_oid(file, source, Some(oid))
    {
        Ok(parse) => parse,
        Err(error) => {
            let mut report = SemanticDiagnosticReport::new();
            report.push_incomplete(
                None,
                vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                    detail: format!("configured source reading failed: {error}"),
                }],
            );
            csharp.inner.record_store_error(error);
            return report;
        }
    };
    let scan = parse
        .preprocessor
        .as_ref()
        .expect("configured source has preprocessing evidence")
        .as_any()
        .downcast_ref::<brokk_bifrost_csharp::preprocessor::PreprocessorScan>()
        .expect("C# source has a C# scan");
    let Some(tree) =
        brokk_bifrost_csharp::preprocessor::parse_csharp_scan_with_cancellation(source, scan, None)
    else {
        let mut report = SemanticDiagnosticReport::new();
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: "C# source did not parse".to_owned(),
            }],
        );
        return report;
    };
    let report = brokk_bifrost_csharp::diagnostics::collect_csharp_semantic_diagnostics_with_scan(
        csharp, token, &external, file, source, &tree, scan,
    );
    brokk_bifrost_analysis::analyzer::semantic_model::runtime::degrade_pack_gap_absences(
        analyzer, report,
    )
}

/// The external C# facts a diagnostic request may read: the assembly index an
/// earlier pass built, and what a discovery run retained. Both are analyzer
/// state a host produced earlier. Nothing here reads an assembly, opens
/// `project.assets.json`, or starts discovery.
struct RetainedCSharpExternal<'a> {
    analyzer: &'a dyn IAnalyzer,
    csharp: &'a CSharpAnalyzer,
    index: Option<Arc<CSharpExternalDeclarationIndex>>,
    overlay: Option<Arc<SemanticModelOverlay>>,
    forward_sources_complete: OnceLock<Result<(), SemanticDiagnosticIncompleteReason>>,
    evidence: Option<DependencyBoundaryEvidence>,
}

/// Constructed only after the complete retained index and readable forward
/// rows have both ruled out every candidate. No missing-reader empty default.
struct CompleteCSharpExternalMiss;

impl RetainedCSharpExternal<'_> {
    /// Why an index that was never built cannot answer.
    ///
    /// Discovery evidence refines the boundary: no discovery at all is
    /// `ExternalUnknown`, a discovery that could not read everything is
    /// `Truncated`, and a complete discovery whose artifacts nothing has
    /// indexed yet is `ExternalDeclaredUnindexed`.
    fn unbuilt_reason(&self) -> SemanticDiagnosticIncompleteReason {
        dependency_discovery_incomplete_reasons(self.evidence.as_ref())
            .pop()
            .unwrap_or(
                SemanticDiagnosticIncompleteReason::MissingDependencyDiscovery {
                    boundary: BoundaryStatus::ExternalDeclaredUnindexed,
                },
            )
    }
    fn complete_miss(
        &self,
        forwards: Result<Option<Vec<String>>, CatalogError>,
    ) -> Result<CompleteCSharpExternalMiss, SemanticDiagnosticIncompleteReason> {
        if let Some(reason) = self.unreadable() {
            return Err(reason);
        }
        let index = self.index.as_deref().expect("readable index was built");
        let detail = match forwards {
            Ok(Some(reasons)) if reasons.is_empty() => {
                // The cell answers from the overlay this call obtained, whose
                // getter recorded the Models key, and lives for this call only.
                if let Some(overlay) = self.overlay.as_ref() {
                    let key = brokk_bifrost_analysis::analyzer::ReadKey::Models(
                        brokk_bifrost_analysis::analyzer::semantic::StableDigest::sha256(
                            overlay.active_model_set_hash(),
                        ),
                    );
                    debug_assert!(
                        brokk_bifrost_analysis::analyzer::i_analyzer::read_key_recorded_on_active_ledgers(
                            self.analyzer,
                            &key,
                        ),
                        "forward-source coverage requires the selected model publication key"
                    );
                }
                let coverage = self.forward_sources_complete.get_or_init(|| {
                    let packs = index.forwarding_packs();
                    if packs.is_empty() {
                        return Ok(());
                    }
                    let complete = self.overlay.as_ref().map_or(Ok(None), |overlay| {
                        overlay.type_forward_sources_complete(packs)
                    });
                    let detail = match complete {
                        Ok(Some(true)) => return Ok(()),
                        Ok(Some(false)) => format!(
                            "the activated semantic-pack catalog has not read every \
                             forwarding pack: {packs:?}"
                        ),
                        Ok(None) => index
                            .unreadable_type_forwards()
                            .expect("forwarding packs are present"),
                        Err(error) => {
                            format!("forwarding assembly identities are unreadable: {error}")
                        }
                    };
                    Err(SemanticDiagnosticIncompleteReason::TypeForwardBoundary { detail })
                });
                coverage.clone()?;
                return Ok(CompleteCSharpExternalMiss);
            }
            Ok(Some(reasons)) => reasons.join("; "),
            Ok(None) => match index.unreadable_type_forwards() {
                Some(detail) => detail,
                // Every artifact was read and none carries forward rows, so
                // absence does not depend on an activated catalog reader.
                None => return Ok(CompleteCSharpExternalMiss),
            },
            Err(error) => format!(
                "forward rows are unreadable in the activated semantic-pack catalog: {error}"
            ),
        };
        Err(SemanticDiagnosticIncompleteReason::TypeForwardBoundary { detail })
    }
}

impl CSharpExternalEvidence for RetainedCSharpExternal<'_> {
    fn unreadable(&self) -> Option<SemanticDiagnosticIncompleteReason> {
        let Some(index) = self.index.as_deref() else {
            return Some(self.unbuilt_reason());
        };
        if index.is_complete() {
            return None;
        }
        // Truncated or malformed metadata holds an unknown remainder, so no
        // miss against this index proves anything. An error names a pack that
        // could not be decoded; a warning means the decode gave up part way.
        let worst = index
            .production_diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.severity == ProducerDiagnosticSeverity::Error);
        Some(match worst {
            Some(diagnostic) => SemanticDiagnosticIncompleteReason::CorruptSemanticPack {
                detail: format!("{}: {}", diagnostic.code, diagnostic.message),
            },
            None => SemanticDiagnosticIncompleteReason::Truncated,
        })
    }

    fn surface_is_known(&self) -> bool {
        self.index
            .as_deref()
            .is_some_and(|index| index.proves_absence())
    }

    fn declares_namespace(&self, namespace: &str) -> CSharpExternalNamespace {
        if self
            .index
            .as_deref()
            .is_some_and(|index| index.declares_namespace(namespace))
        {
            return CSharpExternalNamespace::Declared;
        }
        let forwards = self
            .overlay
            .as_ref()
            .map_or(Ok(None), |overlay| {
                overlay.namespace_type_forward_boundaries(namespace)
            })
            .map(|pairs| {
                pairs.map(|pairs| {
                    if pairs.is_empty() {
                        Vec::new()
                    } else {
                        vec![format!(
                            "namespace {namespace} crosses forwarding assemblies: {pairs:?}"
                        )]
                    }
                })
            });
        // The only construction of Absent requires complete-answer evidence.
        match self.complete_miss(forwards) {
            Ok(CompleteCSharpExternalMiss) => CSharpExternalNamespace::Absent,
            Err(reason) => CSharpExternalNamespace::Unknown(reason),
        }
    }

    fn resolve_type(&self, file: &ProjectFile, identity: &str) -> CSharpExternalTypes {
        let scope = AnalyzerQueryScope::new(self.csharp);
        let token = scope.token();
        let Some(index) = self.index.as_deref() else {
            return CSharpExternalTypes::Unknown(self.unbuilt_reason());
        };
        // The same four inputs `CSharpAnalyzer::external_type_candidates`
        // resolves with, read from the analyzer's memo cells rather than
        // recomputed.
        let matched = index.resolve_in_file(
            identity,
            &self.csharp.namespace_of_file(file),
            &self.csharp.using_namespaces_of(token, file),
            &self.csharp.using_aliases_of(token, file),
        );
        // Two assemblies publishing the same identity are one type as far as a
        // name lookup is concerned; only distinct identities are an ambiguity.
        let distinct: HashSet<&str> = matched.iter().map(|ty| ty.fqn()).collect();
        let mut identities = distinct.into_iter();
        match (identities.next(), identities.len()) {
            (None, _) => {
                let namespace = self.csharp.namespace_of_file(file);
                let usings = self.csharp.using_namespaces_of(token, file);
                let aliases = self.csharp.using_aliases_of(token, file);
                let forwards = self.overlay.as_ref().map_or(Ok(None), |overlay| {
                    let mut reasons = Vec::new();
                    for name in csharp_type_reference_keys(identity, &namespace, &usings, &aliases)
                    {
                        let Some(found) = overlay.type_forward_miss_boundaries(&name)? else {
                            return Ok(None);
                        };
                        reasons.extend(found);
                    }
                    reasons.sort();
                    reasons.dedup();
                    Ok(Some(reasons))
                });
                match self.complete_miss(forwards) {
                    Ok(CompleteCSharpExternalMiss) => CSharpExternalTypes::None,
                    Err(reason) => CSharpExternalTypes::Unknown(reason),
                }
            }
            (Some(fqn), 0) => CSharpExternalTypes::One {
                fqn: fqn.to_string(),
            },
            (Some(_), rest) => CSharpExternalTypes::Many { count: rest + 1 },
        }
    }

    fn resolve_member(&self, owner_fqn: &str, member: &str) -> CSharpMemberSurface {
        let Some(index) = self.index.as_deref() else {
            return CSharpMemberSurface::IncompleteOwner {
                detail: "the C# assembly index is not built".to_string(),
            };
        };
        // The owner's whole surface is its own members plus every ancestor's,
        // so the walk only reports absence once it has reached the root of the
        // chain. A link this index does not hold ends it as incomplete: the
        // members that link would have contributed are exactly the unknown
        // part (#1789).
        let mut seen: HashSet<String> = HashSet::default();
        seen.insert(owner_fqn.to_string());
        let mut pending = vec![owner_fqn.to_string()];
        while let Some(current) = pending.pop() {
            let declarations = index.types_named(&current);
            if declarations.is_empty() {
                return CSharpMemberSurface::IncompleteOwner {
                    detail: format!(
                        "`{current}` in the supertype chain of `{owner_fqn}` is not in the retained assembly index"
                    ),
                };
            }
            if !index.members_named(&current, member).is_empty() {
                return CSharpMemberSurface::Published;
            }
            for declaration in declarations {
                for supertype in declaration.supertype_names() {
                    if seen.insert(supertype.to_string()) {
                        pending.push(supertype.to_string());
                    }
                }
            }
        }
        CSharpMemberSurface::Absent
    }

    fn could_supply_extension_method(&self, namespaces: &[String], name: &str) -> bool {
        self.index
            .as_deref()
            .is_some_and(|index| index.declares_static_method_in(namespaces, name))
    }
}
