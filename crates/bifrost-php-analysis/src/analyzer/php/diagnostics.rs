//! The analysis-side entry point for PHP's semantic diagnostics.
//!
//! The language logic lives in [`brokk_bifrost_php::diagnostics`]. What stays
//! here is the one downcast that turns an `&dyn IAnalyzer` into the arguments
//! that function takes -- the PHP analysis source, the dispatching analyzer's
//! declaration index, and the bounded definition lookup -- the implementation
//! of the external-surface window over the semantic-model overlay and retained
//! discovery evidence, and the analyzer-bound fixture suite, which needs a real
//! `PhpAnalyzer` over a `TestProject`.

use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyBoundaryEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelCompleteness;

use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;

use brokk_bifrost_analysis::analyzer::semantic_model::dependency_discovery_incomplete_reasons;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use crate::analyzer::PhpAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticIncompleteReason;

use brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_php::external_surface::{
    PhpExternalMember, PhpExternalNameKind, PhpExternalSurface, PhpExternalSymbol,
};

pub(crate) fn collect_php_semantic_diagnostics(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &str,
) -> SemanticDiagnosticReport {
    let Some(php) = resolve_analyzer::<PhpAnalyzer>(analyzer) else {
        return SemanticDiagnosticReport::new();
    };
    let support =
        brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::new(
            analyzer,
            Language::None,
        );
    // Both reads are of state a host already published. Neither starts
    // dependency discovery nor touches a vendor tree.
    let external = AnalyzerPhpExternalSurface {
        overlay: analyzer.semantic_model_overlay_read().published(),
        evidence: analyzer.dependency_discovery_evidence(Language::Php),
    };
    let report = brokk_bifrost_php::diagnostics::collect_php_semantic_diagnostics(
        php, analyzer, &support, &external, file, source,
    );
    brokk_bifrost_analysis::analyzer::semantic_model::runtime::degrade_pack_gap_absences(
        analyzer, report,
    )
}

/// What the activated packs say about one member of one PHP owner, asked by
/// qualified owner name rather than by an already-resolved overlay identity.
///
/// This is the question the definition path asks. The boundary trace's PHP arm
/// cannot ask it: PHP spells qualified names with `\`, which the
/// reference-site scanner does not span, so the trace holds one written
/// segment (`prepare`) and would answer it with any activated PHP symbol of
/// that name. The definition site knows the receiver's owner, so it can ask
/// the owner-scoped question and name the exact target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PhpOverlayMember {
    /// Exactly one activated declaration answers the member; the string is its
    /// overlay identity.
    Indexed(String),
    /// The owner is published, its whole inherited surface is published with
    /// no gap, and the member is not on it.
    DeclaredAbsent,
    /// Nothing activated publishes the owner, more than one pack does, or the
    /// owner's surface has a gap. Nothing is proven either way.
    Unknown,
}

fn php_members_in_owner_closure<'a>(
    overlay: &'a SemanticModelOverlay,
    owners: impl IntoIterator<Item = &'a str>,
    member: &str,
) -> Vec<Arc<SemanticModelSymbol>> {
    owners
        .into_iter()
        .flat_map(|owner| overlay.members_of_in_family(owner, "php").records)
        .filter(|symbol| symbol.name == member)
        .collect()
}

/// The synthetic owner every PHP global-namespace function and constant hangs
/// off. Kept in step with `super::source_artifact::PHP_GLOBAL_NAMESPACE`,
/// which is the producer side of the same identity.
pub(crate) const PHP_GLOBAL_NAMESPACE_OWNER: &str =
    crate::analyzer::php::source_artifact::PHP_GLOBAL_NAMESPACE;

fn php_name_kind(
    kind: SemanticModelSymbolKind,
) -> brokk_bifrost_core::analyzer::model::DeclarationNameKind {
    use brokk_bifrost_core::analyzer::model::DeclarationNameKind;
    match kind {
        SemanticModelSymbolKind::Module => DeclarationNameKind::Namespace,
        SemanticModelSymbolKind::Function => DeclarationNameKind::Function,
        SemanticModelSymbolKind::Method | SemanticModelSymbolKind::Constructor => {
            DeclarationNameKind::Method
        }
        kind if kind.is_type_declaration() => DeclarationNameKind::Type,
        _ => DeclarationNameKind::Value,
    }
}

/// PHP declarations in the overlay whose qualified name answers `fqn`.
///
/// Matching on the qualified name keeps a terminal-name posting for an
/// unrelated symbol from answering a fully qualified question, and filtering
/// to PHP keeps another ecosystem's posting from answering at all.
fn php_overlay_symbols_named(
    overlay: &SemanticModelOverlay,
    fqn: &str,
) -> Option<Vec<Arc<SemanticModelSymbol>>> {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
    use brokk_bifrost_core::analyzer::model::{
        DeclarationNameKind, declaration_name_folds_ascii_case,
    };
    let exact = overlay.symbols_named_for(fqn, "php");
    if matches!(exact.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return None;
    }
    if fqn == PHP_GLOBAL_NAMESPACE_OWNER {
        return Some(
            exact
                .records
                .into_iter()
                .filter(|symbol| symbol.language == "php" && symbol.qualified_name == fqn)
                .collect(),
        );
    }
    let folded = overlay.type_symbols_named_for(fqn, "php");
    if matches!(folded.disposition, SemanticModelOverlayDisposition::Open(_)) {
        return None;
    }
    let mut records = folded.records;
    records.extend(exact.records.into_iter().filter(|symbol| {
        !matches!(
            php_name_kind(symbol.kind),
            DeclarationNameKind::Type | DeclarationNameKind::Namespace
        )
    }));
    Some(
        records
            .into_iter()
            .filter(|symbol| {
                symbol.language == "php"
                    && (symbol.qualified_name == fqn
                        || (declaration_name_folds_ascii_case("php", php_name_kind(symbol.kind))
                            && symbol.qualified_name.eq_ignore_ascii_case(fqn)))
            })
            .collect(),
    )
}

fn php_folded_only_unique(records: &[Arc<SemanticModelSymbol>], fqn: &str) -> bool {
    // #18036 must establish folded workspace absence before a differently
    // spelled model can bind. Keep all conflicts, including exact matches.
    matches!(records, [symbol] if symbol.qualified_name != fqn)
}

/// What the activated packs say about one PHP type name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PhpOverlayType {
    /// Exactly one activated declaration answers the name; the string is its
    /// overlay identity.
    Indexed(String),
    /// Nothing activated publishes the name, or more than one pack does.
    Unknown,
}

/// Resolve one PHP type name against the activated packs.
///
/// A namespace scaffold is filtered out: it exists so free functions have an
/// owner, and no reference can name it as a type.
pub(crate) fn php_overlay_type(
    overlay: Option<&SemanticModelOverlay>,
    fqn: &str,
) -> PhpOverlayType {
    let Some(overlay) = overlay else {
        return PhpOverlayType::Unknown;
    };
    let Some(records) = php_overlay_symbols_named(overlay, fqn) else {
        return PhpOverlayType::Unknown;
    };
    let records = records
        .into_iter()
        .filter(|symbol| {
            symbol.kind.is_type_declaration() && symbol.kind != SemanticModelSymbolKind::Module
        })
        .collect::<Vec<_>>();
    if php_folded_only_unique(&records, fqn) {
        return PhpOverlayType::Unknown;
    }
    match records.as_slice() {
        [symbol] if !symbol.provenance.ambiguous => PhpOverlayType::Indexed(symbol.id.clone()),
        _ => PhpOverlayType::Unknown,
    }
}

/// Resolve one member of one PHP owner against the activated packs.
///
/// The walk is the same one `AnalyzerPhpExternalSurface::lookup_member` takes
/// -- the owner's whole inherited closure, gated on that closure having no gap
/// -- so the definition path and the semantic-diagnostics collector agree
/// about what "the activated packs declare this member" means.
pub(crate) fn php_overlay_member(
    overlay: Option<&SemanticModelOverlay>,
    owner: &str,
    member: &str,
) -> PhpOverlayMember {
    let Some(overlay) = overlay else {
        return PhpOverlayMember::Unknown;
    };
    let Some(owners) = php_overlay_symbols_named(overlay, owner) else {
        return PhpOverlayMember::Unknown;
    };
    let owners = owners
        .into_iter()
        .filter(|symbol| {
            symbol.kind.is_type_declaration()
                && (symbol.kind != SemanticModelSymbolKind::Module
                    || symbol.qualified_name == PHP_GLOBAL_NAMESPACE_OWNER)
        })
        .collect::<Vec<_>>();
    if php_folded_only_unique(&owners, owner) {
        return PhpOverlayMember::Unknown;
    }
    let [owner_symbol] = owners.as_slice() else {
        // Nothing publishes the owner, or two packs disagree about it.
        return PhpOverlayMember::Unknown;
    };
    if owner_symbol.provenance.ambiguous {
        return PhpOverlayMember::Unknown;
    }
    let surface = overlay.owner_surface(owner_symbol);
    // `owner_surface` puts the owner first and its ancestors after, so the
    // first hit is the most derived declaration, which is the one PHP
    // dispatches to.
    let found = php_members_in_owner_closure(
        overlay,
        surface.closure.iter().map(|ancestor| ancestor.id.as_ref()),
        member,
    );
    if let Some(symbol) = found.iter().find(|symbol| !symbol.provenance.ambiguous) {
        return PhpOverlayMember::Indexed(symbol.id.clone());
    }
    if !found.is_empty() {
        // Every declaration that answers the name was flagged ambiguous by the
        // pack that published it, so no single target can be named.
        return PhpOverlayMember::Unknown;
    }
    // The global namespace is the one owner whose presence is never a claim of
    // coverage: PHP's builtin global surface is far larger than any one pack,
    // so a name missing from the scaffold proves nothing. Every other owner is
    // absent only when its whole published surface has no gap.
    if owner == PHP_GLOBAL_NAMESPACE_OWNER || !surface.gaps.is_empty() {
        PhpOverlayMember::Unknown
    } else {
        PhpOverlayMember::DeclaredAbsent
    }
}

/// The overlay and discovery evidence an analyzer already holds, presented as
/// the narrow window PHP's collector reads.
struct AnalyzerPhpExternalSurface {
    overlay: Option<Arc<SemanticModelOverlay>>,
    evidence: Option<DependencyBoundaryEvidence>,
}

impl AnalyzerPhpExternalSurface {
    fn classify(records: &[Arc<SemanticModelSymbol>]) -> PhpExternalSymbol {
        match records {
            [] => PhpExternalSymbol::Absent,
            [symbol] if !symbol.provenance.ambiguous => PhpExternalSymbol::Indexed {
                id: symbol.id.clone(),
            },
            _ => PhpExternalSymbol::Ambiguous,
        }
    }
}

impl PhpExternalSurface for AnalyzerPhpExternalSurface {
    fn lookup_type(&self, fqn: &str, kind: PhpExternalNameKind) -> PhpExternalSymbol {
        let Some(overlay) = &self.overlay else {
            return PhpExternalSymbol::Absent;
        };
        match kind {
            PhpExternalNameKind::Type => {
                let Some(records) = php_overlay_symbols_named(overlay, fqn) else {
                    return PhpExternalSymbol::Unknown;
                };
                let records = records
                    .into_iter()
                    .filter(|symbol| {
                        symbol.kind.is_type_declaration()
                            && symbol.kind != SemanticModelSymbolKind::Module
                    })
                    .collect::<Vec<_>>();
                if php_folded_only_unique(&records, fqn) {
                    return PhpExternalSymbol::Unknown;
                }
                Self::classify(&records)
            }
            PhpExternalNameKind::Function | PhpExternalNameKind::Constant => {
                use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
                let mut matched = overlay.symbols_named_for(fqn, "php");
                if matches!(
                    matched.disposition,
                    SemanticModelOverlayDisposition::Open(_)
                ) {
                    return PhpExternalSymbol::Unknown;
                }
                matched.records.retain(|symbol| {
                    symbol.qualified_name == fqn && symbol.kind != SemanticModelSymbolKind::Module
                });
                Self::classify(&matched.records)
            }
        }
    }

    fn lookup_member(&self, owner_id: &str, member: &str) -> PhpExternalMember {
        let Some(overlay) = &self.overlay else {
            return PhpExternalMember::Unproven {
                detail: "no active semantic pack publishes a PHP surface".to_owned(),
            };
        };
        let owner = overlay
            .symbols_with_id_in_family(owner_id, "php")
            .records
            .first()
            .cloned()
            .expect("the owner identity came from a lookup_type match on this overlay");
        // A member can be inherited, so the owner's whole ancestry is part of
        // the surface the lookup must check, and only a closure with no gap can
        // report the member absent.
        let surface = overlay.owner_surface(&owner);
        let found = php_members_in_owner_closure(
            overlay,
            surface.closure.iter().map(|ancestor| ancestor.id.as_ref()),
            member,
        );
        if found.is_empty() {
            return match surface.gaps.first() {
                Some(gap) => PhpExternalMember::Unproven {
                    detail: gap.to_string(),
                },
                None => PhpExternalMember::Absent,
            };
        }
        // More than one hit is the ordinary shape of an override, not a
        // conflict: a class and the interface it implements both declare the
        // method. Only a declaration an indexed pack itself flagged ambiguous
        // makes the answer ambiguous.
        if found.iter().any(|symbol| !symbol.provenance.ambiguous) {
            PhpExternalMember::Indexed
        } else {
            PhpExternalMember::Ambiguous
        }
    }

    fn namespace_surface_is_complete(&self, namespace_fq: &str) -> bool {
        let Some(overlay) = &self.overlay else {
            return false;
        };
        if namespace_fq.is_empty() {
            return false;
        }
        // A complete PSR-4 surface for `Vendor\Widget\` also covers every
        // namespace below it, so walk back toward the root.
        let mut candidate = namespace_fq;
        loop {
            let Some(records) = php_overlay_symbols_named(overlay, candidate) else {
                return false;
            };
            let records = records
                .into_iter()
                .filter(|symbol| symbol.kind == SemanticModelSymbolKind::Module)
                .collect::<Vec<_>>();
            if records
                .iter()
                .any(|symbol| symbol.qualified_name != candidate)
            {
                return false;
            }
            let covered = records.iter().any(|symbol| {
                symbol.provenance.completeness == SemanticModelCompleteness::Complete
            });
            if covered {
                return true;
            }
            match candidate.rsplit_once('.') {
                Some((head, _)) => candidate = head,
                None => return false,
            }
        }
    }

    fn declares_unindexed(&self, fqn: &str) -> bool {
        self.evidence
            .as_ref()
            .is_some_and(|evidence| evidence.declares_module_path(fqn))
    }

    fn discovery_incomplete_reasons(&self) -> Vec<SemanticDiagnosticIncompleteReason> {
        dependency_discovery_incomplete_reasons(self.evidence.as_ref())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18114: PHP modeled names need kind-aware case handling without unsound folded-only binding"
    )]
    fn php_modeled_case_lookup_preserves_workspace_shadowing_boundary() {
        use super::{PhpOverlayType, php_overlay_type};
        use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
            class, method, overlay,
        };
        let owner = class("PDO", "php");
        let method = method(&owner, "pdo.method", "prepare", None);
        let mut constant = method.clone();
        constant.id = "pdo.constant".into();
        constant.name = "ATTR_CASE".into();
        constant.kind = SemanticModelSymbolKind::Constant;
        let selected = std::sync::Arc::new(overlay(vec![owner.clone(), method, constant], vec![]));
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(selected.clone()),
            evidence: None,
        };
        use brokk_bifrost_php::external_surface::{
            PhpExternalNameKind, PhpExternalSurface, PhpExternalSymbol,
        };
        assert_eq!(
            surface.lookup_type("pdo", PhpExternalNameKind::Type),
            PhpExternalSymbol::Unknown
        );
        assert!(matches!(
            php_overlay_type(Some(&selected), "PDO"),
            PhpOverlayType::Indexed(_)
        ));
        for name in ["pdo", "Pdo"] {
            assert_eq!(
                php_overlay_type(Some(&selected), name),
                PhpOverlayType::Unknown
            );
        }
        let mut other = class("pdo", "php");
        other.provenance.pack_id = "other.pack".into();
        let conflicting = overlay(vec![owner, other], vec![]);
        assert_eq!(
            php_overlay_type(Some(&conflicting), "PDO"),
            PhpOverlayType::Unknown
        );
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(std::sync::Arc::new(conflicting)),
            evidence: None,
        };
        assert_eq!(
            surface.lookup_type("PDO", PhpExternalNameKind::Type),
            PhpExternalSymbol::Ambiguous
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18114: PHP type aliases must retain exact lookup and gate folded-only references"
    )]
    fn php_type_alias_exact_and_folded_gate() {
        use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
            class, overlay,
        };
        use brokk_bifrost_php::external_surface::{
            PhpExternalNameKind, PhpExternalSurface, PhpExternalSymbol,
        };
        let mut alias = class("MyAlias", "php");
        alias.kind = SemanticModelSymbolKind::TypeAlias;
        let selected = std::sync::Arc::new(overlay(vec![alias], vec![]));
        assert!(matches!(
            super::php_overlay_type(Some(&selected), "MyAlias"),
            super::PhpOverlayType::Indexed(_)
        ));
        assert_eq!(
            super::php_overlay_type(Some(&selected), "myalias"),
            super::PhpOverlayType::Unknown
        );
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(selected),
            evidence: None,
        };
        assert_eq!(
            surface.lookup_type("myalias", PhpExternalNameKind::Type),
            PhpExternalSymbol::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18114: a namespace scaffold must not compete with a class owner"
    )]
    fn php_namespace_scaffold_does_not_hide_class_member() {
        use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
            class, method, overlay,
        };
        let mut namespace = class("Vendor.Foo", "php");
        namespace.kind = SemanticModelSymbolKind::Module;
        let owner = class("Vendor.FOO", "php");
        let member = method(&owner, "class.run", "run", None);
        let selected = overlay(vec![namespace, owner, member], vec![]);
        assert_eq!(
            super::php_overlay_member(Some(&selected), "Vendor.FOO", "run"),
            super::PhpOverlayMember::Indexed("class.run".into())
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18114: a folded class must not compete with an exact function lookup"
    )]
    fn php_function_lookup_does_not_admit_folded_class() {
        use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
            class, method, overlay,
        };
        use brokk_bifrost_php::external_surface::{
            PhpExternalNameKind, PhpExternalSurface, PhpExternalSymbol,
        };
        let owner = class("Vendor", "php");
        let mut function = method(&owner, "vendor.foo.function", "foo", None);
        function.kind = SemanticModelSymbolKind::Function;
        function.qualified_name = "Vendor.foo".into();
        let type_symbol = class("Vendor.Foo", "php");
        let selected = std::sync::Arc::new(overlay(vec![owner, function, type_symbol], vec![]));
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(selected),
            evidence: None,
        };
        assert_eq!(
            surface.lookup_type("Vendor.foo", PhpExternalNameKind::Function),
            PhpExternalSymbol::Indexed {
                id: "vendor.foo.function".into()
            }
        );
        assert_eq!(
            surface.lookup_type("Vendor.FOO", PhpExternalNameKind::Type),
            PhpExternalSymbol::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18114: exact function and constant queries retain all non-module producer kinds"
    )]
    fn php_exact_non_type_lookup_retains_producer_kinds() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
            class, overlay,
        };
        use brokk_bifrost_php::external_surface::{
            PhpExternalNameKind, PhpExternalSurface, PhpExternalSymbol,
        };
        let selected = std::sync::Arc::new(overlay(vec![class("Vendor.foo", "php")], vec![]));
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(selected),
            evidence: None,
        };
        for kind in [PhpExternalNameKind::Function, PhpExternalNameKind::Constant] {
            assert_eq!(
                surface.lookup_type("Vendor.foo", kind),
                PhpExternalSymbol::Indexed {
                    id: "type.Vendor.foo".into()
                }
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18114: complete duplicate namespace scaffolds remain covered unless a folded variant exists"
    )]
    fn php_namespace_coverage_accepts_exact_duplicates_but_not_folded_variants() {
        use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::{
            class, overlay,
        };
        use brokk_bifrost_php::external_surface::PhpExternalSurface;
        let mut first = class("Vendor.Widget", "php");
        first.kind = SemanticModelSymbolKind::Module;
        let mut second = first.clone();
        second.id = "second.namespace".into();
        second.provenance.pack_id = "second.pack".into();
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(std::sync::Arc::new(overlay(
                vec![first.clone(), second.clone()],
                vec![],
            ))),
            evidence: None,
        };
        assert!(surface.namespace_surface_is_complete("Vendor.Widget"));
        second.name = "widget".into();
        second.qualified_name = "Vendor.widget".into();
        let surface = super::AnalyzerPhpExternalSurface {
            overlay: Some(std::sync::Arc::new(overlay(vec![first, second], vec![]))),
            evidence: None,
        };
        assert!(!surface.namespace_surface_is_complete("Vendor.Widget"));
    }

    use crate::analyzer::php::diagnostics::collect_php_semantic_diagnostics;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_core::analyzer::model::Language;

    use crate::analyzer::PhpAnalyzer;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_core::analyzer::model::SemanticDiagnostic;

    use brokk_bifrost_core::analyzer::model::SemanticDiagnosticOutcome;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_php::diagnostics::PHP_UNRECOGNIZED_MEMBER;
    use brokk_bifrost_test_macros::hardwon;
    use tempfile::TempDir;

    struct Fixture {
        _temp: TempDir,
        analyzer: PhpAnalyzer,
        root: std::path::PathBuf,
    }

    impl Fixture {
        fn file(&self, rel_path: &str) -> ProjectFile {
            brokk_bifrost_analysis::analyzer::common::project_file_for_test(&self.root, rel_path)
        }

        fn diagnostics_for(&self, rel_path: &str) -> Vec<SemanticDiagnostic> {
            self.report_for(rel_path).into_diagnostics()
        }

        fn report_for(
            &self,
            rel_path: &str,
        ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
            let file = self.file(rel_path);
            let source = self
                .analyzer
                .project()
                .read_source(&file)
                .expect("read source");
            collect_php_semantic_diagnostics(&self.analyzer, &file, &source)
        }
    }

    fn fixture(files: &[(&str, &str)]) -> Fixture {
        let temp = TempDir::new().expect("temp dir");
        let root = temp.path().to_path_buf();
        for (path, source) in files {
            ProjectFile::new(root.clone(), path)
                .write(*source)
                .unwrap_or_else(|err| panic!("write {path}: {err}"));
        }
        let project = TestProject::new(root.clone(), Language::Php);
        let analyzer = PhpAnalyzer::from_project(project);
        Fixture {
            _temp: temp,
            analyzer,
            root,
        }
    }

    #[test]
    fn php_semantic_diagnostics_suppress_composer_psr4_project_classes() {
        let fixture = fixture(&[
            (
                "composer.json",
                r#"{"autoload":{"psr-4":{"App\\":"src/"}}}"#,
            ),
            (
                "src/Domain/Service.php",
                "<?php\nnamespace App\\Domain;\nclass Service {}\n",
            ),
            (
                "src/Http/Controller.php",
                r#"<?php
namespace App\Http;

use App\Domain\Service;

class Controller {
    public function handle(Service $service): void {}
}
"#,
            ),
        ]);

        let diagnostics = fixture.diagnostics_for("src/Http/Controller.php");
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    }

    #[test]
    fn php_semantic_diagnostics_report_only_known_receiver_missing_members() {
        let fixture = fixture(&[(
            "src/Service.php",
            r#"<?php
namespace App;

class Base {
    public function inherited(): void {}
}

class Service extends Base {
    public function present(): void {}

    public function run(Service $service): void {
        $this->present();
        self::present();
        static::present();
        parent::inherited();
        $service->missing();
        $unknown->missing();
    }
}
"#,
        )]);

        let diagnostics = fixture.diagnostics_for("src/Service.php");
        assert_eq!(1, diagnostics.len(), "{diagnostics:#?}");
        assert_eq!(PHP_UNRECOGNIZED_MEMBER, diagnostics[0].kind);
        assert!(diagnostics[0].message.contains("missing"));
    }

    #[test]
    fn php_semantic_diagnostics_suppress_magic_and_trait_members() {
        let fixture = fixture(&[(
            "src/Service.php",
            r#"<?php
namespace App;

trait SharedMethods {
    public function shared(): void {}
}

class DynamicService {
    public function __call(string $name, array $args): mixed {}
    public function __get(string $name): mixed {}
    public static function __callStatic(string $name, array $args): mixed {}
}

class TraitService {
    use SharedMethods;

    public function run(): void {
        $this->shared();
    }
}

function run(DynamicService $service): void {
    $service->dynamicCall();
    $service->dynamicProperty;
    DynamicService::dynamicStaticCall();
}
"#,
        )]);

        let diagnostics = fixture.diagnostics_for("src/Service.php");
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    }

    #[test]
    fn php_semantic_diagnostics_do_not_leak_bindings_into_nested_functions() {
        let fixture = fixture(&[(
            "src/Service.php",
            r#"<?php
namespace App;

class Service {}

function run(Service $service): void {
    function inner(): void {
        $service->missing();
    }
}
"#,
        )]);

        let diagnostics = fixture.diagnostics_for("src/Service.php");
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    }

    #[test]
    fn php_semantic_diagnostics_record_an_unknown_vendor_boundary_without_erroring() {
        // Nothing indexed `Vendor\Package` and no host ran Composer discovery,
        // so the reference must stay silent -- but the report now says why
        // instead of dropping the reference on the floor.
        let fixture = fixture(&[(
            "src/Service.php",
            r#"<?php
namespace App;

class Service {
    private \Vendor\Package\MissingType $value;
}
"#,
        )]);

        let report = fixture.report_for("src/Service.php");

        assert!(report.diagnostics().is_empty(), "{:#?}", report.outcomes());
        assert!(
            report.outcomes().iter().any(|outcome| matches!(
                outcome,
                SemanticDiagnosticOutcome::Incomplete { reasons, .. }
                    if reasons.iter().any(|reason| matches!(
                        reason,
                        brokk_bifrost_analysis::analyzer::SemanticDiagnosticIncompleteReason::MissingDependencyDiscovery { .. }
                    ))
            )),
            "{:#?}",
            report.outcomes()
        );
    }

    #[test]
    fn php_semantic_diagnostics_record_dynamic_behavior_instead_of_silence() {
        let fixture = fixture(&[(
            "src/Dynamic.php",
            r#"<?php
namespace App;

class Anchor {}

function run($target, $method, $className): void {
    $target->$method();
    new $className();
}
"#,
        )]);

        let report = fixture.report_for("src/Dynamic.php");

        assert!(report.diagnostics().is_empty(), "{:#?}", report.outcomes());
        assert!(
            report.outcomes().iter().any(|outcome| matches!(
                outcome,
                SemanticDiagnosticOutcome::Incomplete { reasons, .. }
                    if reasons.iter().any(|reason| matches!(
                        reason,
                        brokk_bifrost_analysis::analyzer::SemanticDiagnosticIncompleteReason::DynamicBehavior { .. }
                    ))
            )),
            "{:#?}",
            report.outcomes()
        );
    }

    #[test]
    fn php_semantic_diagnostics_suppress_imported_aliases_and_builtins() {
        let fixture = fixture(&[
            (
                "src/Service.php",
                r#"<?php
namespace App;

class Service {}
function render_view(): void {}
const READY = 1;
"#,
            ),
            (
                "src/Controller.php",
                r#"<?php
namespace App\Http;

use App\Service as S;
use function App\render_view as rv;
use const App\READY as READY_FLAG;

class Controller {
    public function handle(S $service): void {
        rv();
        READY_FLAG;
        strlen("ok");
    }
}
"#,
            ),
        ]);

        let diagnostics = fixture.diagnostics_for("src/Controller.php");
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    }

    #[test]
    fn php_semantic_diagnostics_suppress_unqualified_functions_and_constants() {
        let fixture = fixture(&[(
            "src/Service.php",
            r#"<?php
namespace App;

class Anchor {}

function run(): void {
    str_replace("old", "new", "old");
    may_fallback_to_global();
    MAY_FALLBACK_TO_GLOBAL;
}
"#,
        )]);

        let diagnostics = fixture.diagnostics_for("src/Service.php");
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
    }

    #[test]
    fn php_semantic_diagnostics_suppress_dynamic_constructs_and_malformed_files() {
        let fixture = fixture(&[
            (
                "src/Dynamic.php",
                r#"<?php
namespace App;

class Anchor {}

function run($target, $method, $className): void {
    $target->$method();
    $className::factory();
    $callable();
    new $className();
}
"#,
            ),
            (
                "src/Broken.php",
                "<?php\nnamespace App;\nclass Broken { public function run(: void { MissingType; }\n",
            ),
        ]);

        let dynamic_diagnostics = fixture.diagnostics_for("src/Dynamic.php");
        assert!(dynamic_diagnostics.is_empty(), "{dynamic_diagnostics:#?}");
        let broken_diagnostics = fixture.diagnostics_for("src/Broken.php");
        assert!(broken_diagnostics.is_empty(), "{broken_diagnostics:#?}");
    }

    #[test]
    #[hardwon("#4271: ambiguous PHP classes must not select the first parent")]
    fn php_semantic_diagnostics_abstain_on_parent_of_ambiguous_class() {
        let fixture = fixture(&[
            ("src/Bases.php", "<?php\nclass BaseA {}\nclass BaseB {}\n"),
            (
                "src/AConditional.php",
                r#"<?php
if (PHP_VERSION_ID > 0) {
    class Conditional extends BaseA {
        public static function run(): void { parent::inherited(); }
    }
}
"#,
            ),
            (
                "src/BConditional.php",
                r#"<?php
if (PHP_VERSION_ID > 0) {
    class Conditional extends BaseB {
        public static function run(): void { parent::inherited(); }
    }
}
"#,
            ),
        ]);

        let declarations = fixture
            .analyzer
            .definitions("Conditional")
            .collect::<Vec<_>>();
        assert_eq!(2, declarations.len(), "{declarations:#?}");
        for path in ["src/AConditional.php", "src/BConditional.php"] {
            let diagnostics = fixture.diagnostics_for(path);
            assert!(diagnostics.is_empty(), "{path}: {diagnostics:#?}");
        }
    }
}
