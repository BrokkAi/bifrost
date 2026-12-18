use brokk_bifrost_analysis::analyzer::usages::get_type::{
    TypeLookupDiagnostic, TypeLookupOutcome, TypeLookupStatus,
};

use brokk_bifrost_analysis::analyzer::usages::get_type::candidates_outcome_with_target_kind;

use brokk_bifrost_analysis::analyzer::usages::get_type::no_type;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use crate::analyzer::usages::get_definition::java::JavaResolutionSession;

use crate::analyzer::usages::get_definition::java::JavaTypeLookupResolution;

use crate::analyzer::usages::get_definition::java::java_type_lookup_resolution_in_session;

use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

use brokk_bifrost_core::analyzer::definition_lookup::BoundedDefinitionLookup;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use tree_sitter::Tree;

pub(crate) fn resolve_java_type_bounded(
    analyzer: &dyn IAnalyzer,
    session: &JavaResolutionSession<'_>,
    file: &ProjectFile,
    source: &str,
    tree: Option<&Tree>,
    site: &ResolvedReferenceSite,
) -> BoundedResolution<TypeLookupOutcome> {
    session.type_names.activate(analyzer);
    let Some(tree) = tree else {
        return session.finish(no_type(
            "java_parse_failed",
            "Java source could not be parsed",
        ));
    };
    let Some(resolution) = java_type_lookup_resolution_in_session(
        analyzer,
        session,
        file,
        source,
        tree.root_node(),
        site,
    ) else {
        let mut outcome = no_type(
            "no_explicit_type",
            format!(
                "`{}` does not have a supported explicit Java type",
                site.text
            ),
        );
        if let Some(peers) = session.peer_downgrade(analyzer) {
            outcome.status = TypeLookupStatus::Incomplete;
            outcome.diagnostics.push(TypeLookupDiagnostic {
                kind: "open_jvm_peer_type".into(),
                message: format!("peer JVM types may affect this lookup: {peers:?}"),
            });
            return session.finish_reported(outcome);
        }
        return session.finish(outcome);
    };
    let outcome = match resolution {
        JavaTypeLookupResolution::Type { fqn, target_kind } => {
            let mut candidates = session.fqn(&fqn);
            candidates.retain(|candidate| candidate.is_class());
            if candidates.is_empty() {
                no_type(
                    "no_indexed_type_definition",
                    format!("`{fqn}` resolved as a Java type but has no indexed definition"),
                )
            } else {
                candidates_outcome_with_target_kind(fqn, candidates, target_kind)
            }
        }
        JavaTypeLookupResolution::InappropriateSymbolContext => no_type(
            "inappropriate_symbol_context",
            format!(
                "`{}` is a callable declaration name, not a type-bearing expression",
                site.text
            ),
        ),
    };
    let mut outcome = outcome;
    if let Some(peers) = session.peer_downgrade(analyzer) {
        outcome.status = TypeLookupStatus::Incomplete;
        outcome.diagnostics.push(TypeLookupDiagnostic {
            kind: "open_jvm_peer_type".into(),
            message: format!("peer JVM types may affect this lookup: {peers:?}"),
        });
    }
    // A type bound past a supertype nothing resolves may be shadowed by a
    // member type that supertype declares (#14293).
    if let Some(gap) = session.open_supertype_gap()
        && outcome.status == TypeLookupStatus::Resolved
    {
        outcome.status = TypeLookupStatus::Incomplete;
        outcome.diagnostics.push(TypeLookupDiagnostic {
            kind: "open_java_supertype".into(),
            message: gap,
        });
    }
    session.finish_reported(outcome)
}
