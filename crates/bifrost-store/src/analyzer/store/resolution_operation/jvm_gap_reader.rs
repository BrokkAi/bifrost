//! Name-keyed reverse gaps of the selected JVM mounts.
//!
//! A producer that cannot name the receiver of a syntactic convention publishes
//! one name-keyed reverse gap (`covers = 6`, `subject = -1`, `lookup = <name
//! identity>`) instead of a reference row. Nomination cannot see such a file,
//! so this reader answers the other half of the spelling argument: which
//! selected mounts hold a gap keyed by a name the target can be written with.
//!
//! The keys are typed. Nomination over-nominates on purpose, because
//! confirmation filters its rows; a gap cannot be filtered, so a gap that
//! matches too much makes unrelated targets Incomplete and one that matches too
//! little is a false complete. A key therefore names one lookup identity of a
//! target's own member name or alias in a namespace its references use, and
//! never an owner segment.

use super::jvm_reverse_rows::JVM_STORAGE_LANGUAGES;
use super::nominal_reverse::{GapKey, MountGapKey};
use super::*;
use crate::analyzer::resolution::{ResolutionLookupSemanticRecipe, SemanticId, SharedNameInterner};
use crate::analyzer::store::resolution_prepare::resolution_rows::{
    gap_origin_code, gap_origin_from_code,
};
use crate::analyzer::store::selected_read::queries::jvm::{
    JvmGapProbe, JvmGapProbes, JvmNameKeyedGaps,
};
use brokk_bifrost_core::analyzer::structural::resolution::{
    ALL_RESOLUTION_GAP_ORIGIN_KINDS, ResolutionGapOrigin, ResolutionGapOriginKind,
};

/// How a gap origin reaches the name-keyed reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GapOriginRole {
    /// A name-keyed boundary that a target's own keys match.
    Member,
    /// Already read through another reader, so the name-keyed reader ignores it.
    CoveredElsewhere(CoveredBy),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoveredBy {
    /// A gap carrying the `OmittedReference` route also pushes a reference
    /// enumeration frontier (`covers = 1`), which makes every target of that
    /// file Incomplete through the mount inventory. No other `UnsupportedRoute`
    /// route publishes a name-keyed row at the universal root.
    OmittedReferenceEnumeration,
    /// A qualified-reference gap keeps its reference identifier, so its site is
    /// a nominated row that confirmation decides (an unresolved receiver is
    /// Undecided). A gap without an identifier publishes a `covers = 3`
    /// inventory frontier instead.
    QualifiedReferenceRow,
}

/// Classify every persisted gap origin. The match has no wildcard arm: adding
/// an origin is a compile error until it is decided here. Every origin that is
/// not provably read elsewhere is a `Member`, which fails closed.
pub(super) const fn classify_gap_origin(origin: ResolutionGapOriginKind) -> GapOriginRole {
    match origin {
        ResolutionGapOriginKind::UnsupportedRoute => {
            GapOriginRole::CoveredElsewhere(CoveredBy::OmittedReferenceEnumeration)
        }
        ResolutionGapOriginKind::QualifiedReference => {
            GapOriginRole::CoveredElsewhere(CoveredBy::QualifiedReferenceRow)
        }
        ResolutionGapOriginKind::ConventionBoundary
        | ResolutionGapOriginKind::UnsupportedTypeSyntax
        | ResolutionGapOriginKind::UnsupportedExpression
        | ResolutionGapOriginKind::UnsupportedScopeOrBinder
        | ResolutionGapOriginKind::AmbiguousQualifiedType
        | ResolutionGapOriginKind::InferredType
        | ResolutionGapOriginKind::PostfixArrayDimensions
        | ResolutionGapOriginKind::AmbiguousNumericLiteral
        | ResolutionGapOriginKind::ImplicitConstructor
        | ResolutionGapOriginKind::UnsupportedHierarchyTraversal
        | ResolutionGapOriginKind::UnsupportedVisibility
        | ResolutionGapOriginKind::UnsupportedImplicitReceiver
        | ResolutionGapOriginKind::UnsupportedCallApplicability
        | ResolutionGapOriginKind::UnsupportedPlacementBoundary
        | ResolutionGapOriginKind::MalformedSyntax
        | ResolutionGapOriginKind::UnsupportedActivationSourceOrder
        | ResolutionGapOriginKind::UnsupportedActivationScopeWide
        | ResolutionGapOriginKind::UnsupportedActivationDeclaredHead
        | ResolutionGapOriginKind::MissingBinder
        | ResolutionGapOriginKind::UnsupportedMemberScope
        | ResolutionGapOriginKind::UnprovenActivation
        | ResolutionGapOriginKind::GeneratedItemSurface
        | ResolutionGapOriginKind::ExternalPreludeBoundary
        | ResolutionGapOriginKind::MacroArgument
        | ResolutionGapOriginKind::UnexpandedItemMacro
        | ResolutionGapOriginKind::UnexpandedImplMacro
        | ResolutionGapOriginKind::UnsupportedExpressionType
        | ResolutionGapOriginKind::FileProgramEvidence
        | ResolutionGapOriginKind::UnsupportedLiteralReceiver
        | ResolutionGapOriginKind::UnknownMacroMeaning
        | ResolutionGapOriginKind::UnsuffixedIntegerLiteral
        | ResolutionGapOriginKind::UnsuffixedFloatLiteral
        | ResolutionGapOriginKind::CompilationImportsUnenumerated => GapOriginRole::Member,
    }
}

/// The persisted origin codes a key may match, built from the classification.
fn member_origin_codes() -> Vec<i64> {
    let codes = ALL_RESOLUTION_GAP_ORIGIN_KINDS
        .iter()
        .filter(|&&origin| classify_gap_origin(origin) == GapOriginRole::Member)
        .map(|&origin| gap_origin_code(ResolutionGapOrigin::from_kind(origin)))
        .collect::<Vec<_>>();
    assert!(!codes.is_empty(), "no persisted gap origin is a member gap");
    codes
}

/// The persisted lookup identity of a lookup recipe's request-local shared
/// name. A request can use a different ID than the store for a name it met
/// before its committed publication, and a name the store never published has
/// no persisted ID: nothing published can match it, so there is no probe.
fn persisted_lookup_identity(names: &dyn SharedNameInterner, lookup: SemanticId) -> Option<i64> {
    let request = lookup.shared_name_id()?;
    names
        .to_persisted(request)
        .map(|stored| i64::from(stored.get()))
}

/// One selected mount that holds a gap for some key, or whose gap rows cannot
/// be read.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct GapOpenMount {
    pub(super) ordinal: u32,
    pub(super) blob_id: i64,
    pub(super) reason: GapOpenReason,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum GapOpenReason {
    /// A published gap row and the origin its reason states.
    Gap {
        reason: SemanticId,
        origin: ResolutionGapOrigin,
    },
    /// A gap row whose reason row is missing, or a mount whose bundle is not
    /// completely published: absence of a row proves nothing, so the mount is
    /// open.
    Unreadable,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct GapOpenMounts {
    pub(super) mounts: Vec<GapOpenMount>,
}

impl SelectedResolutionOperation<'_, '_> {
    /// Read, in one recorded selected statement, every name-keyed reverse gap
    /// whose lookup identity is one of `keys`. `None` means the request was
    /// cancelled; a partial read is never returned. A row whose persisted
    /// origin this build cannot decode is a typed corruption error, never an
    /// absent gap.
    pub(super) fn jvm_gap_open_mounts(
        &self,
        keys: &[MountGapKey],
        cancellation: &CancellationToken,
    ) -> Result<Option<GapOpenMounts>> {
        let mut probes = Vec::new();
        let mut languages = Vec::new();
        let names = self.ready.shared_names();
        let origins = member_origin_codes();
        for MountGapKey {
            storage_language,
            key: GapKey {
                namespace,
                spelling,
            },
        } in keys
        {
            let semantic_language = JVM_STORAGE_LANGUAGES
                .iter()
                .find(|(_, storage)| storage == storage_language)
                .map(|(language, _)| *language)
                .unwrap_or_else(|| panic!("{storage_language:?} is not a JVM storage language"));
            let lookup =
                ResolutionLookupSemanticRecipe::new(semantic_language, *namespace, spelling)
                    .semantic(&names);
            let Some(identity) = persisted_lookup_identity(&names, lookup) else {
                continue;
            };
            if !languages.contains(&semantic_language) {
                languages.push(semantic_language);
            }
            probes.push(JvmGapProbe {
                storage_language,
                identity,
                origins: origins.clone(),
            });
        }
        if probes.is_empty() {
            return Ok(Some(GapOpenMounts::default()));
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let rows = match self
            .ready
            .recorded_read()
            .selection::<JvmNameKeyedGaps>(&JvmGapProbes {
                probes,
                languages,
                known_origins: ALL_RESOLUTION_GAP_ORIGIN_KINDS
                    .iter()
                    .map(|&origin| gap_origin_code(ResolutionGapOrigin::from_kind(origin)))
                    .collect(),
            }) {
            Ok(rows) => rows,
            Err(error)
                if error.is_cancelled()
                    || error.is_sqlite_interrupted()
                    || cancellation.is_cancelled()
                    || self
                        .ready
                        .inventory
                        .selected_read_cancellation()
                        .is_cancelled() =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut mounts = Vec::with_capacity(rows.len());
        for row in rows {
            let reason = match (row.reason, row.origin) {
                (Some(reason), Some(origin)) => GapOpenReason::Gap {
                    reason: SemanticId::local(row.ordinal, reason),
                    origin: gap_origin_from_code(origin)?,
                },
                _ => GapOpenReason::Unreadable,
            };
            mounts.push(GapOpenMount {
                ordinal: row.ordinal,
                blob_id: row.blob_id,
                reason,
            });
        }
        mounts.sort_by_key(|mount| (mount.ordinal, mount.blob_id));
        mounts.dedup();
        Ok(Some(GapOpenMounts { mounts }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    use brokk_bifrost_store_api::resolution::SharedNameId;

    #[test]
    fn only_two_origins_are_read_elsewhere() {
        let covered = ALL_RESOLUTION_GAP_ORIGIN_KINDS
            .iter()
            .copied()
            .filter(|&origin| {
                matches!(
                    classify_gap_origin(origin),
                    GapOriginRole::CoveredElsewhere(_)
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            covered,
            [
                ResolutionGapOriginKind::UnsupportedRoute,
                ResolutionGapOriginKind::QualifiedReference
            ]
        );
        let codes = member_origin_codes();
        assert!(
            codes.contains(&gap_origin_code(ResolutionGapOrigin::from_kind(
                ResolutionGapOriginKind::ConventionBoundary
            )))
        );
        for origin in [
            ResolutionGapOrigin::from_kind(ResolutionGapOriginKind::UnsupportedRoute),
            ResolutionGapOrigin::QualifiedReference,
        ] {
            assert!(!codes.contains(&gap_origin_code(origin)), "{origin:?}");
        }
    }

    #[test]
    fn a_probe_binds_the_persisted_identity_never_the_request_local_one() {
        use crate::analyzer::store::resolution::{SharedNameCache, SharedNameTable};
        let mut connection =
            rusqlite::Connection::open_in_memory().expect("shared-name store connection");
        crate::cache_db::configure_connection(&mut connection).expect("configure store");
        crate::cache_db::migrate(&mut connection).expect("migrate store");
        let cache = SharedNameCache::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        );
        let table = SharedNameTable::new(cache);
        let names = table.interner(&connection);
        let recipe = ResolutionLookupSemanticRecipe::new(
            Language::Java,
            ResolutionNamespace::Callable,
            "next",
        );
        let lookup = recipe.semantic(&names);
        let request = lookup.shared_name_id().expect("a shared lookup");
        // A name the store has not published has no persisted identity.
        assert_eq!(persisted_lookup_identity(&names, lookup), None);
        // Once the name is published under a different identity, the request
        // keeps its own ID and the probe must bind the stored one.
        let stored = SharedNameId::interned(4242);
        assert!(
            table.admit_persisted_names(&[(recipe.name_digest, stored)], &CancellationToken::new())
        );
        let names = table.interner(&connection);
        assert_ne!(request, stored);
        assert_eq!(
            persisted_lookup_identity(&names, lookup),
            Some(i64::from(stored.get()))
        );
    }
}
