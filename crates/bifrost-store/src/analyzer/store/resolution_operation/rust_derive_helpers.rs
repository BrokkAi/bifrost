//! Source-owned conditional gaps, closed on demand.
//!
//! Inactive item-macro inputs use the same exact reason-closure mechanism as
//! derive helpers. Only predicates false in every selected membership close;
//! active or unknown predicates retain the original frontier.
//! Active placed modules have a separate match-time eligibility memo; they
//! never publish a global closure, because Macro lookups remain open (#15855).
//!
//! A Rust item that carries a derive may carry a bare attribute that is really
//! an inert helper of that derive (`#[serde(..)]`). The producer cannot tell
//! that from an attribute macro that replaces the item, so it leaves an open
//! binder gap on the declaration site. The gap closes when every helper name
//! at every placement of the declaration has no workspace macro, no external
//! binding, and both inventories are closed (`DERIVE_HELPER_CONDITIONS`).
//!
//! The decision costs a few point-target queries for each helper name and
//! placement, so a request decides only what its lookups reach. A reader that
//! is about to consult closed reasons names the mounts or the reasons it will
//! read, and calls one of the `decide_*` methods first. The answers are the
//! rows of `temp.selected_resolution_stage_closed_reasons`; the set of what
//! was already decided lives and dies with the inventory, which one request
//! owns, and `SelectedResolutionStage::clear_facts` resets it with the rows.

use super::rust_crate_context;
use crate::CancellationToken;
use crate::analyzer::resolution::{
    LoweringGapOrigin, ResolutionCompletion, ResolutionIncompleteReason,
    SelectedResolutionMountOrdinal, SemanticId,
};
use crate::analyzer::store::resolution_prepare::resolution_rows::{
    gap_origin_code, namespace_code,
};
use crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory;
use crate::analyzer::store::resolution_stage::{
    SelectedResolutionStage, SelectedResolutionStageOutcome,
};
use crate::analyzer::store::{Result, StoreError};
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOriginKind;

/// What one request has already decided: whole mounts, and single gap reasons
/// of mounts not decided as a whole. A reason that is no candidate at all is
/// recorded too, so a reader that meets it again does not ask again.
#[derive(Default)]
pub(in crate::analyzer::store) struct DeriveHelperDecisions {
    /// Set by the Rust route that prepares macro frontiers. Another language
    /// holds no derive-helper gaps, and its readers must not pay for the
    /// query that finds none.
    enabled: bool,
    mounts: HashSet<u32>,
    reasons: HashSet<(u32, u32)>,
    placed_modules: HashMap<u32, Vec<ActivePlacedModuleBoundary>>,
}

impl DeriveHelperDecisions {
    pub(in crate::analyzer::store) fn clear(&mut self) {
        self.mounts.clear();
        self.reasons.clear();
        self.placed_modules.clear();
    }

    fn contains(&self, mount: u32, reason: Option<u32>) -> bool {
        self.mounts.contains(&mount)
            || reason.is_some_and(|reason| self.reasons.contains(&(mount, reason)))
    }
}

/// A source-owned boundary eligible only at a non-Macro match. It is never
/// inserted into the request-wide closed-reason relation (#15855).
#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct ActivePlacedModuleBoundary {
    pub mount: u32,
    pub reason: u32,
    pub terminal: i64,
}

impl SelectedResolutionMountInventory<'_> {
    /// Let this operation's readers decide derive-helper gaps on demand.
    pub(in crate::analyzer::store) fn enable_derive_helper_decisions(&self) {
        self.derive_helper_decisions().borrow_mut().enabled = true;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) fn derive_helper_decisions_enabled_for_test(&self) -> bool {
        self.derive_helper_decisions().borrow().enabled
    }

    /// One shared A1 proof for forward terminal matching and reverse inventory.
    /// Eligibility is independent of the consuming namespace; consumers must
    /// explicitly establish non-Macro scope. Canonical paths remain unchanged.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(in crate::analyzer::store) fn active_placed_module_boundaries_of_mounts(
        &self,
        mounts: impl IntoIterator<Item = u32>,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<ActivePlacedModuleBoundary>>> {
        if !self.derive_helper_decisions().borrow().enabled {
            return Ok(Some(Vec::new()));
        }
        let mut mounts = mounts.into_iter().collect::<Vec<_>>();
        mounts.sort_unstable();
        mounts.dedup();
        let undecided = {
            let decisions = self.derive_helper_decisions().borrow();
            mounts
                .iter()
                .copied()
                .filter(|mount| !decisions.placed_modules.contains_key(mount))
                .collect::<Vec<_>>()
        };
        if !undecided.is_empty() {
            let reached = undecided
                .iter()
                .map(|mount| (*mount, Option::<u32>::None))
                .collect::<Vec<_>>();
            let connection = self.connection();
            let origin = gap_origin_code(LoweringGapOrigin::from_kind(
                ResolutionGapOriginKind::UnsupportedPlacementBoundary,
            ));
            let Some(rows) = crate::analyzer::store::resolution::read_resolution_statement(
                connection,
                cancellation,
                |connection| {
                    let rows = connection
                        .prepare_cached(rust_crate_context::ACTIVE_PLACED_MODULES)?
                        .query_map(
                            rusqlite::params![
                                origin,
                                serde_json::to_string(&reached)
                                    .expect("placement requests serialize")
                            ],
                            |row| {
                                Ok((
                                    row.get::<_, u32>(0)?,
                                    row.get::<_, u32>(1)?,
                                    row.get::<_, i64>(2)?,
                                    row.get::<_, u32>(3)?,
                                ))
                            },
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(Some(rows))
                },
            )?
            else {
                return Ok(None);
            };
            let mut proofs = undecided
                .iter()
                .map(|mount| (*mount, Vec::new()))
                .collect::<HashMap<_, _>>();
            let mut requested = Vec::with_capacity(rows.len());
            for (mount, reason, blob, site) in rows {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let identity =
                    crate::analyzer::resolution::fact_lowering::placement_terminal_node_identity(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(site),
                    );
                requested.push((
                    mount,
                    reason,
                    blob,
                    crate::analyzer::store::resolution_lexical::hex_digest(identity.digest()),
                ));
            }
            if !requested.is_empty() {
                let Some(terminals) =
                    crate::analyzer::store::resolution::read_resolution_statement(
                        connection,
                        cancellation,
                        |connection| {
                            let rows = connection
                                .prepare_cached(rust_crate_context::PLACEMENT_TERMINAL_NODE)?
                                .query_map(
                                    [serde_json::to_string(&requested)
                                        .expect("placement terminal requests serialize")],
                                    |row| {
                                        Ok((
                                            row.get::<_, u32>(0)?,
                                            row.get::<_, u32>(1)?,
                                            row.get::<_, i64>(2)?,
                                        ))
                                    },
                                )?
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            Ok(Some(rows))
                        },
                    )?
                else {
                    return Ok(None);
                };
                for (mount, reason, terminal) in terminals {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    proofs
                        .get_mut(&mount)
                        .expect("a reached mount owns its proof")
                        .push(ActivePlacedModuleBoundary {
                            mount,
                            reason,
                            terminal,
                        });
                }
            }
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            self.derive_helper_decisions()
                .borrow_mut()
                .placed_modules
                .extend(proofs);
        }
        let decisions = self.derive_helper_decisions().borrow();
        Ok(Some(
            mounts
                .iter()
                .flat_map(|mount| {
                    decisions
                        .placed_modules
                        .get(mount)
                        .into_iter()
                        .flatten()
                        .copied()
                })
                .collect(),
        ))
    }

    /// Decide every derive-helper gap of `mounts`. `false` means cancelled.
    pub(in crate::analyzer::store) fn decide_derive_helpers_of_mounts(
        &self,
        mounts: impl IntoIterator<Item = u32>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        self.decide_derive_helpers(mounts.into_iter().map(|mount| (mount, None)), cancellation)
    }

    /// Decide the derive-helper gaps behind the gap reasons a lookup returned.
    /// A semantic that is not a local reason of a mount is no candidate.
    /// `false` means cancelled.
    pub(in crate::analyzer::store) fn decide_derive_helpers_of_semantics(
        &self,
        semantics: impl IntoIterator<Item = SemanticId>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        self.decide_derive_helpers(
            semantics
                .into_iter()
                .filter_map(|semantic| Some((semantic.ordinal()?, Some(semantic.local_key()?)))),
            cancellation,
        )
    }

    /// Decide the derive-helper gaps behind the reasons of `completions`.
    /// `false` means cancelled.
    pub(in crate::analyzer::store) fn decide_derive_helpers_of_completions<'a>(
        &self,
        completions: impl IntoIterator<Item = &'a ResolutionCompletion>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        self.decide_derive_helpers_of_semantics(
            completions
                .into_iter()
                .flat_map(|completion| match completion {
                    ResolutionCompletion::Complete => None,
                    ResolutionCompletion::Incomplete(reasons) => Some(reasons.iter()),
                })
                .flatten()
                .filter_map(|reason| match reason {
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic) => Some(*semantic),
                    _ => None,
                }),
            cancellation,
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn decide_derive_helpers(
        &self,
        reached: impl Iterator<Item = (u32, Option<u32>)>,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        if !self.derive_helper_decisions().borrow().enabled {
            return Ok(true);
        }
        let mut undecided = {
            let decisions = self.derive_helper_decisions().borrow();
            reached
                .filter(|&(mount, reason)| !decisions.contains(mount, reason))
                .collect::<Vec<_>>()
        };
        if undecided.is_empty() {
            return Ok(true);
        }
        undecided.sort_unstable();
        undecided.dedup();
        let connection = self.connection();
        let origin = gap_origin_code(LoweringGapOrigin::from_kind(
            ResolutionGapOriginKind::UnsupportedScopeOrBinder,
        ));
        let builtin_derive_origin = gap_origin_code(LoweringGapOrigin::from_kind(
            ResolutionGapOriginKind::GeneratedItemSurface,
        ));
        let placement_origin = gap_origin_code(LoweringGapOrigin::from_kind(
            ResolutionGapOriginKind::UnsupportedPlacementBoundary,
        ));
        let rows = connection
            .prepare_cached(rust_crate_context::DERIVE_HELPER_CONDITIONS)?
            .query_map(
                rusqlite::params![
                    origin,
                    serde_json::to_string(&undecided).expect("reached mounts serialize"),
                    builtin_derive_origin,
                    placement_origin
                ],
                |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // Rows arrive ordered by mount and reason; one declaration placed in
        // several modules closes only when every helper name at every
        // placement proves absent from macro lookup.
        let mut decided: Vec<(u32, u32, bool)> = Vec::new();
        // The answer depends on the module and the helper name, not on the
        // declaration, and declarations of one module share both.
        let mut proven_names: HashMap<(i64, String, String), bool> = HashMap::default();
        for (ordinal, reason, helper, crate_summary, path) in rows {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let proven = match helper.as_ref() {
                None => true,
                Some(helper) => {
                    match proven_names.get(&(crate_summary, path.clone(), helper.clone())) {
                        Some(&proven) => proven,
                        None => {
                            let proven = helper_absent_from_macro_lookup(
                                connection,
                                crate_summary,
                                &path,
                                helper,
                            )?;
                            proven_names.insert((crate_summary, path, helper.clone()), proven);
                            proven
                        }
                    }
                }
            };
            match decided.last_mut() {
                Some((last_ordinal, last_reason, all))
                    if (*last_ordinal, *last_reason) == (ordinal, reason) =>
                {
                    *all &= proven;
                }
                _ => decided.push((ordinal, reason, proven)),
            }
        }
        let mut derive_cap = self.begin_derive_helper_closure();
        let stage = SelectedResolutionStage::for_derive_helper(&derive_cap);
        for group in decided.chunk_by(|left, right| left.0 == right.0) {
            let ordinal = group[0].0;
            let reasons = group
                .iter()
                .filter(|(_, _, proven)| *proven)
                .map(|(_, reason, _)| (i64::from(ordinal) << 32) + i64::from(*reason))
                .collect::<Vec<_>>();
            if reasons.is_empty() {
                continue;
            }
            let host = self
                .persisted_mount_record(SelectedResolutionMountOrdinal::new(ordinal))?
                .expect("a derive-helper condition's mount is selected");
            match stage.close_derive_helper_reasons(&host, &reasons, cancellation)? {
                SelectedResolutionStageOutcome::Ready => {}
                SelectedResolutionStageOutcome::Cancelled => return Ok(false),
                SelectedResolutionStageOutcome::Unavailable(_)
                | SelectedResolutionStageOutcome::Stale(_) => {
                    unreachable!("a closure publication is cancelled or ready")
                }
            }
        }
        derive_cap.commit_clean();
        let mut decisions = self.derive_helper_decisions().borrow_mut();
        for (mount, reason) in undecided {
            match reason {
                None => {
                    decisions.mounts.insert(mount);
                }
                Some(reason) => {
                    decisions.reasons.insert((mount, reason));
                }
            }
        }
        Ok(true)
    }
}

/// Whether `helper`, looked up as a macro from module `path` of `summary`,
/// has no workspace macro, no external binding, and meets no open inventory.
pub(super) fn helper_absent_from_macro_lookup(
    connection: &rusqlite::Connection,
    crate_summary: i64,
    path: &str,
    helper: &str,
) -> Result<bool> {
    Ok(matches!(
        macro_lookup_authority(connection, crate_summary, path, helper, &mut |_| true)?,
        MacroLookupAuthority::Absent
    ))
}

pub(super) enum MacroLookupAuthority {
    Absent,
    Present,
    External,
    Open,
    PreludeExternalGlob,
}

enum MacroLookupScope {
    All,
    CompilingUnitPrelude,
}

/// The same selected module lookup used by derive-helper absence proofs.
/// Macro-use providers are reached through the requester's dependency edges.
pub(super) fn macro_lookup_authority(
    connection: &rusqlite::Connection,
    crate_summary: i64,
    path: &str,
    helper: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroLookupAuthority> {
    lookup_authority(
        connection,
        crate_summary,
        path,
        helper,
        charge,
        rust_crate_context::PUBLISHED_EXPORT,
        MacroLookupScope::All,
    )
}

pub(super) fn invocation_macro_lookup_authority(
    connection: &rusqlite::Connection,
    crate_summary: i64,
    path: &str,
    name: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<MacroLookupAuthority> {
    lookup_authority(
        connection,
        crate_summary,
        path,
        name,
        charge,
        rust_crate_context::INVOCATION_MACRO_BINDING,
        if brokk_bifrost_rust::macro_matcher::rust_glob_cannot_shadow_prelude_macro(name) {
            MacroLookupScope::CompilingUnitPrelude
        } else {
            MacroLookupScope::All
        },
    )
}

fn lookup_authority(
    connection: &rusqlite::Connection,
    crate_summary: i64,
    path: &str,
    helper: &str,
    charge: &mut dyn FnMut(usize) -> bool,
    published: &str,
    scope: MacroLookupScope,
) -> Result<MacroLookupAuthority> {
    if !charge(1) {
        return Ok(MacroLookupAuthority::Open);
    }
    if connection
        .prepare_cached(published)?
        .exists(rusqlite::params![
            crate_summary,
            path,
            "macro",
            helper,
            crate_summary,
            path
        ])?
    {
        return Ok(MacroLookupAuthority::Present);
    }
    if !charge(1) {
        return Ok(MacroLookupAuthority::Open);
    }
    if connection
        .prepare_cached(rust_crate_context::EXTERNAL_BINDING)?
        .exists(rusqlite::params![
            crate_summary,
            path,
            "macro",
            helper,
            crate_summary,
            path,
            namespace_code(ResolutionNamespace::Macro)
        ])?
    {
        return Ok(MacroLookupAuthority::External);
    }
    if !charge(1) {
        return Ok(MacroLookupAuthority::Open);
    }
    let mut prelude_external_glob = false;
    match rust_crate_context::published_inventory(
        connection,
        crate_summary,
        path,
        "macro",
        helper,
        crate_summary,
        path,
    )? {
        rust_crate_context::PublishedInventory::Current(details) => {
            if !details.is_empty() && matches!(scope, MacroLookupScope::All) {
                return Ok(MacroLookupAuthority::Open);
            }
            for detail in details {
                let detail: serde_json::Value = serde_json::from_str(&detail)
                    .map_err(|error| StoreError::corrupt(error.to_string()))?;
                let evidence = super::super::rust_crates::derivation::gap_evidence(&detail)?;
                // A compiling unit's unindexed external glob is assumed not to
                // shadow std prelude macros (#16450); certification is #18615.
                if evidence.is_empty()
                    || evidence.iter().any(|item| {
                        item["reason"] != "OpenBoundary"
                            || item["boundary"] != "external_declared_unindexed"
                            || item["inventory"]["reason"] != "UncertifiedExternalGlob"
                            || !item["import_paths"].is_null()
                    })
                {
                    return Ok(MacroLookupAuthority::Open);
                }
                prelude_external_glob = true;
            }
        }
        // A stale selected multiset cannot prove a macro absent.
        rust_crate_context::PublishedInventory::Stale { .. } => {
            return Ok(MacroLookupAuthority::Open);
        }
    }
    if !charge(1) {
        return Ok(MacroLookupAuthority::Open);
    }
    if connection
        .prepare_cached(match scope {
            MacroLookupScope::All => rust_crate_context::UNINDEXED_SCOPE,
            MacroLookupScope::CompilingUnitPrelude => rust_crate_context::UNINDEXED_MACRO_USE_SCOPE,
        })?
        .exists(rusqlite::params![
            crate_summary,
            path,
            "macro",
            helper,
            crate_summary,
            path
        ])?
    {
        return Ok(MacroLookupAuthority::Open);
    }
    Ok(if prelude_external_glob {
        MacroLookupAuthority::PreludeExternalGlob
    } else {
        MacroLookupAuthority::Absent
    })
}

#[cfg(test)]
mod tests {
    use super::{MacroLookupAuthority, invocation_macro_lookup_authority};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17973: the prelude glob exception must not bypass an exhausted lookup budget"
    )]
    fn prelude_lookup_budget_stop_remains_open() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let answer =
            invocation_macro_lookup_authority(&connection, 0, "crate", "println", &mut |_| false)
                .unwrap();
        assert!(matches!(answer, MacroLookupAuthority::Open));
    }
}
