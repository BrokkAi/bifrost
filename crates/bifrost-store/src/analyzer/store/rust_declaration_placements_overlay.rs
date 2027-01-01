//! Request-local overlay module-route invalidation for Rust declaration placements.
//!
//! Admitted Rust summary placements describe the persisted workspace revision.
//! When a live overlay modifies, adds, or removes a Rust host file
//! in a way that changes its structured module routes (`mod`, `#[path]`,
//! `include!`, inline `mod` nesting, `#[cfg]`, or item-position macros), the
//! target files and module paths affected by the change must report typed
//! placement gaps rather than stale complete placements. Pure body-only edits
//! leave the structured route surface unchanged and preserve complete answers.

use std::any::Any;
use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, sha256_bytes};
use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
use brokk_bifrost_core::analyzer::rust_facts::{
    RustCfgCondition, RustDeclarationPropertyFact, RustExternMacroUseScope, RustItemMacroExpansion,
    RustItemMacroSourcePosition, RustMacroPatternSourceKind, RustSourceContextKind,
    decode_rust_cfg_condition, decode_rust_extern_macro_use_scope, encode_rust_visibility,
};
use brokk_bifrost_rust::cfg::crate_activation;
use brokk_bifrost_rust::selected_context::RustSelectedActivation;
use rusqlite::{Connection, OptionalExtension, params};

use super::super::super::declaration_placements::{
    DeclarationPlacementOverlay, OverlayPlacementSource,
};
use super::super::super::file_state::FileState;
use super::super::super::{Result, StoreError};
use super::super::{
    CrateKey, crate_key_from_row, join_relative, module_candidate, module_candidate_paths,
    module_file_dir, stable_path,
};
use crate::hash::{HashMap, HashSet};

/// Request-local set of files, module containers, and crate topologies whose
/// saved Cargo placements are invalidated by unsaved Rust overlay edits.
#[derive(Debug, Default)]
pub struct RustOverlayPlacementDelta {
    /// Workspace-relative paths (forward slashes) whose saved placements are
    /// invalidated (unplaced, retargeted, newly targeted, or removed).
    pub(super) invalidated_files: HashSet<String>,
    /// Exact persisted `(summary_id, container_path)` placements unplaced by
    /// the overlay, indexed by workspace-relative file path for O(1) lookup in
    /// route-disambiguated `projected_unit`.
    pub(super) unplaced_file_placements: HashMap<String, HashSet<(i64, String)>>,
    /// Exact `summary_id`s targeted by an added route, transitive added
    /// descendant, or path-probe hit, indexed by workspace-relative target path
    /// for O(1) lookup in route-disambiguated `projected_unit`.
    pub(super) added_file_topologies: HashMap<String, HashSet<i64>>,
    /// `(summary_id, container_path)` pairs whose module/include placement
    /// inventory changed (old or new FQN prefixes matching these must be
    /// incomplete).
    pub(super) invalidated_containers: HashSet<(i64, String)>,
    /// Topologies where an unparseable host, workspace-escaping route, macro
    /// definition / `#[macro_use]` edit, or opaque item-position macro change
    /// prevents bounding affected files.
    pub(super) broadly_invalidated_topologies: HashSet<i64>,
    /// Crate keys of every topology touched by a route invalidation (used by
    /// cross-file impl-child readers).
    pub(super) invalidated_crate_keys: HashSet<CrateKey>,
    /// True when any overlay added a module/include/inline route or matched a
    /// path probe (so cross-crate impl-child readers cannot certify complete
    /// absence of newly reachable impls).
    pub(super) has_added_routes: bool,
    /// True when an overlay fault, walk cutoff, unresolvable path, or
    /// `#[macro_export]` macro edit cannot be localized to a single topology.
    pub(super) global_invalidated: bool,
}

impl RustOverlayPlacementDelta {
    pub(super) fn insert_unplaced_file_placement(
        &mut self,
        rel_path: String,
        summary_id: i64,
        container_path: String,
    ) {
        self.unplaced_file_placements
            .entry(rel_path)
            .or_default()
            .insert((summary_id, container_path));
    }

    pub(super) fn insert_added_file_topology(&mut self, rel_path: String, summary_id: i64) {
        self.added_file_topologies
            .entry(rel_path)
            .or_default()
            .insert(summary_id);
    }

    pub(super) fn has_invalidated_file(&self, rel_path: &str) -> bool {
        self.global_invalidated || self.invalidated_files.contains(rel_path)
    }

    /// Whether unsaved edits may add, remove or rename a placement of
    /// `rel_path`, so its saved placements cannot decide a question alone.
    pub(in crate::analyzer::store) fn may_change_placements_of(&self, rel_path: &str) -> bool {
        self.global_invalidated
            || !self.broadly_invalidated_topologies.is_empty()
            || self
                .unplaced_file_placements
                .get(rel_path)
                .is_some_and(|placements| !placements.is_empty())
            || self
                .added_file_topologies
                .get(rel_path)
                .is_some_and(|topologies| !topologies.is_empty())
    }

    pub(in crate::analyzer::store) fn is_globally_invalidated(&self) -> bool {
        self.global_invalidated
    }

    pub(in crate::analyzer::store) fn broadly_invalidated_topologies(&self) -> &HashSet<i64> {
        &self.broadly_invalidated_topologies
    }

    pub(in crate::analyzer::store) fn unplaced_placements_for_file(
        &self,
        rel_path: &str,
    ) -> Option<&HashSet<(i64, String)>> {
        self.unplaced_file_placements.get(rel_path)
    }

    pub(in crate::analyzer::store) fn added_topologies_for_file(
        &self,
        rel_path: &str,
    ) -> Option<&HashSet<i64>> {
        self.added_file_topologies.get(rel_path)
    }

    pub(super) fn invalidates_placement_for_topologies(
        &self,
        rel_path: &str,
        topologies: &[i64],
    ) -> bool {
        if self.has_invalidated_file(rel_path) {
            return true;
        }
        if self.broadly_invalidated_topologies.is_empty() {
            return false;
        }
        if topologies.is_empty() {
            return true;
        }
        topologies
            .iter()
            .any(|topology| self.broadly_invalidated_topologies.contains(topology))
    }

    pub(super) fn invalidates_container(&self, summary_id: i64, container_path: &str) -> bool {
        self.global_invalidated
            || self.broadly_invalidated_topologies.contains(&summary_id)
            || self
                .invalidated_containers
                .contains(&(summary_id, container_path.to_owned()))
    }
}

impl DeclarationPlacementOverlay for RustOverlayPlacementDelta {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn is_empty(&self) -> bool {
        !self.global_invalidated
            && !self.has_added_routes
            && self.invalidated_files.is_empty()
            && self.unplaced_file_placements.is_empty()
            && self.added_file_topologies.is_empty()
            && self.invalidated_containers.is_empty()
            && self.broadly_invalidated_topologies.is_empty()
            && self.invalidated_crate_keys.is_empty()
    }

    fn invalidates_file(&self, rel_path: &Path) -> bool {
        self.has_invalidated_file(&stable_path(rel_path))
    }

    fn invalidates_topology(&self, crate_key: Option<[u8; 32]>) -> bool {
        if self.global_invalidated {
            return true;
        }
        match crate_key {
            Some(key) => self.invalidated_crate_keys.contains(&key),
            None => !self.invalidated_crate_keys.is_empty(),
        }
    }

    fn has_route_additions_or_broad_changes(&self) -> bool {
        self.global_invalidated
            || self.has_added_routes
            || !self.broadly_invalidated_topologies.is_empty()
            || !self.added_file_topologies.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InlineScopeRoute {
    chain: Vec<String>,
    inline_paths: Vec<Option<String>>,
    cfgs: Vec<RustCfgCondition>,
    macro_gated: bool,
    macro_use: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ExternalModuleRoute {
    parent_chain: Vec<String>,
    inline_paths: Vec<Option<String>>,
    module_name: String,
    path_attribute: Option<String>,
    enclosing_cfgs: Vec<RustCfgCondition>,
    own_cfg: RustCfgCondition,
    macro_gated: bool,
    macro_use: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct IncludeRoute {
    parent_chain: Vec<String>,
    inline_paths: Vec<Option<String>>,
    enclosing_cfgs: Vec<RustCfgCondition>,
    relative_path: String,
    own_cfg: RustCfgCondition,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OpaqueItemMacro {
    parent_chain: Vec<String>,
    enclosing_cfgs: Vec<RustCfgCondition>,
    macro_name: String,
    own_cfg: RustCfgCondition,
    expansion_kind: i64,
    input_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ItemMacroDefRoute {
    parent_chain: Vec<String>,
    enclosing_cfgs: Vec<RustCfgCondition>,
    macro_name: String,
    own_cfg: RustCfgCondition,
    macro_exported: bool,
    passthrough: bool,
    arguments_only: bool,
    decoration: Option<RustCfgCondition>,
    declares_no_item: bool,
    writes_only_impls: bool,
    /// Canonical hash of the macro's arms (matcher patterns, ident roles,
    /// transcriber identifiers, and per-arm byte length) so arm/matcher/body
    /// edits that leave aggregate flags unchanged still invalidate.
    arms_digest: [u8; 32],
}

impl ItemMacroDefRoute {
    /// True when persisted SQLite columns do not capture the macro's complete
    /// transcriber semantics (for example, a multi-arm macro whose arms carry
    /// differing `#[cfg]` decorators or arbitrary token expansions where a
    /// same-length literal edit like `"foo"` -> `"bar"` cannot be disproved
    /// from persisted facts alone).
    fn has_unpersisted_transcriber_semantics(&self) -> bool {
        !self.arguments_only
            && self.decoration.is_none()
            && !self.declares_no_item
            && !self.writes_only_impls
    }
}

fn textual_event_is_active(atoms: &BTreeSet<String>, ev: &TextualMacroEvent) -> bool {
    let activation = match ev {
        TextualMacroEvent::MacroDef(m) => {
            combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
        }
        TextualMacroEvent::MacroUseInline(s) => {
            combined_activation(atoms, &s.cfgs, None, s.macro_gated)
        }
        TextualMacroEvent::MacroUseExternCrate(i) => {
            combined_activation(atoms, &i.enclosing_cfgs, Some(&i.own_cfg), false)
        }
        TextualMacroEvent::ExternalRoute(r) => {
            combined_activation(atoms, &r.enclosing_cfgs, Some(&r.own_cfg), r.macro_gated)
        }
        TextualMacroEvent::Include(inc) => {
            combined_activation(atoms, &inc.enclosing_cfgs, Some(&inc.own_cfg), false)
        }
        TextualMacroEvent::ItemMacroInvocation(m) => {
            combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
        }
    };
    activation != RustSelectedActivation::Inactive
}

fn is_macro_bearing_event(ev: &TextualMacroEvent) -> bool {
    match ev {
        TextualMacroEvent::MacroDef(_)
        | TextualMacroEvent::MacroUseInline(_)
        | TextualMacroEvent::MacroUseExternCrate(_)
        | TextualMacroEvent::ItemMacroInvocation(_) => true,
        TextualMacroEvent::ExternalRoute(route) => route.macro_use,
        TextualMacroEvent::Include(_) => false,
    }
}

fn is_macro_scope_barrier(ev: &TextualMacroEvent) -> bool {
    match ev {
        TextualMacroEvent::MacroDef(_)
        | TextualMacroEvent::MacroUseInline(_)
        | TextualMacroEvent::MacroUseExternCrate(_)
        | TextualMacroEvent::Include(_)
        | TextualMacroEvent::ItemMacroInvocation(_) => true,
        TextualMacroEvent::ExternalRoute(route) => route.macro_use,
    }
}

fn partition_by_macro_barriers<'a>(
    events: &[&'a TextualMacroEvent],
) -> (Vec<&'a TextualMacroEvent>, Vec<Vec<&'a TextualMacroEvent>>) {
    let mut barriers = Vec::new();
    let mut buckets = vec![Vec::new()];
    for &ev in events {
        if is_macro_scope_barrier(ev) {
            barriers.push(ev);
            buckets.push(Vec::new());
        } else {
            buckets
                .last_mut()
                .expect("at least one epoch bucket")
                .push(ev);
        }
    }
    for bucket in &mut buckets {
        bucket.sort();
    }
    (barriers, buckets)
}

fn surviving_textual_macro_order_changed(
    atoms: &BTreeSet<String>,
    side_0: &[TextualMacroEvent],
    side_1: &[TextualMacroEvent],
) -> bool {
    let active_0: Vec<&TextualMacroEvent> = side_0
        .iter()
        .filter(|ev| textual_event_is_active(atoms, ev))
        .collect();
    let active_1: Vec<&TextualMacroEvent> = side_1
        .iter()
        .filter(|ev| textual_event_is_active(atoms, ev))
        .collect();
    if active_0 == active_1 {
        return false;
    }
    // Any addition, removal, duplication, or reordering among active
    // macro-bearing events (`macro_rules!`, `#[macro_use]`, item-macro
    // invocations) changes textual macro shadowing/visibility even if
    // deduplicated sets match.
    let macro_seq_0: Vec<&TextualMacroEvent> = active_0
        .iter()
        .copied()
        .filter(|ev| is_macro_bearing_event(ev))
        .collect();
    let macro_seq_1: Vec<&TextualMacroEvent> = active_1
        .iter()
        .copied()
        .filter(|ev| is_macro_bearing_event(ev))
        .collect();
    if macro_seq_0 != macro_seq_1 {
        return true;
    }
    if !active_0.iter().any(|ev| is_macro_scope_barrier(ev))
        && !active_1.iter().any(|ev| is_macro_scope_barrier(ev))
    {
        return false;
    }
    // Ordinary non-`#[macro_use]` `mod` and `include!` additions/removals are
    // handled by targeted invalidation, and swapping two adjacent non-barrier
    // `mod` declarations without crossing a macro-introducing barrier cannot
    // change textual macro visibility. Compare barrier order plus the sorted
    // multiset of surviving non-barrier events in each barrier epoch.
    let mut counts_0: std::collections::BTreeMap<&TextualMacroEvent, usize> =
        std::collections::BTreeMap::new();
    for &ev in &active_0 {
        *counts_0.entry(ev).or_insert(0) += 1;
    }
    let mut counts_1: std::collections::BTreeMap<&TextualMacroEvent, usize> =
        std::collections::BTreeMap::new();
    for &ev in &active_1 {
        *counts_1.entry(ev).or_insert(0) += 1;
    }
    let mut common_0: std::collections::BTreeMap<&TextualMacroEvent, usize> =
        std::collections::BTreeMap::new();
    for (ev, c0) in &counts_0 {
        if let Some(&c1) = counts_1.get(ev) {
            if matches!(ev, TextualMacroEvent::Include(_)) && *c0 != c1 {
                // Adding or removing a duplicate `include!` (e.g. 1 <-> 2)
                // leaves the target placed so neither dead-queue nor
                // added-target walks inspect it, yet the extra splice can
                // re-introduce shadowed textual `macro_rules!`.
                return true;
            }
            common_0.insert(*ev, (*c0).min(c1));
        }
    }
    let mut common_1 = common_0.clone();
    let seq_0: Vec<&TextualMacroEvent> = active_0
        .into_iter()
        .filter(|ev| {
            if let Some(rem) = common_0.get_mut(ev)
                && *rem > 0
            {
                *rem -= 1;
                return true;
            }
            false
        })
        .collect();
    let seq_1: Vec<&TextualMacroEvent> = active_1
        .into_iter()
        .filter(|ev| {
            if let Some(rem) = common_1.get_mut(ev)
                && *rem > 0
            {
                *rem -= 1;
                return true;
            }
            false
        })
        .collect();
    partition_by_macro_barriers(&seq_0) != partition_by_macro_barriers(&seq_1)
}

struct CanonicalMacroPattern {
    parent_ordinal: Option<usize>,
    node_kind: i64,
    literal_kind: Option<String>,
    literal_text: Option<String>,
    binding_name: Option<String>,
    fragment_kind: Option<i64>,
    delimiter: Option<i64>,
    separator: Option<String>,
    operator: Option<i64>,
}

struct CanonicalMacroArm {
    has_pattern: bool,
    arm_byte_len: u64,
    transcriber_identifiers: Option<Vec<String>>,
    ident_roles: Vec<(String, i64)>,
    patterns: Vec<CanonicalMacroPattern>,
}

fn hash_macro_def_arms(arms: &[CanonicalMacroArm]) -> [u8; 32] {
    let mut hasher = CanonicalHasher::new(b"bifrost-rust-overlay-macro-def-arms:v1");
    hasher.sequence("arms", arms, |h, arm| {
        h.field("has_pattern", &[u8::from(arm.has_pattern)]);
        h.field("arm_byte_len", &arm.arm_byte_len.to_le_bytes());
        match &arm.transcriber_identifiers {
            Some(names) => {
                h.field("has_transcriber_identifiers", &[1]);
                h.sequence("transcriber_identifiers", names, |h, name| {
                    h.field("name", name.as_bytes());
                });
            }
            None => {
                h.field("has_transcriber_identifiers", &[0]);
            }
        }
        h.sequence("ident_roles", &arm.ident_roles, |h, (name, role)| {
            h.field("name", name.as_bytes());
            h.field("role", &role.to_le_bytes());
        });
        h.sequence("patterns", &arm.patterns, |h, pat| {
            let parent = pat.parent_ordinal.map_or(u64::MAX, |p| p as u64);
            h.field("parent_ordinal", &parent.to_le_bytes());
            h.field("node_kind", &pat.node_kind.to_le_bytes());
            h.field(
                "literal_kind",
                pat.literal_kind.as_deref().unwrap_or("").as_bytes(),
            );
            h.field(
                "literal_text",
                pat.literal_text.as_deref().unwrap_or("").as_bytes(),
            );
            h.field(
                "binding_name",
                pat.binding_name.as_deref().unwrap_or("").as_bytes(),
            );
            h.field(
                "fragment_kind",
                &pat.fragment_kind.unwrap_or(-1).to_le_bytes(),
            );
            h.field("delimiter", &pat.delimiter.unwrap_or(-1).to_le_bytes());
            h.field(
                "separator",
                pat.separator.as_deref().unwrap_or("").as_bytes(),
            );
            h.field("operator", &pat.operator.unwrap_or(-1).to_le_bytes());
        });
    });
    hasher.finish()
}

fn canonical_extern_macro_use_scope(scope: &RustExternMacroUseScope) -> (u8, Vec<String>) {
    match scope {
        RustExternMacroUseScope::None => (0, Vec::new()),
        RustExternMacroUseScope::Selective(names) if names.is_empty() => (0, Vec::new()),
        RustExternMacroUseScope::Selective(names) => (1, names.clone()),
        RustExternMacroUseScope::All => (2, Vec::new()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MacroImportRoute {
    parent_chain: Vec<String>,
    enclosing_cfgs: Vec<RustCfgCondition>,
    module_path: String,
    bound_name: Option<String>,
    imported_name: Option<String>,
    is_glob: bool,
    leading_absolute: bool,
    is_extern_crate: bool,
    is_macro_use: bool,
    macro_use_scope: (u8, Vec<String>),
    is_local: bool,
    visibility: String,
    own_cfg: RustCfgCondition,
}

impl MacroImportRoute {
    fn has_macro_use(&self) -> bool {
        self.is_macro_use || self.macro_use_scope.0 != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum TextualMacroEvent {
    MacroDef(ItemMacroDefRoute),
    MacroUseInline(InlineScopeRoute),
    MacroUseExternCrate(MacroImportRoute),
    ExternalRoute(ExternalModuleRoute),
    Include(IncludeRoute),
    ItemMacroInvocation(OpaqueItemMacro),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RustOverlayRouteSurface {
    complete: bool,
    inline_scopes: Vec<InlineScopeRoute>,
    module_routes: Vec<ExternalModuleRoute>,
    include_edges: Vec<IncludeRoute>,
    opaque_item_macros: Vec<OpaqueItemMacro>,
    item_macro_defs: Vec<ItemMacroDefRoute>,
    import_routes: Vec<MacroImportRoute>,
    /// Source-ordered relative sequence of textual-macro-relevant items (never
    /// sorted by content), populated whenever the file carries any `macro_rules!`
    /// definition, `#[macro_use]` module or `extern crate`, or item-position
    /// macro invocation so moving a definition across an invocation or `mod`
    /// route invalidates without sensitivity to body-only byte-offset shifts.
    textual_macro_order: Vec<TextualMacroEvent>,
}

impl RustOverlayRouteSurface {
    fn empty_complete() -> Self {
        Self {
            complete: true,
            ..Default::default()
        }
    }

    fn incomplete() -> Self {
        Self {
            complete: false,
            ..Default::default()
        }
    }

    fn finalize(&mut self, mut textual_events: Vec<(usize, TextualMacroEvent)>) {
        let has_macro_surface = !self.item_macro_defs.is_empty()
            || !self.opaque_item_macros.is_empty()
            || !self.include_edges.is_empty()
            || self.inline_scopes.iter().any(|s| s.macro_use)
            || self.module_routes.iter().any(|r| r.macro_use)
            || self
                .import_routes
                .iter()
                .any(MacroImportRoute::has_macro_use);
        if has_macro_surface {
            textual_events.sort();
            self.textual_macro_order = textual_events.into_iter().map(|(_, ev)| ev).collect();
        } else {
            self.textual_macro_order.clear();
        }
        self.canonicalize();
    }

    fn canonicalize(&mut self) {
        self.inline_scopes.sort();
        self.inline_scopes.dedup();
        self.module_routes.sort();
        self.module_routes.dedup();
        self.include_edges.sort();
        self.include_edges.dedup();
        self.opaque_item_macros.sort();
        self.opaque_item_macros.dedup();
        // Keep multiplicity on `item_macro_defs` so duplicate definitions that
        // alter textual shadowing are never collapsed away.
        self.item_macro_defs.sort();
        self.import_routes.sort();
        self.import_routes.dedup();
    }
}

#[derive(Debug, Clone)]
struct ScopeNode {
    ordinal: usize,
    parent: Option<usize>,
    module_name: String,
    path_attribute: Option<String>,
    cfg_condition: RustCfgCondition,
    body_start: usize,
    body_end: usize,
    macro_gated: bool,
    macro_use: bool,
}

fn scope_chain_info(
    scopes: &[ScopeNode],
    ordinal: usize,
) -> (
    Vec<String>,
    Vec<Option<String>>,
    Vec<RustCfgCondition>,
    bool,
) {
    let mut rev_names = Vec::new();
    let mut rev_paths = Vec::new();
    let mut rev_cfgs = Vec::new();
    let mut gated = false;
    let mut cursor = ordinal;
    let mut guard = 0usize;
    while cursor != 0 && guard <= scopes.len() {
        guard += 1;
        let Some(node) = scopes.get(cursor) else {
            break;
        };
        rev_names.push(node.module_name.clone());
        rev_paths.push(node.path_attribute.clone());
        rev_cfgs.push(node.cfg_condition.clone());
        gated |= node.macro_gated;
        let Some(parent) = node.parent else {
            break;
        };
        cursor = parent;
    }
    rev_names.reverse();
    rev_paths.reverse();
    rev_cfgs.reverse();
    (rev_names, rev_paths, rev_cfgs, gated)
}

fn innermost_scope_for_offset(scopes: &[ScopeNode], offset: usize) -> usize {
    let mut current = 0usize;
    let mut guard = 0usize;
    while guard <= scopes.len() {
        guard += 1;
        let next = scopes.iter().find(|scope| {
            scope.parent == Some(current)
                && scope.ordinal != 0
                && scope.body_start <= offset
                && offset < scope.body_end
        });
        match next {
            Some(child) => current = child.ordinal,
            None => break,
        }
    }
    current
}

fn combined_activation(
    atoms: &BTreeSet<String>,
    enclosing_cfgs: &[RustCfgCondition],
    own_cfg: Option<&RustCfgCondition>,
    macro_gated: bool,
) -> RustSelectedActivation {
    let mut all_active = true;
    for cfg in enclosing_cfgs.iter().chain(own_cfg) {
        match crate_activation(atoms, cfg) {
            RustSelectedActivation::Inactive => return RustSelectedActivation::Inactive,
            RustSelectedActivation::Unknown => all_active = false,
            RustSelectedActivation::Active => {}
        }
    }
    if all_active && !macro_gated {
        RustSelectedActivation::Active
    } else {
        RustSelectedActivation::Unknown
    }
}

fn include_dirs(rel_path: &str) -> (Option<String>, Option<String>) {
    let dir = parent_dir(rel_path);
    (Some(dir.to_owned()), Some(dir.to_owned()))
}

fn parent_dir(rel_path: &str) -> &str {
    rel_path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn append_module_chain(root_module: &str, chain: &[String]) -> String {
    let mut out = root_module.to_owned();
    for seg in chain {
        out.push_str("::");
        out.push_str(seg);
    }
    out
}

/// The `module_dir` and `path_dir` an inline module opens: the walk's inline
/// step (`rust_crate_module_walk.sql`).
fn inline_module_dirs(
    module_dir: Option<&str>,
    path_dir: Option<&str>,
    name: &str,
    path_attribute: Option<&str>,
) -> (Option<String>, Option<String>) {
    let directory = |suffix| module_candidate(module_dir, path_dir, name, path_attribute, suffix);
    (directory(""), directory("/"))
}

fn advance_dirs_for_chain(
    mut module_dir: Option<String>,
    mut path_dir: Option<String>,
    chain: &[String],
    inline_paths: &[Option<String>],
) -> (Option<String>, Option<String>) {
    for (name, path_attr) in chain.iter().zip(inline_paths.iter()) {
        (module_dir, path_dir) = inline_module_dirs(
            module_dir.as_deref(),
            path_dir.as_deref(),
            name,
            path_attr.as_deref(),
        );
    }
    (module_dir, path_dir)
}

fn surface_from_file_state(state: &FileState) -> Option<RustOverlayRouteSurface> {
    if !state.parse_complete {
        return Some(RustOverlayRouteSurface::incomplete());
    }
    let facts = state.source_facts.as_ref()?;
    let module_facts = facts.rust_modules.as_ref()?;

    let mut properties_by_decl: HashMap<u32, &RustDeclarationPropertyFact> = HashMap::default();
    for prop in &facts.rust_declaration_properties {
        properties_by_decl.insert(prop.declaration.get(), prop);
    }
    let mut module_decls_by_id = HashMap::default();
    for decl in &module_facts.declarations {
        module_decls_by_id.insert(decl.declaration.get(), decl);
    }
    let mut macro_name_by_occ: HashMap<u32, &str> = HashMap::default();
    for inv in &module_facts.invocations {
        macro_name_by_occ.insert(inv.occurrence.get(), inv.name.as_str());
    }

    // Span of every item-macro expansion for checking macro-gated inline modules.
    let mut expansion_spans: Vec<(usize, usize)> = Vec::new();
    for m in &facts.rust_items.macros {
        let range = facts.occurrences.occurrence(m.invocation).range;
        expansion_spans.push((range.start_byte, range.end_byte));
    }

    let mut scopes = Vec::with_capacity(module_facts.scopes.len());
    for (ordinal, scope) in module_facts.scopes.iter().enumerate() {
        if ordinal == 0 {
            scopes.push(ScopeNode {
                ordinal: 0,
                parent: None,
                module_name: String::new(),
                path_attribute: None,
                cfg_condition: RustCfgCondition::Always,
                body_start: 0,
                body_end: usize::MAX,
                macro_gated: false,
                macro_use: false,
            });
            continue;
        }
        let Some(decl_id) = scope.declaration else {
            return Some(RustOverlayRouteSurface::incomplete());
        };
        let Some(decl) = module_decls_by_id.get(&decl_id.get()) else {
            return Some(RustOverlayRouteSurface::incomplete());
        };
        let Some(body_occ) = decl.body else {
            continue;
        };
        let body_range = facts.occurrences.occurrence(body_occ).range;
        let decl_range = facts
            .occurrences
            .occurrence(facts.occurrences.declaration(decl_id).occurrence)
            .range;
        let macro_gated = expansion_spans
            .iter()
            .any(|&(s, e)| s <= decl_range.start_byte && decl_range.end_byte <= e);
        let cfg_condition = properties_by_decl
            .get(&decl_id.get())
            .map(|prop| prop.cfg_condition.clone())
            .unwrap_or(RustCfgCondition::Always);
        scopes.push(ScopeNode {
            ordinal,
            parent: scope.parent,
            module_name: decl.name.clone(),
            path_attribute: decl.path_attribute.clone(),
            cfg_condition,
            body_start: body_range.start_byte,
            body_end: body_range.end_byte,
            macro_gated,
            macro_use: decl.macro_use,
        });
    }

    let mut surface = RustOverlayRouteSurface::empty_complete();
    let mut textual_events: Vec<(usize, TextualMacroEvent)> = Vec::new();
    for scope in &scopes {
        if scope.ordinal == 0 {
            continue;
        }
        let (chain, inline_paths, cfgs, macro_gated) = scope_chain_info(&scopes, scope.ordinal);
        let inline = InlineScopeRoute {
            chain,
            inline_paths,
            cfgs,
            macro_gated,
            macro_use: scope.macro_use,
        };
        if scope.macro_use {
            textual_events.push((
                scope.body_start,
                TextualMacroEvent::MacroUseInline(inline.clone()),
            ));
        }
        surface.inline_scopes.push(inline);
    }

    for route in &module_facts.routes {
        let Some(decl) = module_decls_by_id.get(&route.declaration.get()) else {
            continue;
        };
        if decl.body.is_some() {
            continue;
        }
        let decl_start = facts
            .occurrences
            .occurrence(facts.occurrences.declaration(route.declaration).occurrence)
            .range
            .start_byte;
        let (parent_chain, inline_paths, enclosing_cfgs, parent_gated) =
            scope_chain_info(&scopes, route.scope);
        let own_cfg = properties_by_decl
            .get(&route.declaration.get())
            .map(|prop| prop.cfg_condition.clone())
            .unwrap_or(RustCfgCondition::Always);
        let ext = ExternalModuleRoute {
            parent_chain,
            inline_paths,
            module_name: decl.name.clone(),
            path_attribute: decl.path_attribute.clone(),
            enclosing_cfgs,
            own_cfg,
            macro_gated: parent_gated || !route.gates.is_empty(),
            macro_use: decl.macro_use,
        };
        textual_events.push((decl_start, TextualMacroEvent::ExternalRoute(ext.clone())));
        surface.module_routes.push(ext);
    }

    // Build macro input map keyed by invocation occurrence id.
    let mut macro_input_by_occ = HashMap::default();
    for input in &facts.rust_items.macro_inputs {
        macro_input_by_occ.insert(input.invocation.get(), input);
    }

    let mut include_starts = HashSet::default();
    for include in &state.rust_usage_facts.include_edges {
        include_starts.insert(include.include_start);
        let scope_ord = innermost_scope_for_offset(&scopes, include.include_start);
        let (parent_chain, inline_paths, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let own_cfg = include
            .invocation_occurrence_id
            .and_then(|occ| macro_input_by_occ.get(&occ.get()))
            .map(|input| input.cfg_condition.clone())
            .unwrap_or(RustCfgCondition::Always);
        let inc = IncludeRoute {
            parent_chain,
            inline_paths,
            enclosing_cfgs,
            relative_path: include.relative_path.clone(),
            own_cfg,
        };
        textual_events.push((
            include.include_start,
            TextualMacroEvent::Include(inc.clone()),
        ));
        surface.include_edges.push(inc);
    }

    // Context lookup for filtering out impl/trait bodies (matching
    // `rust_crate_open_inventory.sql:74-81`).
    let mut ctx_by_occ: HashMap<u32, (Option<u32>, RustSourceContextKind)> = HashMap::default();
    for ctx in &facts.rust_items.contexts {
        ctx_by_occ.insert(ctx.context.get(), (ctx.parent.map(|p| p.get()), ctx.kind));
    }
    let in_impl_or_trait = |occ: u32| -> bool {
        let Some(&(parent, kind)) = ctx_by_occ.get(&occ) else {
            return false;
        };
        if matches!(
            kind,
            RustSourceContextKind::Trait | RustSourceContextKind::Impl
        ) {
            return true;
        }
        if kind == RustSourceContextKind::DeclarationBody
            && let Some(parent_occ) = parent
            && let Some(&(_, parent_kind)) = ctx_by_occ.get(&parent_occ)
        {
            return matches!(
                parent_kind,
                RustSourceContextKind::Trait | RustSourceContextKind::Impl
            );
        }
        false
    };

    for m in &facts.rust_items.macros {
        if !matches!(
            m.position,
            RustItemMacroSourcePosition::DirectItem | RustItemMacroSourcePosition::ItemStatement
        ) {
            continue;
        }
        if in_impl_or_trait(m.context.get()) {
            continue;
        }
        let range = facts.occurrences.occurrence(m.invocation).range;
        if include_starts.contains(&range.start_byte) {
            continue;
        }
        let scope_ord = innermost_scope_for_offset(&scopes, range.start_byte);
        let (parent_chain, _, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let input = macro_input_by_occ.get(&m.invocation.get()).copied();
        let macro_name = macro_name_by_occ
            .get(&m.invocation.get())
            .copied()
            .or_else(|| input.and_then(|i| i.macro_name.as_deref()))
            .unwrap_or("")
            .to_owned();
        let own_cfg = input
            .map(|i| i.cfg_condition.clone())
            .unwrap_or(RustCfgCondition::Unknown);
        let input_digest = input
            .map(|i| sha256_bytes(i.tree.source.as_bytes()))
            .unwrap_or([0u8; 32]);
        let expansion_kind = match m.expansion {
            RustItemMacroExpansion::Parsed(_) => 0,
            RustItemMacroExpansion::EmptyInterior => 1,
            RustItemMacroExpansion::Unavailable(
                brokk_bifrost_core::analyzer::rust_facts::RustMacroParseFailure::MissingInterior,
            ) => 2,
            RustItemMacroExpansion::Unavailable(
                brokk_bifrost_core::analyzer::rust_facts::RustMacroParseFailure::ParseUnavailable,
            ) => 3,
            RustItemMacroExpansion::NotRequested => 4,
        };
        let inv = OpaqueItemMacro {
            parent_chain,
            enclosing_cfgs,
            macro_name,
            own_cfg,
            expansion_kind,
            input_digest,
        };
        textual_events.push((
            range.start_byte,
            TextualMacroEvent::ItemMacroInvocation(inv.clone()),
        ));
        surface.opaque_item_macros.push(inv);
    }

    let mut macro_arms_by_decl: HashMap<u32, [u8; 32]> = HashMap::default();
    if !state.rust_usage_facts.module_routes.item_macros.is_empty() {
        use super::super::super::source_facts::rust_items::{
            macro_delimiter, macro_fragment_kind, macro_ident_role, macro_repetition_operator,
        };
        for macro_def in &facts.rust_items.macro_definitions {
            let mut canonical_arms = Vec::with_capacity(macro_def.arms.len());
            for arm in &macro_def.arms {
                let arm_range = facts.occurrences.occurrence(arm.occurrence).range;
                let mut occ_to_ord: HashMap<u32, usize> = HashMap::default();
                for (pat_ord, pat) in arm.patterns.iter().enumerate() {
                    occ_to_ord.insert(pat.occurrence.get(), pat_ord);
                }
                let patterns = arm
                    .patterns
                    .iter()
                    .map(|pat| {
                        let parent_ordinal = pat
                            .parent
                            .and_then(|parent| occ_to_ord.get(&parent.get()).copied());
                        let (
                            node_kind,
                            literal_kind,
                            literal_text,
                            binding_name,
                            fragment_kind,
                            delimiter,
                            separator,
                            operator,
                        ) = match &pat.kind {
                            RustMacroPatternSourceKind::Literal { syntax_kind, text } => (
                                0,
                                Some(syntax_kind.clone()),
                                Some(text.clone()),
                                None,
                                None,
                                None,
                                None,
                                None,
                            ),
                            RustMacroPatternSourceKind::Binding { name, fragment } => (
                                1,
                                None,
                                None,
                                Some(name.clone()),
                                Some(macro_fragment_kind(*fragment)),
                                None,
                                None,
                                None,
                            ),
                            RustMacroPatternSourceKind::Group { delimiter } => (
                                2,
                                None,
                                None,
                                None,
                                None,
                                macro_delimiter(*delimiter),
                                None,
                                None,
                            ),
                            RustMacroPatternSourceKind::Repetition {
                                separator,
                                operator,
                            } => (
                                3,
                                None,
                                None,
                                None,
                                None,
                                None,
                                separator.clone(),
                                Some(macro_repetition_operator(*operator)),
                            ),
                            RustMacroPatternSourceKind::Invalid => {
                                (4, None, None, None, None, None, None, None)
                            }
                        };
                        CanonicalMacroPattern {
                            parent_ordinal,
                            node_kind,
                            literal_kind,
                            literal_text,
                            binding_name,
                            fragment_kind,
                            delimiter,
                            separator,
                            operator,
                        }
                    })
                    .collect();
                let ident_roles = arm
                    .ident_roles
                    .iter()
                    .map(|role| (role.name.clone(), macro_ident_role(role.role)))
                    .collect();
                canonical_arms.push(CanonicalMacroArm {
                    has_pattern: arm.pattern.is_some(),
                    arm_byte_len: arm_range.end_byte.saturating_sub(arm_range.start_byte) as u64,
                    transcriber_identifiers: arm.transcriber_identifiers.clone(),
                    ident_roles,
                    patterns,
                });
            }
            macro_arms_by_decl.insert(
                macro_def.declaration.get(),
                hash_macro_def_arms(&canonical_arms),
            );
        }
    }

    for def in &state.rust_usage_facts.module_routes.item_macros {
        let decl_range = facts
            .occurrences
            .occurrence(facts.occurrences.declaration(def.declaration).occurrence)
            .range;
        let scope_ord = innermost_scope_for_offset(&scopes, decl_range.start_byte);
        let (parent_chain, _, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let prop = properties_by_decl.get(&def.declaration.get()).copied();
        let own_cfg = prop
            .map(|p| p.cfg_condition.clone())
            .unwrap_or_else(|| def.cfg_condition.clone());
        let macro_exported = prop.map(|p| p.macro_exported).unwrap_or(def.exported);
        let arms_digest = macro_arms_by_decl
            .get(&def.declaration.get())
            .copied()
            .unwrap_or_else(|| hash_macro_def_arms(&[]));
        let macro_def = ItemMacroDefRoute {
            parent_chain,
            enclosing_cfgs,
            macro_name: def.name.clone(),
            own_cfg,
            macro_exported,
            passthrough: def.passthrough,
            arguments_only: def.arguments_only,
            decoration: def.decoration.clone(),
            declares_no_item: def.declares_no_item,
            writes_only_impls: def.writes_only_impls,
            arms_digest,
        };
        textual_events.push((
            decl_range.start_byte,
            TextualMacroEvent::MacroDef(macro_def.clone()),
        ));
        surface.item_macro_defs.push(macro_def);
    }

    for target in &state.rust_usage_facts.import_targets {
        let source_import = target
            .source_import_id
            .and_then(|id| facts.imports.get(id.index()));
        let decl_occ = source_import
            .map(|imp| imp.declaration)
            .or_else(|| target.source_occurrences.map(|occ| occ.declaration));
        let offset = decl_occ
            .map(|occ| facts.occurrences.occurrence(occ).range.start_byte)
            .unwrap_or(target.owner_start);
        let scope_ord = innermost_scope_for_offset(&scopes, offset);
        let (parent_chain, _, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let module_self =
            source_import.is_some() && target.imported_name.as_deref() == Some("self");
        let module_path = if module_self {
            target.module_path.join("::")
        } else {
            source_import.map_or_else(
                || target.module_path.join("::"),
                |imp| {
                    let Some(path) = imp.path.as_ref() else {
                        return target.module_path.join("::");
                    };
                    if imp.is_wildcard {
                        path.segments.join("::")
                    } else {
                        path.segments
                            .split_last()
                            .map(|(_, prefix)| prefix.join("::"))
                            .unwrap_or_default()
                    }
                },
            )
        };
        let bound_name = match source_import {
            Some(imp) => {
                if imp.is_wildcard || imp.alias.as_deref() == Some("_") {
                    None
                } else {
                    imp.alias.as_ref().or(imp.identifier.as_ref()).cloned()
                }
            }
            None => target.bound_name.clone(),
        };
        let imported_name = match source_import {
            Some(imp) => {
                let joined_segments = imp
                    .path
                    .as_ref()
                    .map(|p| p.segments.join("::"))
                    .unwrap_or_default();
                if !imp.is_wildcard && module_path == joined_segments {
                    Some("self".to_owned())
                } else {
                    imp.identifier.clone()
                }
            }
            None => target.imported_name.clone(),
        };
        let is_glob = source_import.map_or(target.is_glob, |imp| imp.is_wildcard);
        let leading_absolute = source_import.map_or(target.leading_absolute, |imp| imp.is_global);
        let is_extern_crate = source_import.map_or(target.is_extern_crate, |imp| {
            imp.path.as_ref().and_then(|p| p.kind) == Some(StructuredImportPathKind::ExternCrate)
        });
        let is_macro_use = source_import.map_or(target.is_macro_use, |imp| imp.is_macro_use);
        let macro_use_scope = if !is_extern_crate {
            canonical_extern_macro_use_scope(&RustExternMacroUseScope::None)
        } else if is_macro_use {
            canonical_extern_macro_use_scope(&RustExternMacroUseScope::All)
        } else {
            canonical_extern_macro_use_scope(&target.macro_use_scope)
        };
        let is_local = target.local_extent.is_some();
        let visibility = encode_rust_visibility(&target.visibility);
        let own_cfg = target.cfg_condition.clone();
        let route = MacroImportRoute {
            parent_chain,
            enclosing_cfgs,
            module_path,
            bound_name,
            imported_name,
            is_glob,
            leading_absolute,
            is_extern_crate,
            is_macro_use,
            macro_use_scope,
            is_local,
            visibility,
            own_cfg,
        };
        if route.has_macro_use() {
            textual_events.push((
                offset,
                TextualMacroEvent::MacroUseExternCrate(route.clone()),
            ));
        }
        surface.import_routes.push(route);
    }

    surface.finalize(textual_events);
    Some(surface)
}

fn surface_from_persisted_blob(conn: &Connection, blob_id: i64) -> Result<RustOverlayRouteSurface> {
    let has_manifest: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM main.source_rust_module_manifests WHERE blob_id = ?1)",
        )?
        .query_row([blob_id], |row| row.get(0))?;
    if !has_manifest {
        return Ok(RustOverlayRouteSurface::incomplete());
    }

    let mut scopes = Vec::new();
    let mut scope_stmt = conn.prepare_cached(
        "SELECT scope.ordinal, scope.parent_ordinal,
                COALESCE(decl.module_name, ''),
                decl.path_attribute,
                COALESCE(prop.cfg_condition, 'always'),
                COALESCE(decl.body_start_byte, 0),
                decl.body_end_byte,
                CASE WHEN decl.declaration_id IS NOT NULL AND EXISTS(
                    SELECT 1 FROM main.source_rust_item_macro_expansions AS inv
                    CROSS JOIN main.source_declarations AS site
                      ON site.blob_id = decl.blob_id AND site.declaration_id = decl.declaration_id
                    WHERE inv.blob_id = decl.blob_id
                      AND inv.invocation_start_byte <= site.start_byte
                      AND site.end_byte <= inv.invocation_end_byte
                ) THEN 1 ELSE 0 END,
                COALESCE(decl.macro_use, 0)
         FROM main.source_rust_module_scopes AS scope
         LEFT JOIN main.source_rust_module_declarations AS decl
           ON decl.blob_id = scope.blob_id AND decl.declaration_id = scope.declaration_id
         LEFT JOIN main.source_rust_declaration_properties AS prop
           ON prop.blob_id = decl.blob_id AND prop.declaration_id = decl.declaration_id
         WHERE scope.blob_id = ?1
         ORDER BY scope.ordinal",
    )?;
    let scope_rows = scope_stmt.query_map([blob_id], |row| {
        let ordinal: i64 = row.get(0)?;
        let parent: Option<i64> = row.get(1)?;
        let module_name: String = row.get(2)?;
        let path_attribute: Option<String> = row.get(3)?;
        let cfg_raw: String = row.get(4)?;
        let body_start: i64 = row.get(5)?;
        let body_end: Option<i64> = row.get(6)?;
        let macro_gated: i64 = row.get(7)?;
        let macro_use: i64 = row.get(8)?;
        Ok((
            ordinal,
            parent,
            module_name,
            path_attribute,
            cfg_raw,
            body_start,
            body_end,
            macro_gated != 0,
            macro_use != 0,
        ))
    })?;
    for row in scope_rows {
        let (
            ordinal,
            parent,
            module_name,
            path_attribute,
            cfg_raw,
            body_start,
            body_end,
            macro_gated,
            macro_use,
        ) = row?;
        let ordinal = usize::try_from(ordinal)
            .map_err(|_| StoreError::corrupt("negative Rust scope ordinal"))?;
        let cfg_condition =
            decode_rust_cfg_condition(&cfg_raw).unwrap_or(RustCfgCondition::Unknown);
        scopes.push(ScopeNode {
            ordinal,
            parent: parent.and_then(|p| usize::try_from(p).ok()),
            module_name,
            path_attribute,
            cfg_condition,
            body_start: usize::try_from(body_start).unwrap_or(0),
            body_end: body_end
                .and_then(|e| usize::try_from(e).ok())
                .unwrap_or(usize::MAX),
            macro_gated,
            macro_use,
        });
    }

    let mut surface = RustOverlayRouteSurface::empty_complete();
    let mut textual_events: Vec<(usize, TextualMacroEvent)> = Vec::new();
    for scope in &scopes {
        if scope.ordinal == 0 {
            continue;
        }
        let (chain, inline_paths, cfgs, macro_gated) = scope_chain_info(&scopes, scope.ordinal);
        let inline = InlineScopeRoute {
            chain,
            inline_paths,
            cfgs,
            macro_gated,
            macro_use: scope.macro_use,
        };
        if scope.macro_use {
            textual_events.push((
                scope.body_start,
                TextualMacroEvent::MacroUseInline(inline.clone()),
            ));
        }
        surface.inline_scopes.push(inline);
    }

    let mut route_stmt = conn.prepare_cached(
        "SELECT route.scope_ordinal, decl.module_name, decl.path_attribute,
                prop.cfg_condition,
                EXISTS(SELECT 1 FROM main.source_rust_module_route_gates AS gate
                       WHERE gate.blob_id = route.blob_id AND gate.route_ordinal = route.ordinal),
                COALESCE(decl.macro_use, 0),
                COALESCE(site.start_byte, 0)
         FROM main.source_rust_module_routes AS route
         CROSS JOIN main.source_rust_module_declarations AS decl
           ON decl.blob_id = route.blob_id AND decl.declaration_id = route.declaration_id
          AND decl.body_occurrence_id IS NULL
         CROSS JOIN main.source_rust_declaration_properties AS prop
           ON prop.blob_id = decl.blob_id AND prop.declaration_id = decl.declaration_id
         LEFT JOIN main.source_declarations AS site
           ON site.blob_id = decl.blob_id AND site.declaration_id = decl.declaration_id
         WHERE route.blob_id = ?1",
    )?;
    let route_rows = route_stmt.query_map([blob_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, bool>(4)?,
            row.get::<_, i64>(5)? != 0,
            row.get::<_, i64>(6)?,
        ))
    })?;
    for row in route_rows {
        let (scope_ord, module_name, path_attribute, cfg_raw, has_gates, macro_use, decl_start) =
            row?;
        let scope_ord = usize::try_from(scope_ord).unwrap_or(0);
        let (parent_chain, inline_paths, enclosing_cfgs, parent_gated) =
            scope_chain_info(&scopes, scope_ord);
        let own_cfg = decode_rust_cfg_condition(&cfg_raw).unwrap_or(RustCfgCondition::Unknown);
        let ext = ExternalModuleRoute {
            parent_chain,
            inline_paths,
            module_name,
            path_attribute,
            enclosing_cfgs,
            own_cfg,
            macro_gated: parent_gated || has_gates,
            macro_use,
        };
        textual_events.push((
            usize::try_from(decl_start).unwrap_or(0),
            TextualMacroEvent::ExternalRoute(ext.clone()),
        ));
        surface.module_routes.push(ext);
    }

    let mut include_starts = HashSet::default();
    let mut inc_stmt = conn.prepare_cached(
        "SELECT edge.relative_path, edge.include_start, input.cfg_condition
         FROM main.rust_include_edges AS edge
         LEFT JOIN main.source_rust_macro_inputs AS input
           ON input.blob_id = edge.blob_id
          AND input.invocation_occurrence_id = edge.invocation_occurrence_id
         WHERE edge.blob_id = ?1",
    )?;
    let inc_rows = inc_stmt.query_map([blob_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    for row in inc_rows {
        let (relative_path, include_start, cfg_raw) = row?;
        let offset = usize::try_from(include_start).unwrap_or(0);
        include_starts.insert(offset);
        let scope_ord = innermost_scope_for_offset(&scopes, offset);
        let (parent_chain, inline_paths, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let own_cfg = cfg_raw
            .as_deref()
            .and_then(decode_rust_cfg_condition)
            .unwrap_or(RustCfgCondition::Always);
        let inc = IncludeRoute {
            parent_chain,
            inline_paths,
            enclosing_cfgs,
            relative_path,
            own_cfg,
        };
        textual_events.push((offset, TextualMacroEvent::Include(inc.clone())));
        surface.include_edges.push(inc);
    }

    let mut macro_stmt = conn.prepare_cached(
        "SELECT inv.invocation_start_byte, inv.expansion_kind,
                COALESCE(head.macro_name, input.macro_name, ''),
                input.cfg_condition, input.source
         FROM main.source_rust_item_macro_expansions AS inv
         LEFT JOIN main.source_rust_macro_invocations AS head
           ON head.blob_id = inv.blob_id AND head.occurrence_id = inv.invocation_occurrence_id
         LEFT JOIN main.source_rust_macro_inputs AS input
           ON input.blob_id = inv.blob_id
          AND input.invocation_occurrence_id = inv.invocation_occurrence_id
         WHERE inv.blob_id = ?1
           AND inv.source_position IN (0, 1)
           AND NOT EXISTS(
               SELECT 1 FROM main.source_rust_item_contexts AS host
               LEFT JOIN main.source_rust_item_contexts AS body_owner
                 ON host.context_kind = 6
                AND body_owner.blob_id = host.blob_id
                AND body_owner.occurrence_id = host.parent_occurrence_id
               WHERE host.blob_id = inv.blob_id
                 AND host.occurrence_id = inv.context_occurrence_id
                 AND (host.context_kind IN (2, 3) OR body_owner.context_kind IN (2, 3))
           )",
    )?;
    let macro_rows = macro_stmt.query_map([blob_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<String>>(4)?,
        ))
    })?;
    for row in macro_rows {
        let (start_byte, expansion_kind, macro_name, cfg_raw, source) = row?;
        let offset = usize::try_from(start_byte).unwrap_or(0);
        if include_starts.contains(&offset) {
            continue;
        }
        let scope_ord = innermost_scope_for_offset(&scopes, offset);
        let (parent_chain, _, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let own_cfg = cfg_raw
            .as_deref()
            .and_then(decode_rust_cfg_condition)
            .unwrap_or(RustCfgCondition::Unknown);
        let input_digest = source
            .as_deref()
            .map(|src| sha256_bytes(src.as_bytes()))
            .unwrap_or([0u8; 32]);
        let inv = OpaqueItemMacro {
            parent_chain,
            enclosing_cfgs,
            macro_name,
            own_cfg,
            expansion_kind,
            input_digest,
        };
        textual_events.push((offset, TextualMacroEvent::ItemMacroInvocation(inv.clone())));
        surface.opaque_item_macros.push(inv);
    }

    let mut macro_def_stmt = conn.prepare_cached(
        "SELECT macro.declaration_id, macro.macro_name, macro.passthrough, macro.arguments_only,
                macro.decoration_cfg, macro.declares_no_item, macro.writes_only_impls,
                COALESCE(prop.cfg_condition, 'always'),
                COALESCE(prop.macro_exported, 0),
                site.start_byte
         FROM main.source_rust_item_macros AS macro
         LEFT JOIN main.source_declarations AS site
           ON site.blob_id = macro.blob_id AND site.declaration_id = macro.declaration_id
         LEFT JOIN main.source_rust_declaration_properties AS prop
           ON prop.blob_id = macro.blob_id AND prop.declaration_id = macro.declaration_id
         WHERE macro.blob_id = ?1",
    )?;
    let macro_def_rows = macro_def_stmt
        .query_map([blob_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)? != 0,
                row.get::<_, i64>(3)? != 0,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)? != 0,
                row.get::<_, i64>(6)? != 0,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)? != 0,
                row.get::<_, Option<i64>>(9)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let macro_arms_by_decl = if macro_def_rows.is_empty() {
        HashMap::default()
    } else {
        load_persisted_macro_arm_digests(conn, blob_id)?
    };
    for (
        declaration_id,
        macro_name,
        passthrough,
        arguments_only,
        decoration_raw,
        declares_no_item,
        writes_only_impls,
        cfg_raw,
        macro_exported,
        start_byte,
    ) in macro_def_rows
    {
        let offset = start_byte
            .and_then(|b| usize::try_from(b).ok())
            .unwrap_or(0);
        let scope_ord = start_byte
            .and_then(|b| usize::try_from(b).ok())
            .map(|o| innermost_scope_for_offset(&scopes, o))
            .unwrap_or(0);
        let (parent_chain, _, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let own_cfg = decode_rust_cfg_condition(&cfg_raw).unwrap_or(RustCfgCondition::Unknown);
        let decoration = decoration_raw
            .as_deref()
            .map(|raw| decode_rust_cfg_condition(raw).unwrap_or(RustCfgCondition::Unknown));
        let arms_digest = macro_arms_by_decl
            .get(&declaration_id)
            .copied()
            .unwrap_or_else(|| hash_macro_def_arms(&[]));
        let macro_def = ItemMacroDefRoute {
            parent_chain,
            enclosing_cfgs,
            macro_name,
            own_cfg,
            macro_exported,
            passthrough,
            arguments_only,
            decoration,
            declares_no_item,
            writes_only_impls,
            arms_digest,
        };
        textual_events.push((offset, TextualMacroEvent::MacroDef(macro_def.clone())));
        surface.item_macro_defs.push(macro_def);
    }

    struct RawImportRow {
        module_path: String,
        bound_name: Option<String>,
        imported_name: Option<String>,
        is_glob: bool,
        leading_absolute: bool,
        is_extern_crate: bool,
        is_macro_use: bool,
        macro_use_scope: Option<i64>,
        macro_use_names: Option<String>,
        is_local: bool,
        visibility: String,
        cfg_raw: String,
        offset: i64,
    }
    let mut import_stmt = conn.prepare_cached(
        "SELECT imp.module_path, imp.bound_name, imp.imported_name,
                COALESCE(imp.is_glob, 0), COALESCE(imp.leading_absolute, 0),
                COALESCE(imp.is_extern_crate, 0), COALESCE(imp.is_macro_use, 0),
                imp.macro_use_scope, json(imp.macro_use_names),
                imp.local_start IS NOT NULL,
                COALESCE(imp.visibility, 'private'),
                COALESCE(imp.cfg_condition, 'always'),
                COALESCE(occ.start_byte, imp.owner_start, 0)
         FROM main.source_rust_import_targets AS imp
         LEFT JOIN main.source_occurrences AS occ
           ON occ.blob_id = imp.blob_id AND occ.occurrence_id = imp.declaration_occurrence_id
         WHERE imp.blob_id = ?1",
    )?;
    let import_rows = import_stmt.query_map([blob_id], |row| {
        Ok(RawImportRow {
            module_path: row.get(0)?,
            bound_name: row.get(1)?,
            imported_name: row.get(2)?,
            is_glob: row.get::<_, i64>(3)? != 0,
            leading_absolute: row.get::<_, i64>(4)? != 0,
            is_extern_crate: row.get::<_, i64>(5)? != 0,
            is_macro_use: row.get::<_, i64>(6)? != 0,
            macro_use_scope: row.get(7)?,
            macro_use_names: row.get(8)?,
            is_local: row.get(9)?,
            visibility: row.get(10)?,
            cfg_raw: row.get(11)?,
            offset: row.get(12)?,
        })
    })?;
    for row in import_rows {
        let raw = row?;
        let offset = usize::try_from(raw.offset).unwrap_or(0);
        let scope_ord = innermost_scope_for_offset(&scopes, offset);
        let (parent_chain, _, enclosing_cfgs, _) = scope_chain_info(&scopes, scope_ord);
        let own_cfg = decode_rust_cfg_condition(&raw.cfg_raw).unwrap_or(RustCfgCondition::Unknown);
        let decoded_macro_use_scope = decode_rust_extern_macro_use_scope(
            raw.is_extern_crate,
            raw.is_macro_use,
            raw.macro_use_scope,
            raw.macro_use_names.as_deref(),
        )
        .map_err(StoreError::corrupt)?;
        let route = MacroImportRoute {
            parent_chain,
            enclosing_cfgs,
            module_path: raw.module_path,
            bound_name: raw.bound_name,
            imported_name: raw.imported_name,
            is_glob: raw.is_glob,
            leading_absolute: raw.leading_absolute,
            is_extern_crate: raw.is_extern_crate,
            is_macro_use: raw.is_macro_use,
            macro_use_scope: canonical_extern_macro_use_scope(&decoded_macro_use_scope),
            is_local: raw.is_local,
            visibility: raw.visibility,
            own_cfg,
        };
        if route.has_macro_use() {
            textual_events.push((
                offset,
                TextualMacroEvent::MacroUseExternCrate(route.clone()),
            ));
        }
        surface.import_routes.push(route);
    }

    surface.finalize(textual_events);
    Ok(surface)
}

fn load_persisted_macro_arm_digests(
    conn: &Connection,
    blob_id: i64,
) -> Result<HashMap<i64, [u8; 32]>> {
    struct RawMacroPatternRow {
        occ_id: i64,
        parent_occ_id: Option<i64>,
        node_kind: i64,
        literal_kind: Option<String>,
        literal_text: Option<String>,
        binding_name: Option<String>,
        fragment_kind: Option<i64>,
        delimiter: Option<i64>,
        separator: Option<String>,
        operator: Option<i64>,
    }

    struct ArmBuilder {
        has_pattern: bool,
        arm_byte_len: u64,
        transcriber_identifiers: Option<Vec<String>>,
        ident_roles: Vec<(String, i64)>,
        raw_patterns: Vec<RawMacroPatternRow>,
    }

    let mut arms_by_decl: HashMap<i64, Vec<(i64, ArmBuilder)>> = HashMap::default();
    let mut arm_stmt = conn.prepare_cached(
        "SELECT declaration_id, ordinal, pattern_occurrence_id, start_byte, end_byte,
                transcriber_identifiers
         FROM main.source_rust_macro_arms
         WHERE blob_id = ?1
         ORDER BY declaration_id, ordinal",
    )?;
    let arm_rows = arm_stmt.query_map([blob_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Option<i64>>(2)?.is_some(),
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, Option<String>>(5)?,
        ))
    })?;
    for row in arm_rows {
        let (decl_id, ordinal, has_pattern, start_byte, end_byte, trans_json) = row?;
        let transcriber_identifiers = trans_json
            .as_deref()
            .map(|raw| {
                serde_json::from_str::<Vec<String>>(raw)
                    .map_err(|_| StoreError::corrupt("invalid macro transcriber_identifiers JSON"))
            })
            .transpose()?;
        let arm_byte_len = u64::try_from(end_byte.saturating_sub(start_byte)).unwrap_or(0);
        arms_by_decl.entry(decl_id).or_default().push((
            ordinal,
            ArmBuilder {
                has_pattern,
                arm_byte_len,
                transcriber_identifiers,
                ident_roles: Vec::new(),
                raw_patterns: Vec::new(),
            },
        ));
    }

    let mut role_stmt = conn.prepare_cached(
        "SELECT declaration_id, arm_ordinal, name, role
         FROM main.source_rust_macro_ident_roles
         WHERE blob_id = ?1
         ORDER BY declaration_id, arm_ordinal, ordinal",
    )?;
    let role_rows = role_stmt.query_map([blob_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    for row in role_rows {
        let (decl_id, arm_ord, name, role) = row?;
        if let Some(arms) = arms_by_decl.get_mut(&decl_id)
            && let Some((_, arm)) = arms.iter_mut().find(|(ord, _)| *ord == arm_ord)
        {
            arm.ident_roles.push((name, role));
        }
    }

    let mut pat_stmt = conn.prepare_cached(
        "SELECT declaration_id, arm_ordinal, occurrence_id, parent_occurrence_id,
                node_kind, literal_kind, literal_text, binding_name, fragment_kind,
                delimiter, separator, operator
         FROM main.source_rust_macro_pattern_nodes
         WHERE blob_id = ?1
         ORDER BY declaration_id, arm_ordinal, ordinal",
    )?;
    let pat_rows = pat_stmt.query_map([blob_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Option<i64>>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, Option<String>>(5)?,
            row.get::<_, Option<String>>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, Option<i64>>(8)?,
            row.get::<_, Option<i64>>(9)?,
            row.get::<_, Option<String>>(10)?,
            row.get::<_, Option<i64>>(11)?,
        ))
    })?;
    for row in pat_rows {
        let (
            decl_id,
            arm_ord,
            occ_id,
            parent_occ_id,
            node_kind,
            literal_kind,
            literal_text,
            binding_name,
            fragment_kind,
            delimiter,
            separator,
            operator,
        ) = row?;
        if let Some(arms) = arms_by_decl.get_mut(&decl_id)
            && let Some((_, arm)) = arms.iter_mut().find(|(ord, _)| *ord == arm_ord)
        {
            arm.raw_patterns.push(RawMacroPatternRow {
                occ_id,
                parent_occ_id,
                node_kind,
                literal_kind,
                literal_text,
                binding_name,
                fragment_kind,
                delimiter,
                separator,
                operator,
            });
        }
    }

    let mut digests = HashMap::default();
    for (decl_id, arms) in arms_by_decl {
        let canonical_arms: Vec<CanonicalMacroArm> = arms
            .into_iter()
            .map(|(_, arm)| {
                let mut occ_to_ord: HashMap<i64, usize> = HashMap::default();
                for (pat_ord, pat) in arm.raw_patterns.iter().enumerate() {
                    occ_to_ord.insert(pat.occ_id, pat_ord);
                }
                let patterns = arm
                    .raw_patterns
                    .into_iter()
                    .map(|pat| CanonicalMacroPattern {
                        parent_ordinal: pat
                            .parent_occ_id
                            .and_then(|parent| occ_to_ord.get(&parent).copied()),
                        node_kind: pat.node_kind,
                        literal_kind: pat.literal_kind,
                        literal_text: pat.literal_text,
                        binding_name: pat.binding_name,
                        fragment_kind: pat.fragment_kind,
                        delimiter: pat.delimiter,
                        separator: pat.separator,
                        operator: pat.operator,
                    })
                    .collect();
                CanonicalMacroArm {
                    has_pattern: arm.has_pattern,
                    arm_byte_len: arm.arm_byte_len,
                    transcriber_identifiers: arm.transcriber_identifiers,
                    ident_roles: arm.ident_roles,
                    patterns,
                }
            })
            .collect();
        digests.insert(decl_id, hash_macro_def_arms(&canonical_arms));
    }
    Ok(digests)
}

fn persisted_blob_for_path(conn: &Connection, rel_path: &str) -> Result<Option<(i64, String)>> {
    let mut stmt = conn.prepare_cached(
        "SELECT blob.id, file.blob_oid
         FROM selected_workspace_file_versions AS file
         JOIN main.blobs AS blob
           ON blob.lang = file.lang AND blob.blob_oid = file.blob_oid
          AND blob.generation = file.generation AND blob.parse_variant = x''
         WHERE file.lang = 'rust' AND file.rel_path = ?1
         LIMIT 1",
    )?;
    Ok(stmt
        .query_row([rel_path], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?)
}

fn persisted_blob_by_oid(conn: &Connection, oid_hex: &str) -> Result<Option<i64>> {
    let mut stmt = conn.prepare_cached(
        "SELECT blob.id
         FROM selected_workspace_revisions AS selected
         JOIN main.blobs AS blob
           ON blob.lang = 'rust' AND blob.blob_oid = ?1
          AND blob.generation = selected.generation AND blob.parse_variant = x''
         WHERE selected.lang = 'rust'
         LIMIT 1",
    )?;
    Ok(stmt.query_row([oid_hex], |row| row.get(0)).optional()?)
}

#[derive(Debug, Clone)]
struct TopologyRootPlacement {
    summary_id: i64,
    crate_key: CrateKey,
    container_path: String,
    source_kind: String,
    cfg_atoms: BTreeSet<String>,
}

fn root_placements_for_file(
    conn: &Connection,
    rel_path: &str,
) -> Result<Vec<TopologyRootPlacement>> {
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT source.summary_id,source.crate_key,source.container_path,
                source.source_kind,json(source.cfg_atoms)
         FROM temp.selected_rust_placement_sources source
         WHERE source.rel_path=?1 AND source.kind='module' AND source.scope_ordinal=0",
    )?;
    let rows = stmt.query_map([rel_path], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (summary_id, crate_key, container_path, source_kind, atoms_json) = row?;
        let cfg_atoms: BTreeSet<String> = serde_json::from_str(&atoms_json).map_err(|error| {
            StoreError::corrupt(format!("invalid Rust summary cfg_atoms JSON: {error}"))
        })?;
        out.push(TopologyRootPlacement {
            summary_id,
            crate_key: crate_key_from_row(crate_key)?,
            container_path,
            source_kind,
            cfg_atoms,
        });
    }
    Ok(out)
}

fn container_dirs(
    conn: &Connection,
    summary_id: i64,
    container_path: &str,
) -> Result<(Option<String>, Option<String>)> {
    // Walk up the container tree until we hit the nearest non-inline declared
    // opener, then step down through any inline ancestors using their persisted
    // `#[path]` attributes (mirroring `rust_selected_module_placements_fill.sql:552-596`).
    let mut inline_steps: Vec<(String, Option<String>)> = Vec::new();
    let mut cursor = container_path.to_owned();
    let mut guard = 0usize;
    let opener = loop {
        guard += 1;
        if guard > 256 {
            return Ok((None, None));
        }
        let mut stmt = conn.prepare_cached(
            "SELECT source.placement,source.rel_path,source.blob_id,
                    source.scope_ordinal,source.parent_container_path
             FROM temp.selected_rust_placement_sources source
             WHERE source.summary_id=?1 AND source.container_path=?2 AND source.source_kind='declared'
             ORDER BY source.rel_path,source.blob_id LIMIT 1",
        )?;
        struct OpenerRow {
            placement: String,
            rel_path: String,
            blob_id: i64,
            scope_ordinal: Option<i64>,
            parent_container: Option<String>,
        }
        let row = stmt
            .query_row(params![summary_id, &cursor], |row| {
                Ok(OpenerRow {
                    placement: row.get(0)?,
                    rel_path: row.get(1)?,
                    blob_id: row.get(2)?,
                    scope_ordinal: row.get(3)?,
                    parent_container: row.get(4)?,
                })
            })
            .optional()?;
        let Some(OpenerRow {
            placement,
            rel_path,
            blob_id,
            scope_ordinal,
            parent_container,
        }) = row
        else {
            return Ok((None, None));
        };
        if placement != "inline" {
            break (placement, rel_path);
        }
        let Some(scope_ord) = scope_ordinal else {
            return Ok((None, None));
        };
        let decl_info: Option<(String, Option<String>)> = conn
            .prepare_cached(
                "SELECT decl.module_name, decl.path_attribute
                 FROM main.source_rust_module_scopes AS scope
                 JOIN main.source_rust_module_declarations AS decl
                   ON decl.blob_id = scope.blob_id AND decl.declaration_id = scope.declaration_id
                 WHERE scope.blob_id = ?1 AND scope.ordinal = ?2",
            )?
            .query_row(params![blob_id, scope_ord], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let Some((name, path_attr)) = decl_info else {
            return Ok((None, None));
        };
        inline_steps.push((name, path_attr));
        let Some(parent) = parent_container else {
            return Ok((None, None));
        };
        cursor = parent;
    };
    inline_steps.reverse();
    let mut module_dir = module_file_dir(&opener.0, &opener.1);
    let mut path_dir = Some(parent_dir(&opener.1).to_owned());
    for (name, path_attr) in inline_steps {
        (module_dir, path_dir) = inline_module_dirs(
            module_dir.as_deref(),
            path_dir.as_deref(),
            &name,
            path_attr.as_deref(),
        );
    }
    Ok((module_dir, path_dir))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DeadItem {
    Container(i64, CrateKey, String),
    IncludedFile(i64, CrateKey, String, String),
}

struct SelectedOverlayInput<'a> {
    rel_path: String,
    live_oid: Option<git2::Oid>,
    live_blob_id: Option<i64>,
    file_state: Option<&'a FileState>,
}

/// Build the request-local overlay placement delta directly from a selected
/// resolution connection's immutable `temp.selected_resolution_overlay_masks`
/// and `temp.selected_resolution_mounts` tables (no live project reads).
pub(in crate::analyzer::store) fn build_rust_overlay_delta_from_selection(
    conn: &Connection,
) -> Result<Option<Arc<RustOverlayPlacementDelta>>> {
    let mut stmt = conn.prepare_cached(
        "SELECT mask.persisted_relative_path, mount.blob_id, mount.blob_oid
         FROM temp.selected_resolution_overlay_masks AS mask
         LEFT JOIN temp.selected_resolution_mounts AS mount
           ON mount.storage_language = mask.storage_language
          AND mount.persisted_relative_path = mask.persisted_relative_path
         WHERE mask.storage_language = 'rust'
         UNION ALL
         SELECT mount.persisted_relative_path, mount.blob_id, mount.blob_oid
         FROM temp.selected_resolution_mounts AS mount
         WHERE mount.storage_language = 'rust'
           AND mount.file_version_id IS NULL
           AND NOT EXISTS(
               SELECT 1 FROM temp.selected_resolution_overlay_masks AS mask
               WHERE mask.storage_language = 'rust'
                 AND mask.persisted_relative_path = mount.persisted_relative_path
           )",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut inputs = Vec::with_capacity(rows.len());
    for (rel_path, live_blob_id, blob_oid_hex) in rows {
        let live_oid = blob_oid_hex
            .as_deref()
            .map(|hex| {
                git2::Oid::from_str(hex).map_err(|_| {
                    StoreError::corrupt(format!("invalid selected Rust mount blob OID {hex:?}"))
                })
            })
            .transpose()?;
        inputs.push(SelectedOverlayInput {
            rel_path,
            live_oid,
            live_blob_id,
            file_state: None,
        });
    }
    build_rust_overlay_delta_from_inputs(conn, &inputs)
}

/// Build the request-local overlay placement delta for `sources` against the
/// selected persisted Rust workspace revision.
pub(super) fn build_rust_overlay_delta(
    conn: &Connection,
    sources: &[OverlayPlacementSource],
) -> Result<Option<Arc<RustOverlayPlacementDelta>>> {
    if sources.is_empty() {
        return Ok(None);
    }
    let inputs: Vec<SelectedOverlayInput<'_>> = sources
        .iter()
        .map(|source| SelectedOverlayInput {
            rel_path: source.rel_path.clone(),
            live_oid: source.live_oid,
            live_blob_id: None,
            file_state: source.file_state.as_deref(),
        })
        .collect();
    build_rust_overlay_delta_from_inputs(conn, &inputs)
}

fn build_rust_overlay_delta_from_inputs(
    conn: &Connection,
    sources: &[SelectedOverlayInput<'_>],
) -> Result<Option<Arc<RustOverlayPlacementDelta>>> {
    if sources.is_empty() {
        return Ok(None);
    }

    // Verify Rust crate reconciliation is published for the selected revision.
    let published: bool = conn
        .prepare_cached(
            "SELECT EXISTS(
                SELECT 1 FROM selected_workspace_revisions AS selected
                JOIN main.rust_crate_reconciliations AS reconciled
                  ON reconciled.workspace_id = selected.workspace_id
                 AND reconciled.generation = selected.generation
                WHERE selected.lang = 'rust'
                  AND reconciled.revision = selected.revision
                  AND reconciled.derivation_identity = ?1
             )",
        )?
        .query_row([super::super::derivation_identity().as_slice()], |row| {
            row.get(0)
        })?;
    if !published {
        return Ok(None);
    }

    let mut delta = RustOverlayPlacementDelta::default();
    let mut surface_cache: HashMap<i64, RustOverlayRouteSurface> = HashMap::default();
    let mut overlay_surfaces_by_path: HashMap<String, RustOverlayRouteSurface> = HashMap::default();
    let mut changed_paths: HashSet<String> = HashSet::default();

    struct ChangedFile {
        rel_path: String,
        removed: bool,
        side_0: RustOverlayRouteSurface,
        side_1: RustOverlayRouteSurface,
    }
    let mut changed_files: Vec<ChangedFile> = Vec::new();
    let mut probed_import_checks: Vec<(String, Vec<(i64, CrateKey)>)> = Vec::new();
    let mut detached_pub_import_checks: Vec<String> = Vec::new();

    for source in sources {
        let persisted = persisted_blob_for_path(conn, &source.rel_path)?;
        if persisted
            .as_ref()
            .zip(source.live_oid.as_ref())
            .is_some_and(|((_, base_oid), live_oid)| *base_oid == live_oid.to_string())
        {
            continue;
        }
        // An unadmitted unit in this scope may have routes anywhere, and an
        // untranslated base placement cannot prove which routes survived.
        let unknown_scope: bool = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.selected_rust_placement_sources
             WHERE rel_path=?1 AND kind='module' AND (blob_id IS NULL OR scope_ordinal IS NULL))",
            )?
            .query_row([&source.rel_path], |row| row.get(0))?;
        let known = super::super::super::rust_placement_inputs_known(conn, Some(&source.rel_path))?;
        // A pre-existing roster gap does not invalidate an admitted mount.
        // Compare its route surfaces below; the roster still carries the gap
        // for membership and absence proofs.
        let admitted_in_incomplete_roster = if !known && !unknown_scope {
            if let Some(snapshot) = super::super::super::selected_rust_snapshot(conn)? {
                if super::super::super::rust_roster_state(conn, &snapshot)?
                    == super::super::super::RustRosterState::PublishedIncomplete
                {
                    match super::placements_for_file(conn, Path::new(&source.rel_path))? {
                        Some(super::RustFilePlacementRead::Complete(placements)) => {
                            !placements.is_empty()
                        }
                        Some(super::RustFilePlacementRead::Gap) | None => false,
                    }
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        if unknown_scope || (!known && !admitted_in_incomplete_roster) {
            delta.invalidated_files.insert(source.rel_path.clone());
            delta.global_invalidated = true;
            continue;
        }
        match (persisted, source.live_oid) {
            (Some((_, base_oid)), Some(live_oid)) if base_oid == live_oid.to_string() => {
                // Byte-identical overlay: no route changes possible.
                continue;
            }
            (Some((base_blob_id, _)), None) => {
                // Removed/deleted persisted Rust file: treat side 1 as empty so
                // every outgoing route dies and invalidates targets transitively.
                let side_0 = if let Some(cached) = surface_cache.get(&base_blob_id) {
                    cached.clone()
                } else {
                    let loaded = surface_from_persisted_blob(conn, base_blob_id)?;
                    surface_cache.insert(base_blob_id, loaded.clone());
                    loaded
                };
                let side_1 = RustOverlayRouteSurface::empty_complete();
                changed_paths.insert(source.rel_path.clone());
                overlay_surfaces_by_path.insert(source.rel_path.clone(), side_1.clone());
                changed_files.push(ChangedFile {
                    rel_path: source.rel_path.clone(),
                    removed: true,
                    side_0,
                    side_1,
                });
            }
            (Some((base_blob_id, _)), Some(live_oid)) => {
                let side_0 = if let Some(cached) = surface_cache.get(&base_blob_id) {
                    cached.clone()
                } else {
                    let loaded = surface_from_persisted_blob(conn, base_blob_id)?;
                    surface_cache.insert(base_blob_id, loaded.clone());
                    loaded
                };
                let side_1 = match source.file_state.and_then(surface_from_file_state) {
                    Some(surface) => surface,
                    None => {
                        let live_blob_id = match source.live_blob_id {
                            Some(id) => Some(id),
                            None => persisted_blob_by_oid(conn, &live_oid.to_string())?,
                        };
                        match live_blob_id {
                            Some(live_blob_id) => {
                                if let Some(cached) = surface_cache.get(&live_blob_id) {
                                    cached.clone()
                                } else {
                                    let loaded = surface_from_persisted_blob(conn, live_blob_id)?;
                                    surface_cache.insert(live_blob_id, loaded.clone());
                                    loaded
                                }
                            }
                            None => RustOverlayRouteSurface::incomplete(),
                        }
                    }
                };
                // Pure body-only edit fast path: identical complete route surface
                // with no unpersisted macro transcriber semantics.
                let has_unpersisted_macro_transcriber = side_0
                    .item_macro_defs
                    .iter()
                    .chain(side_1.item_macro_defs.iter())
                    .any(ItemMacroDefRoute::has_unpersisted_transcriber_semantics);
                if side_0.complete
                    && side_1.complete
                    && !has_unpersisted_macro_transcriber
                    && side_0 == side_1
                {
                    continue;
                }
                changed_paths.insert(source.rel_path.clone());
                overlay_surfaces_by_path.insert(source.rel_path.clone(), side_1.clone());
                changed_files.push(ChangedFile {
                    rel_path: source.rel_path.clone(),
                    removed: false,
                    side_0,
                    side_1,
                });
            }
            (None, Some(live_oid)) => {
                // Newly created overlay Rust file (absent from persisted revision).
                let side_1 = match source.file_state.and_then(surface_from_file_state) {
                    Some(surface) => surface,
                    None => {
                        let live_blob_id = match source.live_blob_id {
                            Some(id) => Some(id),
                            None => persisted_blob_by_oid(conn, &live_oid.to_string())?,
                        };
                        match live_blob_id {
                            Some(live_blob_id) => surface_from_persisted_blob(conn, live_blob_id)?,
                            None => RustOverlayRouteSurface::incomplete(),
                        }
                    }
                };
                overlay_surfaces_by_path.insert(source.rel_path.clone(), side_1);

                // Check whether any selected topology probed this path (e.g., an
                // existing `mod sub;` probed both `src/sub.rs` and `src/sub/mod.rs`,
                // or a missing `include!("gen.rs")` probed `src/gen.rs`).
                let probe_key =
                    brokk_bifrost_rust::cargo_routes::rust_case_fold_key(&source.rel_path);
                let mut probe_stmt = conn.prepare_cached(
                    "SELECT selected.summary_id,selected.unit_key
                     FROM main.rust_resolution_unit_summary_path_probes AS probe
                     CROSS JOIN temp.selected_rust_unit_summaries AS selected USING(summary_id)
                     CROSS JOIN temp.selected_rust_roster_bindings binding
                       ON binding.unit_key=selected.unit_key AND binding.eligible=1
                     WHERE probe.probe_key=?1
                       AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                                      WHERE unverified.summary_id=selected.summary_id)",
                )?;
                let probed = probe_stmt
                    .query_map([&probe_key], |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                let side_1_ref = overlay_surfaces_by_path.get(&source.rel_path);
                if !probed.is_empty() {
                    delta.has_added_routes = true;
                    delta.invalidated_files.insert(source.rel_path.clone());
                    if side_1_ref.is_some_and(|s| {
                        !s.complete
                            || !s.module_routes.is_empty()
                            || !s.include_edges.is_empty()
                            || !s.opaque_item_macros.is_empty()
                            || !s.item_macro_defs.is_empty()
                    }) {
                        delta.global_invalidated = true;
                    }
                    let mut probed_topologies = Vec::with_capacity(probed.len());
                    for (summary_id, crate_key) in probed {
                        let key = crate_key_from_row(crate_key)?;
                        probed_topologies.push((summary_id, key));
                        delta.insert_added_file_topology(source.rel_path.clone(), summary_id);
                        delta.broadly_invalidated_topologies.insert(summary_id);
                        delta.invalidated_crate_keys.insert(key);
                    }
                    if side_1_ref.is_some_and(|s| !s.import_routes.is_empty()) {
                        probed_import_checks.push((source.rel_path.clone(), probed_topologies));
                    }
                } else if side_1_ref.is_some_and(|s| {
                    !s.complete
                        || !s.module_routes.is_empty()
                        || !s.include_edges.is_empty()
                        || !s.opaque_item_macros.is_empty()
                        || !s.item_macro_defs.is_empty()
                        || s.import_routes.iter().any(MacroImportRoute::has_macro_use)
                }) {
                    // A newly created overlay Rust file that was not probed by
                    // an existing Cargo topology can still act as a detached
                    // crate root (or auto-discovered Cargo target) whose `mod`,
                    // `#[path]`, `include!`, or macro definitions add new
                    // placements for existing workspace files.
                    delta.has_added_routes = true;
                    delta.global_invalidated = true;
                    delta.invalidated_files.insert(source.rel_path.clone());
                } else if side_1_ref
                    .is_some_and(|s| s.import_routes.iter().any(|imp| imp.visibility == "public"))
                {
                    detached_pub_import_checks.push(source.rel_path.clone());
                }
            }
            (None, None) => {}
        }
    }

    if changed_files.is_empty() && detached_pub_import_checks.is_empty() && delta.is_empty() {
        return Ok(None);
    }

    struct ItemMacroPresence<'a> {
        conn: &'a Connection,
        any_overlay_has_item_macros: bool,
        topology_cache: HashMap<i64, bool>,
        workspace_cache: Option<bool>,
    }

    impl<'a> ItemMacroPresence<'a> {
        fn new(conn: &'a Connection, any_overlay_has_item_macros: bool) -> Self {
            Self {
                conn,
                any_overlay_has_item_macros,
                topology_cache: HashMap::default(),
                workspace_cache: None,
            }
        }

        fn topology_has_item_macros(&mut self, summary_id: i64) -> Result<bool> {
            if self.any_overlay_has_item_macros {
                return Ok(true);
            }
            if let Some(&cached) = self.topology_cache.get(&summary_id) {
                return Ok(cached);
            }
            let present: bool = self.conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.selected_rust_placement_sources src
                     WHERE src.summary_id=?1 AND src.blob_id IS NULL)
                 OR EXISTS(SELECT 1 FROM temp.selected_rust_placement_sources src
                     CROSS JOIN main.source_rust_item_macro_expansions inv ON inv.blob_id=src.blob_id
                     WHERE src.summary_id=?1 AND inv.source_position IN (0,1))",
            )?.query_row([summary_id], |row| row.get(0))?;
            self.topology_cache.insert(summary_id, present);
            Ok(present)
        }

        fn workspace_has_item_macros(&mut self) -> Result<bool> {
            if self.any_overlay_has_item_macros {
                return Ok(true);
            }
            if let Some(cached) = self.workspace_cache {
                return Ok(cached);
            }
            let present: bool = !super::super::super::rust_placement_inputs_known(self.conn, None)?
                || self.conn.prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM temp.selected_rust_placement_sources src WHERE src.blob_id IS NULL)
                     OR EXISTS(SELECT 1 FROM temp.selected_rust_placement_sources src
                         CROSS JOIN main.source_rust_item_macro_expansions inv ON inv.blob_id=src.blob_id
                         WHERE inv.source_position IN (0,1))",
                )?.query_row([], |row| row.get(0))?;
            self.workspace_cache = Some(present);
            Ok(present)
        }

        fn import_may_affect_macros(
            &mut self,
            summary_id: i64,
            import: &MacroImportRoute,
        ) -> Result<bool> {
            if import.has_macro_use() {
                return Ok(true);
            }
            if self.topology_has_item_macros(summary_id)? {
                return Ok(true);
            }
            if import.visibility == "public" && self.workspace_has_item_macros()? {
                return Ok(true);
            }
            Ok(false)
        }

        fn surface_has_active_macro_effect(
            &mut self,
            surface: &RustOverlayRouteSurface,
            atoms: &BTreeSet<String>,
            summary_id: i64,
            treat_nested_includes_as_macro_bearing: bool,
        ) -> Result<bool> {
            if !surface.complete {
                return Ok(true);
            }
            if surface.item_macro_defs.iter().any(|m| {
                combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
                    != RustSelectedActivation::Inactive
            }) {
                return Ok(true);
            }
            if surface.opaque_item_macros.iter().any(|m| {
                combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
                    != RustSelectedActivation::Inactive
            }) {
                return Ok(true);
            }
            if surface.inline_scopes.iter().any(|s| {
                s.macro_use
                    && combined_activation(atoms, &s.cfgs, None, s.macro_gated)
                        != RustSelectedActivation::Inactive
            }) || surface.module_routes.iter().any(|r| {
                r.macro_use
                    && combined_activation(
                        atoms,
                        &r.enclosing_cfgs,
                        Some(&r.own_cfg),
                        r.macro_gated,
                    ) != RustSelectedActivation::Inactive
            }) {
                return Ok(true);
            }
            if treat_nested_includes_as_macro_bearing
                && surface.include_edges.iter().any(|inc| {
                    combined_activation(atoms, &inc.enclosing_cfgs, Some(&inc.own_cfg), false)
                        != RustSelectedActivation::Inactive
                })
            {
                return Ok(true);
            }
            for imp in &surface.import_routes {
                if combined_activation(atoms, &imp.enclosing_cfgs, Some(&imp.own_cfg), false)
                    != RustSelectedActivation::Inactive
                    && self.import_may_affect_macros(summary_id, imp)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }

    let any_overlay_has_item_macros = overlay_surfaces_by_path
        .values()
        .any(|s| !s.opaque_item_macros.is_empty() || !s.include_edges.is_empty())
        || changed_files
            .iter()
            .any(|c| !c.side_0.opaque_item_macros.is_empty() || !c.side_0.include_edges.is_empty());
    let mut item_macro_presence = ItemMacroPresence::new(conn, any_overlay_has_item_macros);

    for (rel_path, probed_topologies) in probed_import_checks {
        if delta.global_invalidated {
            break;
        }
        if let Some(surface) = overlay_surfaces_by_path.get(&rel_path) {
            'probed_import: for (summary_id, _) in &probed_topologies {
                for imp in &surface.import_routes {
                    if item_macro_presence.import_may_affect_macros(*summary_id, imp)? {
                        delta.global_invalidated = true;
                        break 'probed_import;
                    }
                }
            }
        }
    }
    if !delta.global_invalidated
        && !detached_pub_import_checks.is_empty()
        && item_macro_presence.workspace_has_item_macros()?
    {
        delta.has_added_routes = true;
        delta.global_invalidated = true;
        for rel_path in detached_pub_import_checks {
            delta.invalidated_files.insert(rel_path);
        }
    }

    let mut dead_queue: VecDeque<DeadItem> = VecDeque::new();
    let mut dead_seen: HashSet<DeadItem> = HashSet::default();
    let enqueue_dead =
        |item: DeadItem, queue: &mut VecDeque<DeadItem>, seen: &mut HashSet<DeadItem>| {
            if seen.insert(item.clone()) {
                queue.push_back(item);
            }
        };

    const MAX_OVERLAY_TARGET_WALK_DEPTH: usize = 256;
    const MAX_OVERLAY_TARGET_WALK_STEPS: usize = 4096;

    struct TransitiveTarget {
        summary_id: i64,
        crate_key: CrateKey,
        cfg_atoms: BTreeSet<String>,
        module_path: String,
        rel_path: String,
        module_dir: Option<String>,
        path_dir: Option<String>,
        depth: usize,
        ancestors: Vec<String>,
    }
    let mut added_target_queue: VecDeque<TransitiveTarget> = VecDeque::new();
    type AddedTargetKey = (i64, String, String, Option<String>, Option<String>);
    let mut added_target_seen: HashSet<AddedTargetKey> = HashSet::default();
    let mut added_walk_steps = 0usize;
    let mut topology_atoms: HashMap<i64, BTreeSet<String>> = HashMap::default();

    for changed in &changed_files {
        if changed.removed {
            delta.invalidated_files.insert(changed.rel_path.clone());
        }
        let placements = root_placements_for_file(conn, &changed.rel_path)?;
        if !changed.side_1.complete {
            delta.invalidated_files.insert(changed.rel_path.clone());
            if !placements.is_empty() {
                delta.global_invalidated = true;
            }
            for placement in &placements {
                delta
                    .broadly_invalidated_topologies
                    .insert(placement.summary_id);
                delta.invalidated_crate_keys.insert(placement.crate_key);
            }
            continue;
        }

        for placement in &placements {
            let summary_id = placement.summary_id;
            let unknown: bool = conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.selected_rust_placement_sources
                 WHERE summary_id=?1 AND kind='module' AND (blob_id IS NULL OR scope_ordinal IS NULL))",
            )?.query_row([summary_id], |row| row.get(0))?;
            if unknown {
                delta.global_invalidated = true;
                delta.invalidated_files.insert(changed.rel_path.clone());
                delta.broadly_invalidated_topologies.insert(summary_id);
                delta.invalidated_crate_keys.insert(placement.crate_key);
                continue;
            }
            let crate_key = placement.crate_key;
            let atoms = &placement.cfg_atoms;
            topology_atoms
                .entry(summary_id)
                .or_insert_with(|| atoms.clone());
            let root_module = &placement.container_path;

            if changed.removed {
                delta.invalidated_crate_keys.insert(crate_key);
                if placement.source_kind == "include" {
                    delta
                        .invalidated_containers
                        .insert((summary_id, root_module.clone()));
                    enqueue_dead(
                        DeadItem::IncludedFile(
                            summary_id,
                            crate_key,
                            root_module.clone(),
                            changed.rel_path.clone(),
                        ),
                        &mut dead_queue,
                        &mut dead_seen,
                    );
                } else {
                    enqueue_dead(
                        DeadItem::Container(summary_id, crate_key, root_module.clone()),
                        &mut dead_queue,
                        &mut dead_seen,
                    );
                }
            }

            // 1. Check persisted inline scopes of `changed` in `summary_id`.
            let mut inline_stmt = conn.prepare_cached(
                "SELECT source.container_path
                 FROM temp.selected_rust_placement_sources AS source
                 WHERE source.summary_id = ?1
                   AND source.rel_path = ?2
                   AND source.scope_ordinal > 0
                   AND source.placement = 'inline'
                   AND source.container_path > ?3 || '::'
                   AND source.container_path < ?3 || ';'",
            )?;
            let persisted_inlines = inline_stmt
                .query_map(params![summary_id, &changed.rel_path, root_module], |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for inline_container in persisted_inlines {
                let Some(suffix) = inline_container
                    .strip_prefix(root_module)
                    .and_then(|rest| rest.strip_prefix("::"))
                else {
                    continue;
                };
                let chain: Vec<String> = suffix.split("::").map(str::to_owned).collect();
                let old_inline = changed
                    .side_0
                    .inline_scopes
                    .iter()
                    .find(|scope| scope.chain == chain);
                let survived = old_inline.is_some_and(|old| {
                    changed.side_1.inline_scopes.iter().any(|new_scope| {
                        new_scope.chain == old.chain
                            && new_scope.inline_paths == old.inline_paths
                            && combined_activation(
                                atoms,
                                &new_scope.cfgs,
                                None,
                                new_scope.macro_gated,
                            ) == RustSelectedActivation::Active
                    })
                });
                if !survived {
                    enqueue_dead(
                        DeadItem::Container(summary_id, crate_key, inline_container),
                        &mut dead_queue,
                        &mut dead_seen,
                    );
                }
            }

            // 2. Check persisted declared child containers (`mod_declaration` /
            //    `path_attribute`) declared by `changed` in `root_module` or
            //    one of `changed`'s inline modules.
            let mut child_stmt = conn.prepare_cached(
                "SELECT DISTINCT child_source.parent_container_path, child_source.container_path, child_source.placement
                 FROM temp.selected_rust_placement_sources AS parent_source
                 JOIN temp.selected_rust_placement_sources AS child_source
                   ON child_source.summary_id = parent_source.summary_id
                  AND child_source.parent_container_path = parent_source.container_path
                  AND child_source.source_kind = 'declared'
                  AND child_source.scope_ordinal = 0
                  AND child_source.placement IN ('mod_declaration', 'path_attribute')
                 WHERE parent_source.summary_id = ?1
                   AND parent_source.rel_path = ?2
                   AND (parent_source.container_path = ?3
                        OR (parent_source.container_path > ?3 || '::'
                            AND parent_source.container_path < ?3 || ';'))",
            )?;
            let persisted_children = child_stmt
                .query_map(params![summary_id, &changed.rel_path, root_module], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for (parent_mod, child_mod, child_placement) in persisted_children {
                let declared_by_path = child_placement == "path_attribute";
                // Only judge edges that `changed` actually declared on side 0
                // (another unchanged sibling file in the same container might
                // have declared `child_mod` instead).
                let matching_side_0: Vec<&ExternalModuleRoute> = changed
                    .side_0
                    .module_routes
                    .iter()
                    .filter(|route| {
                        let route_parent = append_module_chain(root_module, &route.parent_chain);
                        let route_child = format!("{route_parent}::{}", route.module_name);
                        route_parent == parent_mod
                            && route_child == child_mod
                            && route.path_attribute.is_some() == declared_by_path
                    })
                    .collect();
                if matching_side_0.is_empty() {
                    continue;
                }
                let survived = matching_side_0.iter().any(|old| {
                    changed.side_1.module_routes.iter().any(|new_route| {
                        new_route.parent_chain == old.parent_chain
                            && new_route.inline_paths == old.inline_paths
                            && new_route.module_name == old.module_name
                            && new_route.path_attribute == old.path_attribute
                            && combined_activation(
                                atoms,
                                &new_route.enclosing_cfgs,
                                Some(&new_route.own_cfg),
                                new_route.macro_gated,
                            ) == RustSelectedActivation::Active
                    })
                });
                if !survived {
                    enqueue_dead(
                        DeadItem::Container(summary_id, crate_key, child_mod),
                        &mut dead_queue,
                        &mut dead_seen,
                    );
                }
            }

            // 3. Check persisted `include` placements hosted by `changed`.
            let host_dir = parent_dir(&changed.rel_path);
            let mut old_includes: HashSet<(String, String)> = HashSet::default();
            for inc in &changed.side_0.include_edges {
                if let Some(target_path) = join_relative(host_dir, &inc.relative_path) {
                    let host_mod = append_module_chain(root_module, &inc.parent_chain);
                    old_includes.insert((host_mod, target_path));
                }
            }
            for (host_mod, target_path) in old_includes {
                let was_placed: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS(
                            SELECT 1 FROM temp.selected_rust_placement_sources
                            WHERE summary_id = ?1 AND container_path = ?2
                              AND rel_path = ?3 AND source_kind = 'include'
                              AND scope_ordinal = 0
                         )",
                    )?
                    .query_row(params![summary_id, &host_mod, &target_path], |row| {
                        row.get(0)
                    })?;
                if !was_placed {
                    continue;
                }
                let kept_by_self = changed.side_1.include_edges.iter().any(|inc| {
                    append_module_chain(root_module, &inc.parent_chain) == host_mod
                        && join_relative(host_dir, &inc.relative_path).as_deref()
                            == Some(target_path.as_str())
                        && combined_activation(
                            atoms,
                            &inc.enclosing_cfgs,
                            Some(&inc.own_cfg),
                            false,
                        ) == RustSelectedActivation::Active
                });
                if kept_by_self {
                    continue;
                }
                // Check unchanged co-hosts placed in `host_mod`.
                if !unchanged_cohost_keeps_include(
                    conn,
                    summary_id,
                    &host_mod,
                    &target_path,
                    atoms,
                    &changed_paths,
                    &mut surface_cache,
                )? {
                    delta
                        .invalidated_containers
                        .insert((summary_id, host_mod.clone()));
                    delta.invalidated_crate_keys.insert(crate_key);
                    enqueue_dead(
                        DeadItem::IncludedFile(summary_id, crate_key, host_mod, target_path),
                        &mut dead_queue,
                        &mut dead_seen,
                    );
                } else {
                    // Even when another co-host still includes `target_path`,
                    // removing this host's splice changes textual macro
                    // visibility for intervening invocations if the included
                    // file carries any active macro definitions, invocations,
                    // `#[macro_use]`, macro-affecting imports, or nested includes.
                    let persisted_surface =
                        if let Some((blob_id, _)) = persisted_blob_for_path(conn, &target_path)? {
                            if let Some(cached) = surface_cache.get(&blob_id) {
                                Some(cached.clone())
                            } else {
                                let loaded = surface_from_persisted_blob(conn, blob_id)?;
                                surface_cache.insert(blob_id, loaded.clone());
                                Some(loaded)
                            }
                        } else {
                            None
                        };
                    if let Some(surface) = persisted_surface
                        && item_macro_presence
                            .surface_has_active_macro_effect(&surface, atoms, summary_id, true)?
                    {
                        delta.global_invalidated = true;
                        delta.broadly_invalidated_topologies.insert(summary_id);
                        delta.invalidated_crate_keys.insert(crate_key);
                    }
                }
            }

            // 4. Added edges (side 1 minus persisted side 0 + topology).
            let (root_module_dir, root_path_dir) = if placement.source_kind == "include" {
                include_dirs(&changed.rel_path)
            } else {
                container_dirs(conn, summary_id, root_module)?
            };

            // 4a. Added external `mod` / `#[path]` routes.
            for new_route in &changed.side_1.module_routes {
                let new_act = combined_activation(
                    atoms,
                    &new_route.enclosing_cfgs,
                    Some(&new_route.own_cfg),
                    new_route.macro_gated,
                );
                if new_act == RustSelectedActivation::Inactive {
                    continue;
                }
                let parent_mod = append_module_chain(root_module, &new_route.parent_chain);
                let child_mod = format!("{parent_mod}::{}", new_route.module_name);
                let matched_persisted = changed.side_0.module_routes.iter().any(|old| {
                    if old.parent_chain != new_route.parent_chain
                        || old.inline_paths != new_route.inline_paths
                        || old.module_name != new_route.module_name
                        || old.path_attribute != new_route.path_attribute
                    {
                        return false;
                    }
                    let old_act = combined_activation(
                        atoms,
                        &old.enclosing_cfgs,
                        Some(&old.own_cfg),
                        old.macro_gated,
                    );
                    if new_act == RustSelectedActivation::Unknown {
                        old_act == RustSelectedActivation::Unknown
                    } else {
                        old_act == RustSelectedActivation::Active
                    }
                });
                let placed_persisted =
                    if matched_persisted && new_act == RustSelectedActivation::Active {
                        let expected_placement = if new_route.path_attribute.is_some() {
                            "path_attribute"
                        } else {
                            "mod_declaration"
                        };
                        conn.prepare_cached(
                            "SELECT EXISTS(
                            SELECT 1 FROM temp.selected_rust_placement_sources
                            WHERE summary_id = ?1 AND container_path = ?2
                              AND placement = ?3
                         )",
                        )?
                        .query_row(params![summary_id, &child_mod, expected_placement], |row| {
                            row.get(0)
                        })?
                    } else {
                        matched_persisted
                    };
                if placed_persisted {
                    continue;
                }

                delta.has_added_routes = true;
                delta
                    .invalidated_containers
                    .insert((summary_id, child_mod.clone()));
                delta.invalidated_crate_keys.insert(crate_key);
                let (scope_mod_dir, scope_path_dir) = advance_dirs_for_chain(
                    root_module_dir.clone(),
                    root_path_dir.clone(),
                    &new_route.parent_chain,
                    &new_route.inline_paths,
                );
                match module_candidate_paths(
                    scope_mod_dir.as_deref(),
                    scope_path_dir.as_deref(),
                    &new_route.module_name,
                    new_route.path_attribute.as_deref(),
                ) {
                    Some(candidates) => {
                        for target_path in candidates {
                            delta.invalidated_files.insert(target_path.clone());
                            delta.insert_added_file_topology(target_path.clone(), summary_id);
                            let child_placement_kind = if new_route.path_attribute.is_some() {
                                "path_attribute"
                            } else {
                                "mod_declaration"
                            };
                            let next_mod_dir = module_file_dir(child_placement_kind, &target_path);
                            let next_path_dir = Some(parent_dir(&target_path).to_owned());
                            if added_walk_steps >= MAX_OVERLAY_TARGET_WALK_STEPS {
                                delta.global_invalidated = true;
                                delta.broadly_invalidated_topologies.insert(summary_id);
                                delta.invalidated_crate_keys.insert(crate_key);
                            } else if target_path == changed.rel_path {
                                delta.broadly_invalidated_topologies.insert(summary_id);
                                delta.invalidated_crate_keys.insert(crate_key);
                            } else if added_target_seen.insert((
                                summary_id,
                                child_mod.clone(),
                                target_path.clone(),
                                next_mod_dir.clone(),
                                next_path_dir.clone(),
                            )) {
                                added_walk_steps += 1;
                                added_target_queue.push_back(TransitiveTarget {
                                    summary_id,
                                    crate_key,
                                    cfg_atoms: atoms.clone(),
                                    module_path: child_mod.clone(),
                                    rel_path: target_path.clone(),
                                    module_dir: next_mod_dir,
                                    path_dir: next_path_dir,
                                    depth: 1,
                                    ancestors: vec![changed.rel_path.clone(), target_path],
                                });
                            }
                        }
                    }
                    None => {
                        delta.global_invalidated = true;
                        delta.broadly_invalidated_topologies.insert(summary_id);
                    }
                }
            }

            // 4b. Added inline `mod x { ... }` scopes.
            for new_inline in &changed.side_1.inline_scopes {
                let new_act =
                    combined_activation(atoms, &new_inline.cfgs, None, new_inline.macro_gated);
                if new_act == RustSelectedActivation::Inactive {
                    continue;
                }
                let matched_persisted = changed.side_0.inline_scopes.iter().any(|old| {
                    old.chain == new_inline.chain
                        && old.inline_paths == new_inline.inline_paths
                        && combined_activation(atoms, &old.cfgs, None, old.macro_gated) == new_act
                });
                if !matched_persisted {
                    let child_mod = append_module_chain(root_module, &new_inline.chain);
                    delta.has_added_routes = true;
                    delta.invalidated_containers.insert((summary_id, child_mod));
                    delta.invalidated_crate_keys.insert(crate_key);
                }
            }

            // 4c. Added `include!("...")` edges.
            for new_inc in &changed.side_1.include_edges {
                let new_act = combined_activation(
                    atoms,
                    &new_inc.enclosing_cfgs,
                    Some(&new_inc.own_cfg),
                    false,
                );
                if new_act == RustSelectedActivation::Inactive {
                    continue;
                }
                let host_mod = append_module_chain(root_module, &new_inc.parent_chain);
                let target_opt = join_relative(host_dir, &new_inc.relative_path);
                let already_covered = match (&target_opt, new_act) {
                    (Some(target_path), RustSelectedActivation::Active) => conn
                        .prepare_cached(
                            "SELECT EXISTS(
                                SELECT 1 FROM temp.selected_rust_placement_sources
                                WHERE summary_id = ?1 AND container_path = ?2
                                  AND rel_path = ?3 AND source_kind = 'include'
                                  AND scope_ordinal = 0
                             )",
                        )?
                        .query_row(params![summary_id, &host_mod, target_path], |row| {
                            row.get(0)
                        })?,
                    (_, RustSelectedActivation::Unknown) => {
                        changed.side_0.include_edges.iter().any(|old| {
                            old.parent_chain == new_inc.parent_chain
                                && old.relative_path == new_inc.relative_path
                                && combined_activation(
                                    atoms,
                                    &old.enclosing_cfgs,
                                    Some(&old.own_cfg),
                                    false,
                                ) == RustSelectedActivation::Unknown
                        })
                    }
                    _ => false,
                };
                if already_covered {
                    let had_in_side_0 = changed.side_0.include_edges.iter().any(|old| {
                        old.parent_chain == new_inc.parent_chain
                            && old.relative_path == new_inc.relative_path
                            && combined_activation(
                                atoms,
                                &old.enclosing_cfgs,
                                Some(&old.own_cfg),
                                false,
                            ) == new_act
                    });
                    if !had_in_side_0 && let Some(target_path) = &target_opt {
                        // A new splice of an already-included file (hosted by
                        // another co-host) can still re-introduce shadowed
                        // textual macros at this host's position.
                        let target_surface =
                            if let Some(overlay) = overlay_surfaces_by_path.get(target_path) {
                                Some(overlay.clone())
                            } else if let Some((blob_id, _)) =
                                persisted_blob_for_path(conn, target_path)?
                            {
                                if let Some(cached) = surface_cache.get(&blob_id) {
                                    Some(cached.clone())
                                } else {
                                    let loaded = surface_from_persisted_blob(conn, blob_id)?;
                                    surface_cache.insert(blob_id, loaded.clone());
                                    Some(loaded)
                                }
                            } else {
                                None
                            };
                        if let Some(surface) = target_surface
                            && item_macro_presence.surface_has_active_macro_effect(
                                &surface, atoms, summary_id, true,
                            )?
                        {
                            delta.global_invalidated = true;
                            delta.broadly_invalidated_topologies.insert(summary_id);
                            delta.invalidated_crate_keys.insert(crate_key);
                        }
                    }
                    continue;
                }
                delta.has_added_routes = true;
                delta
                    .invalidated_containers
                    .insert((summary_id, host_mod.clone()));
                delta.invalidated_crate_keys.insert(crate_key);
                match target_opt {
                    Some(target_path) => {
                        delta.invalidated_files.insert(target_path.clone());
                        delta.insert_added_file_topology(target_path.clone(), summary_id);
                        let (scope_mod_dir, scope_path_dir) = include_dirs(&target_path);
                        if added_walk_steps >= MAX_OVERLAY_TARGET_WALK_STEPS {
                            delta.global_invalidated = true;
                            delta.broadly_invalidated_topologies.insert(summary_id);
                            delta.invalidated_crate_keys.insert(crate_key);
                        } else if target_path == changed.rel_path {
                            delta.broadly_invalidated_topologies.insert(summary_id);
                            delta.invalidated_crate_keys.insert(crate_key);
                        } else if added_target_seen.insert((
                            summary_id,
                            host_mod.clone(),
                            target_path.clone(),
                            scope_mod_dir.clone(),
                            scope_path_dir.clone(),
                        )) {
                            added_walk_steps += 1;
                            added_target_queue.push_back(TransitiveTarget {
                                summary_id,
                                crate_key,
                                cfg_atoms: atoms.clone(),
                                module_path: host_mod,
                                rel_path: target_path.clone(),
                                module_dir: scope_mod_dir,
                                path_dir: scope_path_dir,
                                depth: 1,
                                ancestors: vec![changed.rel_path.clone(), target_path],
                            });
                        }
                    }
                    None => {
                        delta.global_invalidated = true;
                        delta.broadly_invalidated_topologies.insert(summary_id);
                    }
                }
            }

            // 4d. Added/changed/removed opaque item-position macro invocations
            //     (including dynamic `include!(concat!(...))` or module-generating macros).
            if changed.side_0.opaque_item_macros != changed.side_1.opaque_item_macros {
                let mut touched_modules: HashSet<String> = HashSet::default();
                for m in &changed.side_0.opaque_item_macros {
                    if !changed.side_1.opaque_item_macros.contains(m)
                        && combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
                            != RustSelectedActivation::Inactive
                    {
                        touched_modules.insert(append_module_chain(root_module, &m.parent_chain));
                    }
                }
                for m in &changed.side_1.opaque_item_macros {
                    if !changed.side_0.opaque_item_macros.contains(m)
                        && combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
                            != RustSelectedActivation::Inactive
                    {
                        touched_modules.insert(append_module_chain(root_module, &m.parent_chain));
                    }
                }
                if !touched_modules.is_empty() {
                    // An opaque item-position macro can generate a
                    // `#[macro_export]` macro or a cross-crate `#[path] mod`.
                    delta.global_invalidated = true;
                    delta.broadly_invalidated_topologies.insert(summary_id);
                    delta.invalidated_crate_keys.insert(crate_key);
                    for module_path in touched_modules {
                        delta
                            .invalidated_containers
                            .insert((summary_id, module_path));
                    }
                }
            }

            // 4e. Changes to `#[macro_use]` on any active/unknown module route
            //     or inline scope change textual macro visibility for route-gating
            //     item macros across the crate.
            let old_macro_use_inline: BTreeSet<&InlineScopeRoute> = changed
                .side_0
                .inline_scopes
                .iter()
                .filter(|s| {
                    s.macro_use
                        && combined_activation(atoms, &s.cfgs, None, s.macro_gated)
                            != RustSelectedActivation::Inactive
                })
                .collect();
            let new_macro_use_inline: BTreeSet<&InlineScopeRoute> = changed
                .side_1
                .inline_scopes
                .iter()
                .filter(|s| {
                    s.macro_use
                        && combined_activation(atoms, &s.cfgs, None, s.macro_gated)
                            != RustSelectedActivation::Inactive
                })
                .collect();
            let old_macro_use_ext: BTreeSet<&ExternalModuleRoute> = changed
                .side_0
                .module_routes
                .iter()
                .filter(|r| {
                    r.macro_use
                        && combined_activation(
                            atoms,
                            &r.enclosing_cfgs,
                            Some(&r.own_cfg),
                            r.macro_gated,
                        ) != RustSelectedActivation::Inactive
                })
                .collect();
            let new_macro_use_ext: BTreeSet<&ExternalModuleRoute> = changed
                .side_1
                .module_routes
                .iter()
                .filter(|r| {
                    r.macro_use
                        && combined_activation(
                            atoms,
                            &r.enclosing_cfgs,
                            Some(&r.own_cfg),
                            r.macro_gated,
                        ) != RustSelectedActivation::Inactive
                })
                .collect();
            if old_macro_use_inline != new_macro_use_inline
                || old_macro_use_ext != new_macro_use_ext
            {
                // A `#[macro_use]` change can expose or hide an item macro that
                // generates a cross-crate `#[path] mod` route.
                delta.global_invalidated = true;
                delta.broadly_invalidated_topologies.insert(summary_id);
                delta.invalidated_crate_keys.insert(crate_key);
            }

            // 4f. Changes to `macro_rules!` definitions (passthrough/decoration/
            //     `declares_no_item`/`#[macro_export]`/`#[cfg]`/arms), unpersisted
            //     multi-arm/arbitrary transcriber bodies, or relative reordering
            //     of surviving textual-macro events can activate or disable
            //     item-macro-gated module routes (`items! { mod child; }`)
            //     including cross-crate `#[path]` routes.
            let surviving_order_changed = surviving_textual_macro_order_changed(
                atoms,
                &changed.side_0.textual_macro_order,
                &changed.side_1.textual_macro_order,
            );
            let mut macro_def_changed = surviving_order_changed;
            for m in &changed.side_0.item_macro_defs {
                if combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
                    != RustSelectedActivation::Inactive
                    && (m.has_unpersisted_transcriber_semantics()
                        || !changed.side_1.item_macro_defs.contains(m))
                {
                    macro_def_changed = true;
                }
            }
            for m in &changed.side_1.item_macro_defs {
                if combined_activation(atoms, &m.enclosing_cfgs, Some(&m.own_cfg), false)
                    != RustSelectedActivation::Inactive
                    && (m.has_unpersisted_transcriber_semantics()
                        || !changed.side_0.item_macro_defs.contains(m))
                {
                    macro_def_changed = true;
                }
            }
            if macro_def_changed {
                delta.global_invalidated = true;
                delta.broadly_invalidated_topologies.insert(summary_id);
                delta.invalidated_crate_keys.insert(crate_key);
            }

            // 4g. Changes to macro-capable imports (`#[macro_use] extern crate`,
            //     `use` bindings, glob `use`, or `pub use` re-exports) can bring
            //     an item macro into scope for an unchanged invocation in this
            //     file, another file in the crate, or (for `pub use`) a
            //     dependent crate.
            if changed.side_0.import_routes != changed.side_1.import_routes {
                let mut macro_import_changed = false;
                for imp in &changed.side_0.import_routes {
                    if !changed.side_1.import_routes.contains(imp)
                        && combined_activation(
                            atoms,
                            &imp.enclosing_cfgs,
                            Some(&imp.own_cfg),
                            false,
                        ) != RustSelectedActivation::Inactive
                        && item_macro_presence.import_may_affect_macros(summary_id, imp)?
                    {
                        macro_import_changed = true;
                        break;
                    }
                }
                if !macro_import_changed {
                    for imp in &changed.side_1.import_routes {
                        if !changed.side_0.import_routes.contains(imp)
                            && combined_activation(
                                atoms,
                                &imp.enclosing_cfgs,
                                Some(&imp.own_cfg),
                                false,
                            ) != RustSelectedActivation::Inactive
                            && item_macro_presence.import_may_affect_macros(summary_id, imp)?
                        {
                            macro_import_changed = true;
                            break;
                        }
                    }
                }
                if macro_import_changed {
                    delta.global_invalidated = true;
                    delta.broadly_invalidated_topologies.insert(summary_id);
                    delta.invalidated_crate_keys.insert(crate_key);
                }
            }
        }
    }

    // Propagate transitive closure of `dead_queue`.
    let empty_atoms = BTreeSet::new();
    while let Some(item) = dead_queue.pop_front() {
        match item {
            DeadItem::Container(summary_id, crate_key, container_path) => {
                let atoms = topology_atoms.get(&summary_id).unwrap_or(&empty_atoms);
                delta
                    .invalidated_containers
                    .insert((summary_id, container_path.clone()));
                delta.invalidated_crate_keys.insert(crate_key);

                // Every file placed in this dead container is invalidated.
                // Only `scope_ordinal = 0` rows represent file-root placements
                // (matching `FILE_PLACEMENTS_SQL`); an inline `mod` inside a
                // host file has `scope_ordinal > 0` and removing/renaming it
                // does not invalidate the host file's own root placement.
                let mut files_stmt = conn.prepare_cached(
                    "SELECT DISTINCT rel_path
                     FROM temp.selected_rust_placement_sources
                     WHERE summary_id = ?1 AND container_path = ?2 AND scope_ordinal = 0",
                )?;
                let files = files_stmt
                    .query_map(params![summary_id, &container_path], |row| {
                        row.get::<_, String>(0)
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for rel_path in files {
                    if let Some((blob_id, _)) = persisted_blob_for_path(conn, &rel_path)? {
                        let surface = if let Some(cached) = surface_cache.get(&blob_id) {
                            cached.clone()
                        } else {
                            let loaded = surface_from_persisted_blob(conn, blob_id)?;
                            surface_cache.insert(blob_id, loaded.clone());
                            loaded
                        };
                        if item_macro_presence
                            .surface_has_active_macro_effect(&surface, atoms, summary_id, false)?
                        {
                            delta.global_invalidated = true;
                            delta.broadly_invalidated_topologies.insert(summary_id);
                        }
                    }
                    delta.insert_unplaced_file_placement(
                        rel_path.clone(),
                        summary_id,
                        container_path.clone(),
                    );
                    delta.invalidated_files.insert(rel_path);
                }

                // Every child container under this dead container dies transitively.
                let mut children_stmt = conn.prepare_cached(
                    "SELECT DISTINCT container_path
                     FROM temp.selected_rust_placement_sources
                     WHERE summary_id = ?1 AND parent_container_path = ?2",
                )?;
                let children = children_stmt
                    .query_map(params![summary_id, &container_path], |row| {
                        row.get::<_, String>(0)
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                for child in children {
                    enqueue_dead(
                        DeadItem::Container(summary_id, crate_key, child),
                        &mut dead_queue,
                        &mut dead_seen,
                    );
                }
            }
            DeadItem::IncludedFile(summary_id, crate_key, container_path, rel_path) => {
                let atoms = topology_atoms.get(&summary_id).unwrap_or(&empty_atoms);
                delta.insert_unplaced_file_placement(
                    rel_path.clone(),
                    summary_id,
                    container_path.clone(),
                );
                delta.invalidated_files.insert(rel_path.clone());
                delta
                    .invalidated_containers
                    .insert((summary_id, container_path.clone()));
                delta.invalidated_crate_keys.insert(crate_key);

                let Some((blob_id, _)) = persisted_blob_for_path(conn, &rel_path)? else {
                    continue;
                };
                let surface = if let Some(cached) = surface_cache.get(&blob_id) {
                    cached.clone()
                } else {
                    let loaded = surface_from_persisted_blob(conn, blob_id)?;
                    surface_cache.insert(blob_id, loaded.clone());
                    loaded
                };
                if item_macro_presence
                    .surface_has_active_macro_effect(&surface, atoms, summary_id, false)?
                {
                    delta.global_invalidated = true;
                    delta.broadly_invalidated_topologies.insert(summary_id);
                }

                // Any child container declared by this dead included file dies.
                for route in &surface.module_routes {
                    let parent = append_module_chain(&container_path, &route.parent_chain);
                    let child = format!("{parent}::{}", route.module_name);
                    let exists: bool = conn
                        .prepare_cached(
                            "SELECT EXISTS(
                                SELECT 1 FROM temp.selected_rust_placement_sources
                                WHERE summary_id = ?1 AND container_path = ?2
                             )",
                        )?
                        .query_row(params![summary_id, &child], |row| row.get(0))?;
                    if exists {
                        enqueue_dead(
                            DeadItem::Container(summary_id, crate_key, child),
                            &mut dead_queue,
                            &mut dead_seen,
                        );
                    }
                }
                for inline in &surface.inline_scopes {
                    let child = append_module_chain(&container_path, &inline.chain);
                    let exists: bool = conn
                        .prepare_cached(
                            "SELECT EXISTS(
                                SELECT 1 FROM temp.selected_rust_placement_sources
                                WHERE summary_id = ?1 AND container_path = ?2
                             )",
                        )?
                        .query_row(params![summary_id, &child], |row| row.get(0))?;
                    if exists {
                        enqueue_dead(
                            DeadItem::Container(summary_id, crate_key, child),
                            &mut dead_queue,
                            &mut dead_seen,
                        );
                    }
                }
                // Any further file this dead included file included dies too.
                let dir = parent_dir(&rel_path);
                for inc in &surface.include_edges {
                    let Some(sub_target) = join_relative(dir, &inc.relative_path) else {
                        continue;
                    };
                    let host_mod = append_module_chain(&container_path, &inc.parent_chain);
                    let placed: bool = conn
                        .prepare_cached(
                            "SELECT EXISTS(
                                SELECT 1 FROM temp.selected_rust_placement_sources
                                WHERE summary_id = ?1 AND container_path = ?2
                                  AND rel_path = ?3 AND source_kind = 'include'
                                  AND scope_ordinal = 0
                             )",
                        )?
                        .query_row(params![summary_id, &host_mod, &sub_target], |row| {
                            row.get(0)
                        })?;
                    if placed {
                        enqueue_dead(
                            DeadItem::IncludedFile(summary_id, crate_key, host_mod, sub_target),
                            &mut dead_queue,
                            &mut dead_seen,
                        );
                    }
                }
            }
        }
    }

    // Bounded, cycle-safe transitive walk from newly added route target files so
    // files mounted through a newly added `mod`/`#[path]`/`include!` (such as
    // `src/unmounted.rs` declaring `mod child;`) are also invalidated rather than
    // falling back to unplaced physical filenames.
    while let Some(target) = added_target_queue.pop_front() {
        let surface = if let Some(overlay) = overlay_surfaces_by_path.get(&target.rel_path) {
            overlay.clone()
        } else if let Some((blob_id, _)) = persisted_blob_for_path(conn, &target.rel_path)? {
            if let Some(cached) = surface_cache.get(&blob_id) {
                cached.clone()
            } else {
                let loaded = surface_from_persisted_blob(conn, blob_id)?;
                surface_cache.insert(blob_id, loaded.clone());
                loaded
            }
        } else {
            continue;
        };
        if !surface.complete {
            delta.global_invalidated = true;
            delta
                .broadly_invalidated_topologies
                .insert(target.summary_id);
            delta.invalidated_crate_keys.insert(target.crate_key);
            continue;
        }
        // Newly reached files may expose `#[macro_export]` macros to dependent
        // crates, define `macro_rules!` visible to siblings/hosts, or contain
        // item-position macro invocations that generate `#[path] mod` routes.
        for m in &surface.item_macro_defs {
            if combined_activation(
                &target.cfg_atoms,
                &m.enclosing_cfgs,
                Some(&m.own_cfg),
                false,
            ) != RustSelectedActivation::Inactive
            {
                delta.global_invalidated = true;
                delta
                    .broadly_invalidated_topologies
                    .insert(target.summary_id);
                delta.invalidated_crate_keys.insert(target.crate_key);
            }
        }
        for m in &surface.opaque_item_macros {
            if combined_activation(
                &target.cfg_atoms,
                &m.enclosing_cfgs,
                Some(&m.own_cfg),
                false,
            ) != RustSelectedActivation::Inactive
            {
                let host_mod = append_module_chain(&target.module_path, &m.parent_chain);
                delta
                    .invalidated_containers
                    .insert((target.summary_id, host_mod));
                delta
                    .broadly_invalidated_topologies
                    .insert(target.summary_id);
                delta.invalidated_crate_keys.insert(target.crate_key);
                delta.global_invalidated = true;
            }
        }
        for imp in &surface.import_routes {
            if combined_activation(
                &target.cfg_atoms,
                &imp.enclosing_cfgs,
                Some(&imp.own_cfg),
                false,
            ) != RustSelectedActivation::Inactive
                && item_macro_presence.import_may_affect_macros(target.summary_id, imp)?
            {
                delta.global_invalidated = true;
                delta
                    .broadly_invalidated_topologies
                    .insert(target.summary_id);
                delta.invalidated_crate_keys.insert(target.crate_key);
                break;
            }
        }
        for inline in &surface.inline_scopes {
            if combined_activation(&target.cfg_atoms, &inline.cfgs, None, inline.macro_gated)
                != RustSelectedActivation::Inactive
            {
                let child_mod = append_module_chain(&target.module_path, &inline.chain);
                delta
                    .invalidated_containers
                    .insert((target.summary_id, child_mod));
            }
        }
        for route in &surface.module_routes {
            if combined_activation(
                &target.cfg_atoms,
                &route.enclosing_cfgs,
                Some(&route.own_cfg),
                route.macro_gated,
            ) == RustSelectedActivation::Inactive
            {
                continue;
            }
            let parent_mod = append_module_chain(&target.module_path, &route.parent_chain);
            let child_mod = format!("{parent_mod}::{}", route.module_name);
            delta
                .invalidated_containers
                .insert((target.summary_id, child_mod.clone()));
            let (scope_mod_dir, scope_path_dir) = advance_dirs_for_chain(
                target.module_dir.clone(),
                target.path_dir.clone(),
                &route.parent_chain,
                &route.inline_paths,
            );
            if let Some(candidates) = module_candidate_paths(
                scope_mod_dir.as_deref(),
                scope_path_dir.as_deref(),
                &route.module_name,
                route.path_attribute.as_deref(),
            ) {
                for next_path in candidates {
                    delta.invalidated_files.insert(next_path.clone());
                    delta.insert_added_file_topology(next_path.clone(), target.summary_id);
                    let kind = if route.path_attribute.is_some() {
                        "path_attribute"
                    } else {
                        "mod_declaration"
                    };
                    let next_mod_dir = module_file_dir(kind, &next_path);
                    let next_path_dir = Some(parent_dir(&next_path).to_owned());
                    let is_cutoff = target.depth >= MAX_OVERLAY_TARGET_WALK_DEPTH
                        || added_walk_steps >= MAX_OVERLAY_TARGET_WALK_STEPS;
                    let is_cycle = target
                        .ancestors
                        .iter()
                        .any(|ancestor| ancestor == &next_path);
                    if is_cutoff {
                        delta.global_invalidated = true;
                        delta
                            .broadly_invalidated_topologies
                            .insert(target.summary_id);
                        delta.invalidated_crate_keys.insert(target.crate_key);
                    } else if is_cycle {
                        delta
                            .broadly_invalidated_topologies
                            .insert(target.summary_id);
                        delta.invalidated_crate_keys.insert(target.crate_key);
                    } else if added_target_seen.insert((
                        target.summary_id,
                        child_mod.clone(),
                        next_path.clone(),
                        next_mod_dir.clone(),
                        next_path_dir.clone(),
                    )) {
                        added_walk_steps += 1;
                        let mut next_ancestors = target.ancestors.clone();
                        next_ancestors.push(next_path.clone());
                        added_target_queue.push_back(TransitiveTarget {
                            summary_id: target.summary_id,
                            crate_key: target.crate_key,
                            cfg_atoms: target.cfg_atoms.clone(),
                            module_path: child_mod.clone(),
                            rel_path: next_path.clone(),
                            module_dir: next_mod_dir,
                            path_dir: next_path_dir,
                            depth: target.depth + 1,
                            ancestors: next_ancestors,
                        });
                    }
                }
            } else {
                delta.global_invalidated = true;
                delta
                    .broadly_invalidated_topologies
                    .insert(target.summary_id);
                delta.invalidated_crate_keys.insert(target.crate_key);
            }
        }
        let dir = parent_dir(&target.rel_path);
        for inc in &surface.include_edges {
            if combined_activation(
                &target.cfg_atoms,
                &inc.enclosing_cfgs,
                Some(&inc.own_cfg),
                false,
            ) == RustSelectedActivation::Inactive
            {
                continue;
            }
            let host_mod = append_module_chain(&target.module_path, &inc.parent_chain);
            delta
                .invalidated_containers
                .insert((target.summary_id, host_mod.clone()));
            if let Some(next_path) = join_relative(dir, &inc.relative_path) {
                delta.invalidated_files.insert(next_path.clone());
                delta.insert_added_file_topology(next_path.clone(), target.summary_id);
                let (scope_mod_dir, scope_path_dir) = include_dirs(&next_path);
                let is_cutoff = target.depth >= MAX_OVERLAY_TARGET_WALK_DEPTH
                    || added_walk_steps >= MAX_OVERLAY_TARGET_WALK_STEPS;
                let is_cycle = target
                    .ancestors
                    .iter()
                    .any(|ancestor| ancestor == &next_path);
                if is_cutoff {
                    delta.global_invalidated = true;
                    delta
                        .broadly_invalidated_topologies
                        .insert(target.summary_id);
                    delta.invalidated_crate_keys.insert(target.crate_key);
                } else if is_cycle {
                    delta
                        .broadly_invalidated_topologies
                        .insert(target.summary_id);
                    delta.invalidated_crate_keys.insert(target.crate_key);
                } else if added_target_seen.insert((
                    target.summary_id,
                    host_mod.clone(),
                    next_path.clone(),
                    scope_mod_dir.clone(),
                    scope_path_dir.clone(),
                )) {
                    added_walk_steps += 1;
                    let mut next_ancestors = target.ancestors.clone();
                    next_ancestors.push(next_path.clone());
                    added_target_queue.push_back(TransitiveTarget {
                        summary_id: target.summary_id,
                        crate_key: target.crate_key,
                        cfg_atoms: target.cfg_atoms.clone(),
                        module_path: host_mod,
                        rel_path: next_path,
                        module_dir: scope_mod_dir,
                        path_dir: scope_path_dir,
                        depth: target.depth + 1,
                        ancestors: next_ancestors,
                    });
                }
            } else {
                delta.global_invalidated = true;
                delta
                    .broadly_invalidated_topologies
                    .insert(target.summary_id);
                delta.invalidated_crate_keys.insert(target.crate_key);
            }
        }
    }

    if delta.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Arc::new(delta)))
    }
}

fn unchanged_cohost_keeps_include(
    conn: &Connection,
    summary_id: i64,
    host_mod: &str,
    target_path: &str,
    atoms: &BTreeSet<String>,
    changed_paths: &HashSet<String>,
    surface_cache: &mut HashMap<i64, RustOverlayRouteSurface>,
) -> Result<bool> {
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT source.rel_path, source.blob_id, source.container_path
         FROM temp.selected_rust_placement_sources AS source
         WHERE source.summary_id = ?1
           AND source.container_path = ?2
           AND source.rel_path <> ?3",
    )?;
    let rows = stmt
        .query_map(params![summary_id, host_mod, target_path], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for (co_path, co_blob_id, _) in rows {
        if changed_paths.contains(&co_path) {
            continue;
        }
        // Recover this co-host's root placement container(s) so inline chains
        // resolve relative to the file root.
        let root_containers: Vec<String> = conn
            .prepare_cached(
                "SELECT DISTINCT container_path
                 FROM temp.selected_rust_placement_sources
                 WHERE summary_id = ?1 AND rel_path = ?2 AND scope_ordinal = 0",
            )?
            .query_map(params![summary_id, &co_path], |row| row.get(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let surface = if let Some(cached) = surface_cache.get(&co_blob_id) {
            cached.clone()
        } else {
            let loaded = surface_from_persisted_blob(conn, co_blob_id)?;
            surface_cache.insert(co_blob_id, loaded.clone());
            loaded
        };
        let co_dir = parent_dir(&co_path);
        for co_root in &root_containers {
            if surface.include_edges.iter().any(|inc| {
                append_module_chain(co_root, &inc.parent_chain) == host_mod
                    && join_relative(co_dir, &inc.relative_path).as_deref() == Some(target_path)
                    && combined_activation(atoms, &inc.enclosing_cfgs, Some(&inc.own_cfg), false)
                        == RustSelectedActivation::Active
            }) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod persisted_macro_use_scope_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: an unknown persisted extern-crate macro_use scope was read as macro_use of everything"
    )]
    fn corrupt_macro_use_scope_fails_closed_while_the_check_constraint_exists() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch(
            "INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(1,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1);
             INSERT INTO source_imports(blob_id, import_id, statement, is_wildcard, is_global, is_macro_use, identifier, path_kind, declaration_occurrence_id, declaration_start_byte, declaration_end_byte)
               VALUES(1, 0, 'extern crate dep;', 0, 0, 0, 'dep', 'extern_crate', 0, 0, 1);
             INSERT INTO source_rust_import_contexts(declaration_start_byte, declaration_end_byte, blob_id, declaration_occurrence_id, owner_module, visibility, cfg_condition, macro_use_scope)
               VALUES(0, 1, 1, 0, '', 'private', 'always', 2);
             INSERT INTO rust_import_targets(blob_id, lang, ordinal, source_import_id, source_context_occurrence_id, module_path, bound_name, imported_name, is_glob, visibility, owner_module, owner_start, owner_end, local_start, local_end, cfg_condition, is_extern_crate, is_macro_use, leading_absolute, declaration_occurrence_id, target_occurrence_id, alias_occurrence_id)
               VALUES(1, 'rust', 0, 0, 0, '', 'dep', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);",
        )
        .unwrap();
        surface_from_persisted_blob(&conn, 1).expect("an in-vocabulary scope reads");
        // The CHECK still refuses an unknown scope; the corrupt row needs the pragma.
        assert!(
            conn.execute(
                "UPDATE source_rust_import_contexts SET macro_use_scope=99",
                []
            )
            .is_err()
        );
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
        conn.execute(
            "UPDATE source_rust_import_contexts SET macro_use_scope=99",
            [],
        )
        .unwrap();
        conn.execute_batch("UPDATE source_imports SET is_macro_use=1; UPDATE rust_import_targets SET is_extern_crate=1, is_macro_use=1")
            .unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints=OFF")
            .unwrap();
        let error = surface_from_persisted_blob(&conn, 1)
            .expect_err("an unknown scope must not read as macro_use of everything");
        assert!(error.is_corrupt(), "{error:?}");
        assert!(error.to_string().contains("99"), "{error}");
    }
}
