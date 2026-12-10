//! What a Rust unit's output digest says about the child rows that other units read
//! (#11173 D4).
//!
//! A derivation that reads another unit's rows records that unit with its output
//! digest, and reuses its own summary only while that digest is unchanged. The shared
//! output digest covers the exports a dependent can see by identity, but a Rust
//! consumer also reads module paths, re-export endpoints, effective bindings, trait
//! endpoints and routes of units it is not a direct dependent of. Those are hashed
//! here, so that a change of a name-level column of a consumed unit derives its
//! consumers again.
//!
//! Soundness rule: every column a foreign reader reads of another unit's rows is in
//! [`COLUMNS`] as `Hashed`, or as `Dense` with the reason it may be left out, and no
//! dense coordinate is hashed. A dense coordinate (a member, scope, import, route or
//! site number) moves when a file is edited without any name changing, so hashing one
//! would derive consumers again for a body edit. The structural test at the end of
//! this file checks every column of the summary child tables has a classification,
//! so adding a column forces an explicit decision.

/// How a column of a Rust child table is treated by [`digest`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Coverage {
    /// Name-level: in the supplement digest.
    Hashed,
    /// Must close before M5 moves this read.
    Pending(&'static str),
    /// A dense coordinate, left out. The reason says why no foreign reader's result
    /// can depend on it, or what else covers it.
    Dense(&'static str),
    /// The summary id, or a spelling of a hashed column.
    Key(&'static str),
}

#[cfg(test)]
pub(super) const EXPORTS: &str = "rust_resolution_unit_summary_exports_surface";
#[cfg(test)]
pub(super) const BINDINGS: &str = "rust_resolution_unit_summary_effective_bindings";
#[cfg(test)]
pub(super) const TRAIT_ENDPOINTS: &str = "rust_resolution_unit_summary_trait_endpoints_surface";
#[cfg(test)]
pub(super) const ROUTES: &str = "rust_resolution_unit_summary_reexport_routes";
#[cfg(test)]
pub(super) const CONTAINERS: &str = "rust_resolution_unit_summary_container_attributes";

/// Every column of the Rust child tables that a foreign reader can reach, and how the
/// output digest treats it.
#[cfg(test)]
pub(super) const COLUMNS: &[(&str, &str, Coverage)] = {
    use Coverage::{Dense, Hashed, Key, Pending};
    const SUMMARY: Coverage = Key("the summary's own id: a join key");
    &[
        (
            "resolution_unit_summary_members",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "resolution_unit_summary_members",
            "member_ordinal",
            Key("summary-local member join key; rel_path is hashed"),
        ),
        (
            "resolution_unit_summary_members",
            "blob_id",
            Pending("#11173 M5 placement gate"),
        ),
        ("resolution_unit_summary_members", "rel_path", Hashed),
        (
            "resolution_unit_summary_members",
            "source_role",
            Pending("#11173 M5 placement gate"),
        ),
        (
            "resolution_unit_summary_placements",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "resolution_unit_summary_placements",
            "container_path",
            Pending("#11173 M5 placement gate"),
        ),
        (
            "resolution_unit_summary_placements",
            "member_ordinal",
            Pending("#11173 M5 placement gate"),
        ),
        (
            "resolution_unit_summary_placements",
            "scope_surface_ordinal",
            Pending("#11173 M5 placement gate"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "alternative_handle",
            Dense(
                "summary-local alternative counter; duplicate name-level rows retain multiplicity",
            ),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "owner_handle",
            Key("summary-local join handle; resolved to module names before hashing"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_unit_key",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_container_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "origin",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_form",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_member_ordinal",
            Key("member join coordinate; resolved member rel_path is hashed"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_site",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_declaration_id",
            Pending("#11173 M5 placement gate: generated target FQN through source facts"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_kind",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_origin",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "visibility",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "restricted_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_form",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_member_ordinal",
            Key("member join coordinate; resolved member rel_path is hashed"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_native_scope",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_unit_key",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_kind",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "provider_origin",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "glob_visibility",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "glob_restricted_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "owner_handle",
            Key("summary-local join handle; resolved to module names before hashing"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "reason",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "boundary",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_unit_key",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_kind",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_reason",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_occurrences",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "inventory_decision_count",
            Pending("#14160: checked in the selected inventory receipt, outside foreign capture"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "blocker_ordinal",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_form",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_member_ordinal",
            Key("member join coordinate; resolved member rel_path is hashed"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_declaration_id",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_invocation_occurrence_id",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_import_ordinal",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_owner_handle",
            Key("summary-local join handle; resolved to module names before hashing"),
        ),
        (
            "rust_resolution_unit_summary_binding_names",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_binding_names",
            "owner_handle",
            Key("summary-local join handle; resolved to module names before hashing"),
        ),
        (
            "rust_resolution_unit_summary_binding_names",
            "namespace",
            Hashed,
        ),
        // #11905: Hashed for names with an alternative or name-specific blocker.
        // Demanded-only rows are excluded: the foreign EXPLICIT_NAMES_SQL arm
        // requires a declaration/named_import alternative. Published exact and
        // inventory readers are query-time reads, not dependent derivations;
        // publication/mirroring keeps all certificates for those reads.
        ("rust_resolution_unit_summary_binding_names", "name", Hashed),
        (
            "rust_resolution_unit_summary_binding_names",
            "complete",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "owner_handle",
            Key("summary-local join handle; resolved to module names before hashing"),
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "kind",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "member_ordinal",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "native_scope",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "parent_owner_handle",
            Key("summary-local join handle; resolved to module names before hashing"),
        ),
        (
            "rust_resolution_unit_summary_binding_owners",
            "closed",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_walk_state",
            "summary_id",
            Key("input-state admission join; absence makes the selected publication unavailable"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "target_kind",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "crate_name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "edition",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "prelude",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "cfg_atoms",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "inventory_complete",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "development_capable",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "extern_prelude_open",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "broad_partial_scope",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "workspace_root_dir",
            Pending("#11173 M5 context gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "export_surface_digest",
            Pending(
                "#11173 M5 context gate: a publication witness of the export surface, which the output digest already covers by identity; no foreign reader reads it yet",
            ),
        ),
        (
            "rust_resolution_unit_summary_path_probes",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_path_probes",
            "probe_key",
            Pending(
                "#11173 M5 context gate: a folded path spelling, hashed when a foreign reader moves onto it",
            ),
        ),
        (
            "rust_resolution_unit_summary_gaps",
            "summary_id",
            Key("publication join key"),
        ),
        ("rust_resolution_unit_summary_gaps", "gap_kind", Hashed),
        ("rust_resolution_unit_summary_gaps", "subject", Hashed),
        (
            "rust_resolution_unit_summary_gaps",
            "detail",
            Dense(
                "own dense leaves (member_blob, invocation_occurrence, binder_scope, import_ordinal, impl_site, binding blob and site) are positions in this unit's files and are not hashed; the name-level leaves are, and the reference rows hash each inventory key with its occurrences. A foreign unit's evidence carries no such leaf (the census guard scans every gap document), and the owner's anchors are read through the RustMacroInvocations question, which records its own digest",
            ),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "gap_kind",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "subject",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "evidence_ordinal",
            Dense("row-local position in the gap detail's evidence array"),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "ref_role",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "ref_ordinal",
            Dense("row-local position in the evidence's target array"),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "ref_form",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "member_ordinal",
            Dense("this unit's member; anchors are read through the RustMacroInvocations question"),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "coordinate_kind",
            Dense("selects which coordinate the row holds; a local row's own position"),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "coordinate",
            Dense(
                "this unit's invocation occurrence or declaration site, a position that moves without a name changing",
            ),
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "unit_key",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "kind",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "origin",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "macro_name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "reason",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "replay_covered",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "decided",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_gap_references",
            "occurrences",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "name_occurrences",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "member_ordinal",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "invocation_occurrence_id",
            Dense("source coordinate; name-level endpoint and member path cover foreign reads"),
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "declaration_id",
            Pending("#11173 M5 placement gate: generated target FQN through source facts"),
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "namespace",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "name",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "visibility",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "restricted_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "module_item",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "summary_id",
            Key("publication join key"),
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "target_unit_key",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "dependency_ordinal",
            Pending("#11173 M5 nonpublic glob gate"),
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "target_module_path",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "visibility",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_glob_reexport_routes",
            "restricted_module_path",
            Pending("#11173 M5 nonpublic glob gate"),
        ),
        (
            "rust_resolution_unit_summary_contexts",
            "broad_complete",
            Pending("#11173 M5 context gate"),
        ),
        (
            "resolution_unit_summary_members",
            "member_surface_fingerprint",
            Pending("#11173 M5 placement gate"),
        ),
        (
            "resolution_unit_summary_members",
            "member_no_facts_oid",
            Pending("#11173 M5 placement gate"),
        ),
        (EXPORTS, "summary_id", SUMMARY),
        (EXPORTS, "module_path", Hashed),
        (EXPORTS, "declaration_kind", Hashed),
        (EXPORTS, "occurrences", Hashed),
        (EXPORTS, "namespace", Hashed),
        (EXPORTS, "name", Hashed),
        // The identity digest, not the store-local row id.
        (EXPORTS, "identity_id", Hashed),
        (EXPORTS, "visibility", Hashed),
        (EXPORTS, "restricted_module_path", Hashed),
        (EXPORTS, "origin", Hashed),
        (
            "rust_resolution_unit_summary_generated_names",
            "exact_fqn",
            Hashed,
        ),
        (
            "rust_resolution_unit_summary_generated_names",
            "fqn_ambiguous",
            Hashed,
        ),
        (
            EXPORTS,
            "declaration_member_ordinal",
            Dense(
                "own declaration locator for point readers; foreign derivations consume symbolic targets and occurrences",
            ),
        ),
        (
            EXPORTS,
            "declaration_site_surface_ordinal",
            Dense(
                "own declaration site for point readers; foreign derivations consume symbolic targets and occurrences",
            ),
        ),
        (
            EXPORTS,
            "alias_dependency_ordinal",
            Dense("a dependency number; the shared digest hashes the dependency key instead"),
        ),
        (EXPORTS, "target_unit_key", Hashed),
        (EXPORTS, "alias_identity_id", Hashed),
        (EXPORTS, "target_module_path", Hashed),
        (EXPORTS, "target_name", Hashed),
        (
            EXPORTS,
            "surface",
            Key(
                "the projection of the row: every row is `test` today, so it carries no information; #12409 must hash it when it adds a surface (the digest matches Surface exhaustively)",
            ),
        ),
        (BINDINGS, "summary_id", SUMMARY),
        (
            BINDINGS,
            "member_ordinal",
            Dense("a member number; a consumer assigns its own"),
        ),
        (BINDINGS, "module_path", Hashed),
        (
            BINDINGS,
            "binder_scope",
            Dense("a scope number; a consumer assigns its own"),
        ),
        (BINDINGS, "name", Hashed),
        (BINDINGS, "namespace", Hashed),
        (BINDINGS, "visibility_kind", Hashed),
        (BINDINGS, "visibility_crate_root", Hashed),
        (BINDINGS, "visibility_module_path", Hashed),
        (BINDINGS, "target_unit_key", Hashed),
        (BINDINGS, "target_identity_id", Hashed),
        (BINDINGS, "target_module_path", Hashed),
        (BINDINGS, "target_name", Hashed),
        (
            BINDINGS,
            "route_provenance_ordinal",
            Dense("an insertion counter of the unit's own rows; a consumer numbers its own"),
        ),
        (
            BINDINGS,
            "source_import_id",
            Dense("an import number of the unit's own file; not read of a foreign row"),
        ),
        (
            BINDINGS,
            "source_import_ordinal",
            Dense("an import number of the unit's own file; not read of a foreign row"),
        ),
        (TRAIT_ENDPOINTS, "summary_id", SUMMARY),
        (
            TRAIT_ENDPOINTS,
            "member_ordinal",
            Dense("a member number; used only to pair the two ends of one impl"),
        ),
        (TRAIT_ENDPOINTS, "owner_module_path", Hashed),
        (
            TRAIT_ENDPOINTS,
            "relation_surface_ordinal",
            Dense("a per-file relation number; used only to pair the two ends of one impl"),
        ),
        (TRAIT_ENDPOINTS, "endpoint_role", Hashed),
        (TRAIT_ENDPOINTS, "endpoint_state", Hashed),
        (
            TRAIT_ENDPOINTS,
            "impl_site_surface_ordinal",
            Dense("a site number of the impl's own file"),
        ),
        (
            TRAIT_ENDPOINTS,
            "impl_declaration_surface_ordinal",
            Dense("a declaration number of the impl's own file"),
        ),
        (TRAIT_ENDPOINTS, "target_unit_key", Hashed),
        (TRAIT_ENDPOINTS, "target_module_path", Hashed),
        (TRAIT_ENDPOINTS, "target_identity_id", Hashed),
        (
            TRAIT_ENDPOINTS,
            "local_target_member_ordinal",
            Dense("a member number of the unit's own target"),
        ),
        (
            TRAIT_ENDPOINTS,
            "dependency_ordinal",
            Dense("a dependency number; target_unit_key names the unit"),
        ),
        (TRAIT_ENDPOINTS, "unresolved_spelling", Hashed),
        (TRAIT_ENDPOINTS, "unresolved_reason", Hashed),
        (ROUTES, "summary_id", SUMMARY),
        (ROUTES, "module_path", Hashed),
        (ROUTES, "bound_name", Hashed),
        (ROUTES, "target_unit_key", Hashed),
        (
            ROUTES,
            "dependency_ordinal",
            Dense("a dependency number; target_unit_key names the unit"),
        ),
        (ROUTES, "target_module_path", Hashed),
        (ROUTES, "target_name", Hashed),
        (ROUTES, "visibility", Hashed),
        (ROUTES, "restricted_module_path", Hashed),
        (CONTAINERS, "summary_id", SUMMARY),
        (
            CONTAINERS,
            "container_path",
            Key("the same value as module_path, spelled '' for the crate root"),
        ),
        (CONTAINERS, "module_path", Hashed),
        (CONTAINERS, "kind", Hashed),
    ]
};

#[cfg(test)]
pub(super) use super::structural_output::digest;

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use rusqlite::Connection;
    use std::collections::BTreeSet;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13317: an equal interface skipped a capture projection it did not certify"
    )]
    fn interface_skip_is_limited_to_fully_certified_capture_families() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            InterfaceCoverage, Reader,
        };
        let covered = Reader::ALL
            .iter()
            .copied()
            .filter(|reader| reader.interface_coverage() == InterfaceCoverage::Complete)
            .map(|reader| reader.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            covered,
            BTreeSet::from([
                "rust_binding_ambiguity",
                "rust_binding_foreign_open",
                "rust_crate_public_surface_inventories",
                "rust_crate_public_surface_bindings"
            ])
        );
        // No real source counterexample was found by duplicating an identical
        // reexport: the publisher canonicalizes it. These families still keep
        // their independent defense for the non-interface-certified aspects.
        for reader in [
            Reader::ForeignConflict,
            Reader::Uncertain,
            Reader::GapNames,
            Reader::Pending,
            Reader::ImplDeclarationGroups,
        ] {
            assert_eq!(
                reader.interface_coverage(),
                InterfaceCoverage::Independent,
                "{reader:?}"
            );
        }
    }

    // Dense source coordinates require a statement-specific proof before a
    // foreign reader may use them. Existing captures consume symbolic values.
    fn classified_reader(_reader: &str, table: &str, column: &str) -> Option<Coverage> {
        match (table, column) {
            (EXPORTS, "declaration_member_ordinal" | "declaration_site_surface_ordinal")
            | ("resolution_unit_summary_members", "blob_id") => None,
            _ => classified(table, column),
        }
    }

    fn classified(table: &str, column: &str) -> Option<Coverage> {
        COLUMNS
            .iter()
            .find(|(t, c, _)| *t == table && *c == column)
            .map(|(_, _, coverage)| *coverage)
    }

    #[test]
    fn rust_unit_summaries_m5_only_one_export_field_or_inventory_subject_moves_output() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries
            (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
             derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path)
            VALUES(1,'',NULL);
            INSERT INTO rust_resolution_unit_summary_container_attributes
            (summary_id,container_path,kind) VALUES(1,'','module');
            INSERT INTO resolution_unit_summary_dependencies
            VALUES(1,0,zeroblob(32),zeroblob(32),'workspace',NULL);
            INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));
            INSERT INTO rust_resolution_unit_summary_exports_surface
            (summary_id,module_path,namespace,name,identity_id,visibility,origin,
             alias_dependency_ordinal,target_unit_key,alias_identity_id,target_module_path,target_name)
            VALUES(1,'crate','macro','m',1,'public','reexport',0,zeroblob(32),1,'crate','m');
            INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
            VALUES(1,'open_export_inventory','crate',jsonb('{}'));",
        )
        .unwrap();
        let before = digest(&conn, 1).unwrap();
        for (change, restore, reason) in [
            (
                "UPDATE rust_resolution_unit_summary_exports_surface SET visibility='private'",
                "UPDATE rust_resolution_unit_summary_exports_surface SET visibility='public'",
                "a public export became private",
            ),
            (
                "UPDATE rust_resolution_unit_summary_exports_surface SET target_module_path='crate::a'",
                "UPDATE rust_resolution_unit_summary_exports_surface SET target_module_path='crate'",
                "only the re-export endpoint module changed",
            ),
            (
                "UPDATE rust_resolution_unit_summary_exports_surface SET target_name='n'",
                "UPDATE rust_resolution_unit_summary_exports_surface SET target_name='m'",
                "only the re-export endpoint name changed",
            ),
            (
                "UPDATE rust_resolution_unit_summary_gaps SET subject='crate::a'",
                "UPDATE rust_resolution_unit_summary_gaps SET subject='crate'",
                "only the open inventory subject changed",
            ),
            (
                "DELETE FROM rust_resolution_unit_summary_gaps",
                "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail) VALUES(1,'open_export_inventory','crate',jsonb('{}'))",
                "the open inventory disappeared",
            ),
        ] {
            conn.execute(change, []).unwrap();
            assert_ne!(before, digest(&conn, 1).unwrap(), "{reason}");
            conn.execute(restore, []).unwrap();
            assert_eq!(
                before,
                digest(&conn, 1).unwrap(),
                "restored after: {reason}"
            );
        }
    }

    #[test]
    fn rust_unit_summaries_m5_only_container_path_or_kind_moves_output() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries
            (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
             derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path)
            VALUES(1,'',NULL),(1,'a','');
            INSERT INTO rust_resolution_unit_summary_container_attributes
            (summary_id,container_path,kind) VALUES(1,'','module'),(1,'a','module');",
        )
        .unwrap();
        let before = digest(&conn, 1).unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_unit_summary_containers(summary_id,container_path,parent_container_path) VALUES(1,'b','');
             INSERT INTO rust_resolution_unit_summary_container_attributes
             (summary_id,container_path,kind) VALUES(1,'b','module');",
        )
        .unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "a container path appeared"
        );
        conn.execute_batch(
            "DELETE FROM rust_resolution_unit_summary_container_attributes WHERE container_path='b';
             DELETE FROM resolution_unit_summary_containers WHERE container_path='b';",
        )
        .unwrap();
        assert_eq!(
            before,
            digest(&conn, 1).unwrap(),
            "the container path disappeared again"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_container_attributes SET kind='enum' WHERE container_path='a'",
            [],
        )
        .unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "only the container kind changed"
        );
    }

    #[test]
    fn rust_unit_summaries_m5_only_crate_name_or_public_glob_moves_output() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries
            (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
             derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO rust_resolution_unit_summary_contexts
            (summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,
             inventory_complete,development_capable)
            VALUES(1,'lib','dependency','2021','std',jsonb('[]'),1,1);
            INSERT INTO resolution_unit_summary_containers(summary_id,container_path)
            VALUES(1,'');
            INSERT INTO rust_resolution_unit_summary_container_attributes
            (summary_id,container_path,kind) VALUES(1,'','module');
            INSERT INTO rust_resolution_unit_summary_glob_reexport_routes
            (summary_id,module_path,target_unit_key,target_module_path,visibility)
            VALUES(1,'crate',zeroblob(32),'crate::a','public');",
        )
        .unwrap();
        let before = digest(&conn, 1).unwrap();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET crate_name='renamed'",
            [],
        )
        .unwrap();
        assert_ne!(before, digest(&conn, 1).unwrap(), "only crate_name changed");
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET crate_name='dependency'",
            [],
        )
        .unwrap();
        assert_eq!(before, digest(&conn, 1).unwrap());
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET development_capable=0",
            [],
        )
        .unwrap();
        assert_eq!(before, digest(&conn, 1).unwrap(), "unrelated context field");
        conn.execute("UPDATE rust_resolution_unit_summary_glob_reexport_routes SET target_module_path='crate::b'", []).unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "only public glob endpoint changed"
        );
        conn.execute("UPDATE rust_resolution_unit_summary_glob_reexport_routes SET target_module_path='crate::a', visibility='private'", []).unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "only public membership changed"
        );
    }

    // These tests isolate digest inputs, including fields whose valid producer forms
    // move together. Disable relational/check constraints only for these mutations;
    // publication and the topology/summary differential test valid producer shapes.
    pub(in super::super) fn authority_fixture(conn: &Connection) {
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;
          INSERT INTO resolution_unit_summaries
          (summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
          VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
          INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role)
          VALUES(1,0,'src/a.rs','source'),(1,1,'src/a.rs','source');
          INSERT INTO rust_resolution_unit_summary_binding_owners
          (summary_id,owner_handle,module_path,kind,closed) VALUES(1,0,'crate','module',1);
          INSERT INTO rust_resolution_unit_summary_binding_names
          VALUES(1,0,'type','Item',1);
          INSERT INTO rust_resolution_unit_summary_binding_alternatives
          (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
           target_module_path,target_name,origin,target_form,target_member_ordinal,
           visibility,provider_form,provider_member_ordinal)
          VALUES(1,0,0,'type','Item',zeroblob(32),'crate','Item','declaration','local_site',0,'private','none',0);
          INSERT INTO rust_resolution_unit_summary_binding_blockers
          (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
           evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_declaration_id)
          VALUES(1,0,'type','Item','OpenBoundary','crate',zeroblob(32),'crate','declaration',0,'local',0,1);
          INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
          VALUES(1,'crate',0,1,1,'type','Generated','private',NULL,0);") .unwrap();
    }

    fn check_mutations(table: &str, changes: &[(&str, bool)]) {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        let before = digest(&conn, 1).unwrap();
        for (assignment, moves) in changes {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(&format!("UPDATE {table} SET {assignment}"))
                .unwrap();
            assert_eq!(
                before != digest(&conn, 1).unwrap(),
                *moves,
                "{table}: {assignment}"
            );
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
    }

    #[test]
    fn rust_unit_summaries_m5_only_owner_or_name_field_moves_output() {
        check_mutations(
            "rust_resolution_unit_summary_binding_owners",
            &[
                ("closed=0", true),
                ("kind='local'", true),
                ("module_path='crate::other'", true),
                ("native_scope=10", false),
                ("member_ordinal=1", false),
            ],
        );
        check_mutations(
            "rust_resolution_unit_summary_binding_names",
            &[("complete=0", true)],
        );
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        let before = digest(&conn, 1).unwrap();
        conn.execute_batch(
            "UPDATE rust_resolution_unit_summary_binding_owners SET owner_handle=10;
          UPDATE rust_resolution_unit_summary_binding_names SET owner_handle=10;
          UPDATE rust_resolution_unit_summary_binding_alternatives SET owner_handle=10;
          UPDATE rust_resolution_unit_summary_binding_blockers SET owner_handle=10;",
        )
        .unwrap();
        assert_eq!(
            before,
            digest(&conn, 1).unwrap(),
            "consistent owner handle renumbering"
        );
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_binding_owners
          (summary_id,owner_handle,module_path,kind,closed) VALUES(1,20,'crate::parent','module',1);
          UPDATE rust_resolution_unit_summary_binding_owners SET parent_owner_handle=20 WHERE owner_handle=10;").unwrap();
        let before = digest(&conn, 1).unwrap();
        conn.execute_batch("UPDATE rust_resolution_unit_summary_binding_owners SET parent_owner_handle=NULL WHERE owner_handle=10").unwrap();
        assert_ne!(before, digest(&conn, 1).unwrap(), "parent module name");
    }

    #[test]
    fn rust_unit_summaries_m5_only_alternative_field_moves_output() {
        check_mutations(
            "rust_resolution_unit_summary_binding_alternatives",
            &[
                ("namespace='value'", true),
                ("name='Other'", true),
                ("target_unit_key=randomblob(32)", true),
                ("target_module_path='crate::other'", true),
                ("target_name='Other'", true),
                ("target_container_path='crate::Item'", true),
                ("origin='glob'", true),
                ("target_form='local_generated'", true),
                ("target_kind='generated'", true),
                ("target_namespace='value'", true),
                ("target_origin='declaration'", true),
                ("visibility='crate'", true),
                ("restricted_module_path='crate::other'", true),
                ("provider_form='module'", true),
                ("provider_unit_key=randomblob(32)", true),
                ("provider_module_path='crate'", true),
                ("provider_kind='module'", true),
                ("provider_namespace='type'", true),
                ("provider_name='Other'", true),
                ("provider_origin='declaration'", true),
                ("glob_visibility='public'", true),
                ("glob_restricted_module_path='crate'", true),
                ("alternative_handle=10", false),
                ("target_site=10", false),
                ("target_declaration_id=10", false),
                ("target_member_ordinal=1", false),
                ("provider_member_ordinal=1", false),
                ("provider_native_scope=10", false),
            ],
        );
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        let before = digest(&conn, 1).unwrap();
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_binding_alternatives
          (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
           target_module_path,target_name,origin,target_form,target_member_ordinal,
           visibility,provider_form,provider_member_ordinal)
          SELECT summary_id,1,owner_handle,namespace,name,target_unit_key,target_module_path,
           target_name,origin,target_form,target_member_ordinal,visibility,provider_form,provider_member_ordinal
          FROM rust_resolution_unit_summary_binding_alternatives").unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "duplicate alternative retains multiplicity"
        );
        let before = digest(&conn, 1).unwrap();
        conn.execute_batch("UPDATE resolution_unit_summary_members SET rel_path='src/b.rs'")
            .unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "target/provider member path"
        );
    }

    #[test]
    fn rust_unit_summaries_m5_only_blocker_field_moves_output() {
        check_mutations(
            "rust_resolution_unit_summary_binding_blockers",
            &[
                ("reason='Ambiguous'", true),
                ("boundary='other'", true),
                ("namespace='value'", true),
                ("name='Other'", true),
                ("evidence_unit_key=randomblob(32)", true),
                ("evidence_module_path='crate::other'", true),
                ("evidence_kind='import'", true),
                ("evidence_form='foreign'", true),
                ("blocker_ordinal=10", false),
                ("evidence_member_ordinal=1", false),
                ("evidence_declaration_id=10", false),
                ("evidence_invocation_occurrence_id=10", false),
                ("evidence_import_ordinal=10", false),
                ("evidence_owner_handle=10", false),
            ],
        );
    }

    #[test]
    fn rust_unit_summaries_m5_only_blocker_evidence_path_moves_output() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        conn.execute_batch("DELETE FROM rust_resolution_unit_summary_binding_alternatives")
            .unwrap();
        let before = digest(&conn, 1).unwrap();
        conn.execute_batch("UPDATE resolution_unit_summary_members SET rel_path='src/evidence.rs' WHERE member_ordinal=0").unwrap();
        assert_ne!(
            before,
            digest(&conn, 1).unwrap(),
            "only blocker evidence path changed"
        );
    }

    #[test]
    fn rust_unit_summaries_m5_generated_name_certainty_ignores_placement_multiplicity() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        conn.execute_batch(
            "CREATE TEMP TABLE generated_candidates AS
            SELECT * FROM rust_resolution_unit_summary_generated_names WHERE 0;
            DELETE FROM rust_resolution_unit_summary_generated_names;",
        )
        .unwrap();
        for (name, first, second, expected, ambiguous) in [
            (
                "same",
                Some("crate::One"),
                Some("crate::One"),
                Some("crate::One"),
                0,
            ),
            ("different", Some("crate::One"), Some("crate::Two"), None, 1),
            ("mixed", Some("crate::One"), None, None, 0),
            ("unknown", None, None, None, 0),
        ] {
            conn.execute("DELETE FROM generated_candidates", [])
                .unwrap();
            for (member, fqn) in [(0, first), (1, second)] {
                conn.execute("INSERT INTO generated_candidates VALUES(1,'crate',?1,1,1,'type',?2,'public',NULL,0,?3,0,1)",
                    rusqlite::params![member,name,fqn]).unwrap();
            }
            conn.execute_batch(&format!(
                "WITH candidates AS (SELECT * FROM generated_candidates) {}",
                super::super::GENERATED_NAMES_CERTAINTY_INSERT_SQL
            ))
            .unwrap();
            let rows: Vec<(Option<String>,i64)> = conn.prepare("SELECT exact_fqn,fqn_ambiguous FROM rust_resolution_unit_summary_generated_names WHERE name=?1 ORDER BY member_ordinal")
                .unwrap().query_map([name], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert_eq!(
                rows,
                vec![(expected.map(str::to_owned), ambiguous); 2],
                "{name}"
            );
        }
    }

    #[test]
    fn rust_unit_summaries_m5_declaration_kind_moves_output() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO resolution_identities(id,identity_digest)
            VALUES(1,zeroblob(32));
            INSERT INTO rust_resolution_unit_summary_exports_surface
            (summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_kind)
            VALUES(1,'crate','type','X',1,'public','declaration','struct');",
        )
        .unwrap();
        let before = digest(&conn, 1).unwrap();
        conn.execute(
            "UPDATE rust_resolution_unit_summary_exports_surface SET declaration_kind='enum'",
            [],
        )
        .unwrap();
        assert_ne!(before, digest(&conn, 1).unwrap());
    }

    #[test]
    fn rust_unit_summaries_m5_only_generated_name_field_moves_output() {
        check_mutations(
            "rust_resolution_unit_summary_generated_names",
            &[
                ("module_path='crate::other'", true),
                ("namespace='value'", true),
                ("name='Other'", true),
                ("visibility='crate'", true),
                ("restricted_module_path='crate'", true),
                ("module_item=1", true),
                ("exact_fqn='crate::Other'", true),
                ("fqn_ambiguous=1", true),
                ("member_ordinal=1", false),
                ("invocation_occurrence_id=10", false),
                ("declaration_id=10", false),
            ],
        );
    }

    /// Summary 1 holds one public generated name, `Gen`, held by two members of one blob, and
    /// the unit is selected with its publication, as a consumer's derivation sees a dependency.
    fn selected_generated_fixture(conn: &Connection) {
        authority_fixture(conn);
        conn.execute_batch(
            "UPDATE resolution_unit_summary_members SET blob_id=100;
             DELETE FROM rust_resolution_unit_summary_generated_names;
             INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
               VALUES(1,'crate',0,1,1,'type','Gen','public',NULL,0);
             ",
        )
        .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11187: public generated-name counts must exclude private names"
    )]
    fn generated_name_selector_count_excludes_private_declarations() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,module_item) VALUES(1,'crate',0,2,2,'type','Gen','crate',0)").unwrap();
        conn.execute(super::super::GENERATED_NAME_OCCURRENCES_SQL, [1])
            .unwrap();
        let public_count: i64 = conn.query_row("SELECT name_occurrences FROM rust_resolution_unit_summary_generated_names WHERE summary_id=1 AND visibility='public'", [], |row| row.get(0)).unwrap();
        assert_eq!(public_count, 1);
        let key = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Gen".into(),
        };
        let (capture, _) = capture_direct_raw(
            &conn,
            Reader::BindingMacro,
            &[key],
            &[([0; 32], 1)],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|raw| (raw.captures, raw.decoded_rows))
        .unwrap();
        assert_eq!(capture[0].rows.len(), 1);
        assert_eq!(capture[0].rows[0].canonical.last(), Some(&crate::analyzer::store::rust_crates::derivation::foreign_capture::CanonicalValue::SemanticInteger(1)));
    }

    /// #11187: readers consume the owner's published selector count, never its placements.
    #[test]
    fn rust_unit_summaries_m5_generated_name_capture_follows_each_column_it_reads() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw, key_digest,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        let name = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Gen".into(),
        };
        let module = LookupKey::Module {
            unit_key: [0; 32],
            module_path: "crate".into(),
        };
        let read = |conn: &Connection| {
            [&name, &module].map(|key| {
                let (captures, _) = capture_direct_raw(
                    conn,
                    Reader::BindingMacro,
                    std::slice::from_ref(key),
                    &[([0; 32], 1)],
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .map(|raw| (raw.captures, raw.decoded_rows))
                .unwrap();
                (
                    captures[0].rows.len(),
                    key_digest(Reader::BindingMacro, &captures[0]),
                )
            })
        };
        let before = read(&conn);
        assert_eq!(before.map(|(rows, _)| rows), [1, 1]);
        for (change, rows, moves) in [
            // The same declaration held by a second member (a file in two roles): no move.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',1,1,1,'type','Gen','public',NULL,0)",
                1,
                false,
            ),
            // Another declaration of the same name: the count moves.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',0,2,2,'type','Gen','public',NULL,0)",
                1,
                true,
            ),
            // The repeated role now holds a different blob: two declarations.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',1,1,1,'type','Gen','public',NULL,0);
                 UPDATE resolution_unit_summary_members SET blob_id=101 WHERE member_ordinal=1",
                1,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET visibility='crate'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET visibility='restricted',restricted_module_path='crate'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET name='Other'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET namespace='value'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET module_path='crate::m'",
                0,
                true,
            ),
            // module_item is hashed by the output digest but is not read by this reader.
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET module_item=1",
                1,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET invocation_occurrence_id=9",
                1,
                false,
            ),
        ] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(change).unwrap();
            conn.execute(super::super::GENERATED_NAME_OCCURRENCES_SQL, [1]).unwrap();
            let after = read(&conn);
            // The name key reads one row per declaration; a module key reads every public
            // name of the module, so its count is the same here (one name).
            assert_eq!(after[0].0, rows, "{change}");
            assert_eq!(after[0].1 != before[0].1, moves, "witness digest: {change}");
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
        // An unadmitted unit is a frontier demand, not an empty summary.
        let unselected = LookupKey::Name {
            unit_key: [7; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Gen".into(),
        };
        assert!(
            capture_direct_raw(
                &conn,
                Reader::BindingMacro,
                &[unselected],
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default()
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .is_err()
        );
        // A unit selected but not published is unavailable, never an empty answer.
        let unpublished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_direct_raw(
                &conn,
                Reader::BindingMacro,
                std::slice::from_ref(&name),
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
        }));
        assert!(
            matches!(unpublished, Err(_) | Ok(Err(_))),
            "an unpublished selected dependency must not read as absent"
        );
    }

    /// The diagnostic arm of the ambiguity capture asks whether a generated name exists, with
    /// no visibility or module_item filter (#11173 M5 lane 2). Membership changes it, including
    /// absent to present and a nonpublic name; the columns it does not read do not.
    #[test]
    fn rust_unit_summaries_m5_ambiguity_generated_name_arm_follows_membership_only() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw, key_digest,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        let key = |name: &str| LookupKey::DiagnosticMacro {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: name.into(),
        };
        let read = |conn: &Connection, name: &str| {
            let key = key(name);
            let (captures, _) = capture_direct_raw(
                conn,
                Reader::Ambiguity,
                std::slice::from_ref(&key),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .unwrap();
            (
                !captures[0].rows.is_empty(),
                key_digest(Reader::Ambiguity, &captures[0]),
            )
        };
        let before = read(&conn, "Gen");
        assert!(before.0, "a public generated name is a member");
        let absent = read(&conn, "Other");
        assert!(!absent.0);
        for (change, name, present, moves) in [
            // A nonpublic name is a member for the diagnostic, unlike for the binding reader.
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET visibility='private'",
                "Gen",
                true,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET visibility='restricted',restricted_module_path='crate'",
                "Gen",
                true,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET module_item=1",
                "Gen",
                true,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET invocation_occurrence_id=9,declaration_id=9",
                "Gen",
                true,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET member_ordinal=1",
                "Gen",
                true,
                false,
            ),
            // A second declaration of the name is still just membership.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',0,2,2,'type','Gen','public',NULL,0)",
                "Gen",
                true,
                false,
            ),
            // Absent to present, and present to absent.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',0,2,2,'type','Other','private',NULL,0)",
                "Other",
                true,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET name='Renamed'",
                "Gen",
                false,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET namespace='value'",
                "Gen",
                false,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET module_path='crate::m'",
                "Gen",
                false,
                true,
            ),
        ] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(change).unwrap();
            let after = read(&conn, name);
            let reference = if name == "Other" { &absent } else { &before };
            assert_eq!(after.0, present, "membership: {change}");
            assert_eq!(after.1 != reference.1, moves, "witness digest: {change}");
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
        // Missing pinned publications remain unavailable, never an absence.
        let unselected = LookupKey::DiagnosticMacro {
            unit_key: [7; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Gen".into(),
        };
        assert!(
            capture_direct_raw(
                &conn,
                Reader::Ambiguity,
                &[unselected],
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default()
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .is_err()
        );
        let unpublished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_direct_raw(
                &conn,
                Reader::Ambiguity,
                &[key("Gen")],
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
        }));
        assert!(
            matches!(unpublished, Err(_) | Ok(Err(_))),
            "an unpublished selected dependency must not read as absent"
        );
    }

    /// The rankless count (shared by the Unproven and Ambiguity readers) is the number of
    /// declaration alternatives of a name in a unit's module owner (#11173 M5 lane 2). It counts
    /// rows, never distinct targets, so a duplicate declaration with the same target is a second
    /// declaration; other origins, other names, local owners and other units are not counted.
    /// A selected unit with no published summary is unavailable, never a count of 0.
    #[test]
    fn rust_unit_summaries_m5_rankless_count_counts_declaration_alternatives_of_the_module_owner() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CanonicalValue, LookupKey, Reader, capture_direct_raw, key_digest,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        let key = |unit: u8, module: &str, name: &str| LookupKey::Rankless {
            unit_key: [unit; 32],
            module_path: module.into(),
            namespace: "type".into(),
            name: name.into(),
        };
        let count = |conn: &Connection, reader: Reader, key: &LookupKey| {
            let (captures, _) = capture_direct_raw(
                conn,
                reader,
                std::slice::from_ref(key),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .unwrap();
            assert_eq!(captures[0].rows.len(), 1, "a rankless key always answers");
            let CanonicalValue::SemanticInteger(count) = captures[0].rows[0].canonical[0] else {
                panic!("the count is a semantic integer: {:?}", captures[0].rows[0]);
            };
            (count, key_digest(reader, &captures[0]))
        };
        let duplicate = |origin: &str, target: &str, handle: u8| {
            format!(
                "INSERT INTO rust_resolution_unit_summary_binding_alternatives
                 (summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
                  target_module_path,target_name,origin,target_form,target_member_ordinal,
                  visibility,provider_form)
                 VALUES(1,{handle},0,'type','Item',zeroblob(32),'crate','{target}','{origin}',
                        'local_site',0,'private','none')"
            )
        };
        for reader in [Reader::Unproven, Reader::Ambiguity] {
            let item = key(0, "crate", "Item");
            let (before, digest) = count(&conn, reader, &item);
            assert_eq!(before, 1);
            for (change, expected) in [
                // A second declaration with the same target tuple is a second row.
                (duplicate("declaration", "Item", 5), 2),
                // So is one with another target: the count never deduplicates targets.
                (duplicate("declaration", "Elsewhere", 5), 2),
                (
                    format!("{}; {}", duplicate("declaration", "Item", 5), duplicate("declaration", "Item", 6)),
                    3,
                ),
                // Two routes to one endpoint: a named import beside the declaration is not a
                // second declaration.
                (duplicate("named_import", "Item", 5), 1),
                ("DELETE FROM rust_resolution_unit_summary_binding_alternatives".to_owned(), 0),
                // Only a module owner counts.
                ("UPDATE rust_resolution_unit_summary_binding_owners SET kind='local',member_ordinal=0,native_scope=0".to_owned(), 0),
                ("UPDATE rust_resolution_unit_summary_binding_owners SET module_path='crate::m'".to_owned(), 0),
                ("UPDATE rust_resolution_unit_summary_binding_alternatives SET namespace='value'".to_owned(), 0),
                ("UPDATE rust_resolution_unit_summary_binding_alternatives SET name='Other'".to_owned(), 0),
                ("UPDATE rust_resolution_unit_summary_binding_alternatives SET origin='named_import'".to_owned(), 0),
            ] {
                conn.execute_batch("SAVEPOINT mutation").unwrap();
                conn.execute_batch(&change).unwrap();
                let (after, after_digest) = count(&conn, reader, &item);
                assert_eq!(after, expected, "{reader:?}: {change}");
                assert_eq!(after_digest != digest, expected != before, "{reader:?} witness: {change}");
                conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation").unwrap();
            }
            // An absent name or module in the selected publication has count zero.
            for absent in [key(0, "crate", "Nothing"), key(0, "crate::none", "Item")] {
                assert_eq!(count(&conn, reader, &absent).0, 0, "{reader:?}: {absent:?}");
            }
            let unadmitted = key(7, "crate", "Item");
            assert!(
                capture_direct_raw(
                    &conn,
                    reader,
                    &[unadmitted],
                    &[],
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .is_err()
            );
            // Selected but unpublished: unavailable, never 0.
            let unpublished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                capture_direct_raw(
                    &conn,
                    reader,
                    std::slice::from_ref(&item),
                    &[],
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .map(|raw| (raw.captures, raw.decoded_rows))
            }));
            assert!(
                matches!(unpublished, Err(_) | Ok(Err(_))),
                "{reader:?}: an unpublished selected dependency read as a count"
            );
        }
    }

    /// Every module inventory blocker is captured from symbolic publication facts.
    #[test]
    fn rust_unit_summaries_blocker_capture_reads_only_symbolic_publication_facts() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw, key_digest,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        conn.execute_batch(
            "DELETE FROM rust_resolution_unit_summary_binding_blockers;
             UPDATE resolution_unit_summary_members SET rel_path='src/a.rs' WHERE member_ordinal=0;
             -- Summary rows of every form. Only 'local' is read from here.
             INSERT INTO rust_resolution_unit_summary_binding_blockers
               (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
                evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
                evidence_member_ordinal,evidence_declaration_id)
               VALUES(1,0,'type','','OpenBoundary','crate',zeroblob(32),'crate','declaration',0,'local',0,1);
             INSERT INTO rust_resolution_unit_summary_binding_blockers
               (summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,
                evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
               VALUES(1,0,'type','','Foreign','crate',CAST(zeroblob(31) || x'07' AS BLOB),'crate::x','macro',1,'foreign'),
                     (1,0,'type','','Owner','crate',zeroblob(32),'crate','owner',2,'owner'),
                     (1,0,'type','','Unplaced','crate',zeroblob(32),'crate','import',3,'unplaced');
"
        )
        .unwrap();
        conn.execute_batch("UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_reason='Foreign',evidence_name='',evidence_namespace='type',evidence_occurrences=1 WHERE evidence_form='foreign'").unwrap();
        let module = LookupKey::Module {
            unit_key: [0; 32],
            module_path: "crate".into(),
        };
        let read = |conn: &Connection| {
            let (captures, _) = capture_direct_raw(
                conn,
                Reader::AuthorityBlockers,
                std::slice::from_ref(&module),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .unwrap();
            (
                captures[0].rows.len(),
                key_digest(Reader::AuthorityBlockers, &captures[0]),
                captures[0]
                    .rows
                    .iter()
                    .map(|row| format!("{:?}", row.canonical))
                    .collect::<std::collections::BTreeSet<_>>(),
            )
        };
        let (rows, digest, rendered) = read(&conn);
        assert_eq!(
            rows, 4,
            "one row per blocker of the module owner: {rendered:?}"
        );
        assert!(
            rendered.iter().all(|row| !row.contains("SiteCoordinate")
                && !row.contains("src/a.rs")
                && !row.contains("x.rs")),
            "{rendered:?}"
        );
        for (change, expected_rows, moves) in [
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_declaration_id=2 WHERE evidence_form='local'",
                4,
                false,
            ),
            (
                "UPDATE resolution_unit_summary_members SET rel_path='src/b.rs' WHERE member_ordinal=0",
                4,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET blocker_ordinal=9 WHERE evidence_form='local'",
                4,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET namespace='value' WHERE evidence_form='local'",
                4,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET reason='Other' WHERE evidence_form='local'",
                4,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET boundary='external' WHERE evidence_form='local'",
                4,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_name='Changed' WHERE evidence_form='foreign'",
                4,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_occurrences=2 WHERE evidence_form='foreign'",
                4,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_owners SET module_path='crate::m'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_owners SET kind='local',member_ordinal=0,native_scope=0",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_binding_blockers SET name='Item' WHERE evidence_form='local'",
                3,
                true,
            ),
            (
                "DELETE FROM rust_resolution_unit_summary_binding_blockers WHERE evidence_form IN ('foreign','owner','unplaced')",
                1,
                true,
            ),
        ] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(change).unwrap();
            let (after_rows, after_digest, _) = read(&conn);
            assert_eq!(after_rows, expected_rows, "{change}");
            assert_eq!(after_digest != digest, moves, "witness digest: {change}");
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
        let interface =
            |conn: &Connection| super::super::structural_output::interface_digest(conn, 1).unwrap();
        let original_interface = interface(&conn);
        for mutation in [
            "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_reason='Changed' WHERE evidence_form='foreign'",
            "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_name='Changed' WHERE evidence_form='foreign'",
            "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_namespace='macro' WHERE evidence_form='foreign'",
            "UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_occurrences=2 WHERE evidence_form='foreign'",
        ] {
            conn.execute_batch("SAVEPOINT interface_mutation").unwrap();
            conn.execute_batch(mutation).unwrap();
            assert_ne!(interface(&conn), original_interface, "{mutation}");
            conn.execute_batch("ROLLBACK TO interface_mutation; RELEASE interface_mutation")
                .unwrap();
        }
        conn.execute_batch("SAVEPOINT interface_mutation; UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_declaration_id=2 WHERE evidence_form='local'").unwrap();
        assert_eq!(
            interface(&conn),
            original_interface,
            "local site renumbering is not an interface fact"
        );
        conn.execute_batch("ROLLBACK TO interface_mutation; RELEASE interface_mutation")
            .unwrap();
        conn.execute_batch("SAVEPOINT interface_mutation; UPDATE rust_resolution_unit_summary_binding_blockers SET name='Named' WHERE evidence_form='foreign'").unwrap();
        let named_interface = interface(&conn);
        conn.execute_batch("UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_name='Changed' WHERE evidence_form='foreign'").unwrap();
        assert_eq!(
            interface(&conn),
            named_interface,
            "named blockers lie outside the capture statement's row filter"
        );
        conn.execute_batch("ROLLBACK TO interface_mutation; RELEASE interface_mutation")
            .unwrap();
        // A unit never selected is an ordinary absence; one selected without a published
        // summary is unavailable (no rows from the topology either), never an empty answer.
        let unselected = LookupKey::Module {
            unit_key: [7; 32],
            module_path: "crate".into(),
        };
        assert!(
            capture_direct_raw(
                &conn,
                Reader::AuthorityBlockers,
                &[unselected],
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default()
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .is_err()
        );
        let unpublished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_direct_raw(
                &conn,
                Reader::AuthorityBlockers,
                std::slice::from_ref(&module),
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
        }));
        assert!(
            matches!(unpublished, Err(_) | Ok(Err(_))),
            "an unpublished selected dependency read as no blockers"
        );
    }

    #[test]
    fn rust_unit_summaries_m5_only_gap_reference_name_fields_or_occurrences_move_output() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
               VALUES(1,'open_export_inventory','crate::m',jsonb('{\"evidence\":[]}'));
             INSERT INTO rust_resolution_unit_summary_gap_references
               (summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,
                member_ordinal,coordinate_kind,coordinate,unit_key,module_path,kind,namespace,
                name,origin,macro_name,reason,replay_covered,decided,occurrences)
             VALUES(1,'open_export_inventory','crate::m',0,'inventory',0,'local',0,'invocation',5,
                zeroblob(32),'crate::m','macro_invocation','macro','m','invocation','m',
                'UnsupportedMacroGeneratedModule',0,0,2);",
        )
        .unwrap();
        let before = digest(&conn, 1).unwrap();
        // Name-level columns and the count move the output; positions do not.
        for (assignment, moves) in [
            ("gap_kind='unknown_activation'", true),
            ("subject='crate::n'", true),
            ("ref_role='target'", true),
            ("ref_form='foreign'", true),
            (
                "unit_key=x'0100000000000000000000000000000000000000000000000000000000000000'",
                true,
            ),
            ("module_path='crate::n'", true),
            ("kind='declaration'", true),
            ("namespace='value'", true),
            ("name='other'", true),
            ("origin='declaration'", true),
            ("macro_name='other'", true),
            ("reason='OpenBoundary'", true),
            ("replay_covered=1", true),
            ("decided=1", true),
            ("occurrences=3", true),
            ("evidence_ordinal=7", false),
            ("ref_ordinal=3", false),
            ("member_ordinal=1", false),
            ("coordinate_kind='declaration_site'", false),
            ("coordinate=99", false),
        ] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(&format!(
                "UPDATE rust_resolution_unit_summary_gap_references SET {assignment}"
            ))
            .unwrap();
            assert_eq!(before != digest(&conn, 1).unwrap(), moves, "{assignment}");
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
    }

    /// The ambiguity capture's subject arm asks whether a binding has an InconsistentPrecedence
    /// gap in the selected publication (#11173 M5 lane 2). It reads the gap's kind, subject, and
    /// four leaves of its evidence (reason, namespace, whether binder_scope is absent, whether
    /// member_blob is the module anchor 0); other leaves, here the targets and the unit key,
    /// are not read.
    #[test]
    fn rust_unit_summaries_m5_ambiguity_subject_arm_reads_the_gap_leaves_it_names() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw, key_digest,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        let evidence = |body: &str| {
            format!(
                "DELETE FROM rust_resolution_unit_summary_gaps;
                 INSERT INTO rust_resolution_unit_summary_gaps
                   VALUES(1,'open_export_inventory','crate::Item',jsonb('{{\"evidence\":[{body}]}}'))"
            )
        };
        let precedence = r#"{"subject_level":"binding","reason":"InconsistentPrecedence","namespace":"type","member_blob":0,"binder_scope":0,"targets":[]}"#;
        conn.execute_batch(&evidence(precedence)).unwrap();
        let key = |unit: u8, subject: &str, namespace: &str| LookupKey::BindingSubject {
            unit_key: [unit; 32],
            subject: subject.into(),
            namespace: namespace.into(),
        };
        let read = |conn: &Connection, key: &LookupKey| {
            let (captures, _) = capture_direct_raw(
                conn,
                Reader::Ambiguity,
                std::slice::from_ref(key),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .unwrap();
            (
                !captures[0].rows.is_empty(),
                key_digest(Reader::Ambiguity, &captures[0]),
            )
        };
        let item = key(0, "crate::Item", "type");
        let (present, digest) = read(&conn, &item);
        assert!(present);
        for (label, change, expected) in [
            // The four leaves and the two columns it reads.
            (
                "another reason",
                evidence(&precedence.replace("InconsistentPrecedence", "OpenBoundary")),
                false,
            ),
            (
                "another namespace",
                evidence(&precedence.replace(r#""namespace":"type""#, r#""namespace":"value""#)),
                false,
            ),
            (
                "any namespace",
                evidence(&precedence.replace(r#""namespace":"type","#, "")),
                true,
            ),
            (
                "a binder scope with a located member",
                evidence(&precedence.replace(r#""member_blob":0"#, r#""member_blob":5"#)),
                false,
            ),
            (
                "no binder scope",
                evidence(&precedence.replace(
                    r#""member_blob":0,"binder_scope":0,"#,
                    r#""member_blob":5,"#,
                )),
                true,
            ),
            (
                "another gap kind",
                "UPDATE rust_resolution_unit_summary_gaps SET gap_kind='unknown_activation'"
                    .to_owned(),
                false,
            ),
            (
                "another subject",
                "UPDATE rust_resolution_unit_summary_gaps SET subject='crate::Other'".to_owned(),
                false,
            ),
            (
                "no gap",
                "DELETE FROM rust_resolution_unit_summary_gaps".to_owned(),
                false,
            ),
            // Leaves it does not read.
            (
                "targets and unit key",
                evidence(&precedence.replace(
                    r#""targets":[]"#,
                    r#""targets":[{"crate":"AA","module":"crate","name":"X"}],"unit_key":"BB""#,
                )),
                true,
            ),
            (
                "another subject level",
                evidence(&precedence.replace("binding", "module")),
                true,
            ),
            // Any one evidence entry is enough.
            (
                "a second entry",
                evidence(&format!(r#"{{"reason":"OpenBoundary"}},{precedence}"#)),
                true,
            ),
        ] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(&change).unwrap();
            let (after, after_digest) = read(&conn, &item);
            assert_eq!(after, expected, "{label}");
            assert_eq!(
                after_digest != digest,
                expected != present,
                "witness digest: {label}"
            );
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
        // Another namespace of the same binding, and a unit never selected, are absences.
        assert!(!read(&conn, &key(0, "crate::Item", "value")).0);
        assert!(
            capture_direct_raw(
                &conn,
                Reader::Ambiguity,
                &[key(7, "crate::Item", "type")],
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default()
            )
            .is_err()
        );
        // Selected but unpublished: unavailable, never an absence.
        let unpublished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_direct_raw(
                &conn,
                Reader::Ambiguity,
                std::slice::from_ref(&item),
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
        }));
        assert!(
            matches!(unpublished, Err(_) | Ok(Err(_))),
            "an unpublished selected dependency read as no gap"
        );
    }

    /// The alternatives name arm reads the owner's published name and multiplicity.
    /// Source coordinates, source names and repeated placement roles cannot change
    /// this capture unless the owner publishes a different symbolic inventory.
    #[test]
    fn rust_unit_summaries_m5_alternatives_name_arm_follows_each_column_it_reads() {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw, key_digest,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        selected_generated_fixture(&conn);
        conn.execute_batch(
            "UPDATE rust_resolution_unit_summary_generated_names SET visibility='private';
             INSERT INTO blobs(id,blob_oid,lang) VALUES
               (100,'1111111111111111111111111111111111111111','rust'),
               (101,'2222222222222222222222222222222222222222','rust');
             INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,
               exact_fqn,synthetic,is_type_alias,in_declarations,in_definition_lookup)
               VALUES(100,'rust',0,0,'Gen','Gen','','kernel::Gen',0,0,1,1),
                     (101,'rust',0,0,'Gen','Gen','','kernel::Other',0,0,1,1);
             INSERT INTO source_declaration_units VALUES(100,1,0),(101,1,0);",
        )
        .unwrap();
        let name = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Gen".into(),
        };
        let read = |conn: &Connection| {
            let (captures, _) = capture_direct_raw(
                conn,
                Reader::AuthorityAlternatives,
                std::slice::from_ref(&name),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .unwrap();
            (
                captures[0].rows.len(),
                key_digest(Reader::AuthorityAlternatives, &captures[0]),
                captures[0]
                    .rows
                    .iter()
                    .map(|row| format!("{:?}", row.canonical))
                    .collect::<Vec<_>>(),
            )
        };
        let (rows, digest, rendered) = read(&conn);
        assert_eq!(rows, 1, "a repeated role is one declaration: {rendered:?}");
        assert!(
            rendered[0].contains("SemanticInteger(1)") && !rendered[0].contains("SiteCoordinate"),
            "the published multiplicity, without a foreign declaration coordinate: {rendered:?}"
        );
        for (change, expected_rows, moves) in [
            // The columns it reads, each alone.
            (
                "UPDATE code_units SET exact_fqn='kernel::Renamed' WHERE blob_id=100",
                1,
                false,
            ),
            (
                "DELETE FROM source_declaration_units WHERE blob_id=100",
                1,
                false,
            ),
            (
                "UPDATE blobs SET blob_oid='3333333333333333333333333333333333333333' WHERE id=100",
                1,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET declaration_id=2",
                1,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET name='Other'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET namespace='value'",
                0,
                true,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET module_path='crate::m'",
                0,
                true,
            ),
            // A second declaration of the name, and a repeated role whose blob differs.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',0,2,2,'type','Gen','private',NULL,0); UPDATE rust_resolution_unit_summary_generated_names SET name_occurrences=2",
                1,
                true,
            ),
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',1,1,1,'type','Gen','private',NULL,0);
                 UPDATE resolution_unit_summary_members SET blob_id=101 WHERE member_ordinal=1; UPDATE rust_resolution_unit_summary_generated_names SET name_occurrences=2",
                1,
                true,
            ),
            // The same declaration through a second member of the same blob: no move.
            (
                "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item)
                   VALUES(1,'crate',1,1,1,'type','Gen','private',NULL,0)",
                1,
                false,
            ),
            // Not read here: visibility, module_item, invocation id.
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET visibility='public'",
                1,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET module_item=1",
                1,
                false,
            ),
            (
                "UPDATE rust_resolution_unit_summary_generated_names SET invocation_occurrence_id=9",
                1,
                false,
            ),
        ] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            conn.execute_batch(change).unwrap();
            let (after_rows, after_digest, _) = read(&conn);
            assert_eq!(after_rows, expected_rows, "{change}");
            assert_eq!(after_digest != digest, moves, "witness digest: {change}");
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
        }
        // A unit never selected is an ordinary absence; one selected without a published
        // summary is unavailable, never an absence.
        let unselected = LookupKey::Name {
            unit_key: [7; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Gen".into(),
        };
        assert!(
            capture_direct_raw(
                &conn,
                Reader::AuthorityAlternatives,
                &[unselected],
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default()
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
            .is_err()
        );
        let unpublished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            capture_direct_raw(
                &conn,
                Reader::AuthorityAlternatives,
                std::slice::from_ref(&name),
                &[],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .map(|raw| (raw.captures, raw.decoded_rows))
        }));
        assert!(
            matches!(unpublished, Err(_) | Ok(Err(_))),
            "an unpublished selected dependency read as absent"
        );
    }

    #[test]
    fn rust_unit_summaries_m5_gap_detail_leaves() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        authority_fixture(&conn);
        let mut evidence = serde_json::json!({
            "subject_level":"binding", "reason":"InconsistentPrecedence",
            "namespace":"type", "boundary":"workspace_local", "member_blob":8,
            "binder_scope":8, "invocation_occurrence":8, "import_ordinal":8,
            "targets":[{"crate":"AA", "module":"crate", "name":"Item",
                "binding":{"origin":"declaration","visibility":"public",
                    "restriction":"crate", "blob":8,"site":8}}],
            "inventory":{"subject_level":"module","reason":"UnsupportedMacroGeneratedModule",
                "macro":"make", "replay_covered":false,"decided":false,
                "kind":"macro_invocation","module_path":"crate","name":"make",
                "namespace":"macro","origin":"invocation","unit_key":"AA"}
        });
        for reason in ["InconsistentPrecedence", "UnsupportedMacroGeneratedModule"] {
            evidence["reason"] = reason.into();
            for key in ["macro", "kind", "module_path", "name", "origin", "unit_key"] {
                evidence[key] = "original".into();
            }
            evidence["replay_covered"] = false.into();
            evidence["decided"] = false.into();
            let detail = serde_json::json!({"evidence":[evidence.clone()]});
            conn.execute("INSERT OR REPLACE INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail) VALUES(1,'open_export_inventory','crate',jsonb(?1))", [detail.to_string()]).unwrap();
            let before = digest(&conn, 1).unwrap();
            let changes: Vec<(String, serde_json::Value, bool)> = vec![
                (
                    "$.evidence[0].subject_level".into(),
                    serde_json::json!("module"),
                    true,
                ),
                (
                    "$.evidence[0].reason".into(),
                    serde_json::json!("CyclicExpansion"),
                    true,
                ),
                (
                    "$.evidence[0].namespace".into(),
                    serde_json::json!("value"),
                    true,
                ),
                (
                    "$.evidence[0].boundary".into(),
                    serde_json::json!("external"),
                    true,
                ),
                (
                    "$.evidence[0].member_blob".into(),
                    serde_json::json!(0),
                    true,
                ),
                (
                    "$.evidence[0].binder_scope".into(),
                    serde_json::json!(0),
                    true,
                ),
                (
                    "$.evidence[0].binder_scope".into(),
                    serde_json::json!(null),
                    true,
                ),
                (
                    "$.evidence[0].member_blob".into(),
                    serde_json::json!(9),
                    false,
                ),
                (
                    "$.evidence[0].binder_scope".into(),
                    serde_json::json!(9),
                    false,
                ),
                (
                    "$.evidence[0].invocation_occurrence".into(),
                    serde_json::json!(9),
                    false,
                ),
                (
                    "$.evidence[0].import_ordinal".into(),
                    serde_json::json!(9),
                    false,
                ),
                (
                    "$.evidence[0].targets[0].crate".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].module".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].name".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].binding.origin".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].binding.visibility".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].binding.restriction".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].binding.binding_origin".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].targets[0].binding.blob".into(),
                    serde_json::json!(9),
                    false,
                ),
                (
                    "$.evidence[0].targets[0].binding.site".into(),
                    serde_json::json!(9),
                    false,
                ),
                (
                    "$.evidence[0].macro".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].replay_covered".into(),
                    serde_json::json!(true),
                    true,
                ),
                (
                    "$.evidence[0].decided".into(),
                    serde_json::json!(true),
                    true,
                ),
                (
                    "$.evidence[0].kind".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].module_path".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].name".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].origin".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].unit_key".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.subject_level".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.reason".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.macro".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.replay_covered".into(),
                    serde_json::json!(true),
                    true,
                ),
                (
                    "$.evidence[0].inventory.decided".into(),
                    serde_json::json!(true),
                    true,
                ),
                (
                    "$.evidence[0].inventory.kind".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.module_path".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.name".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.namespace".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.origin".into(),
                    serde_json::json!("changed"),
                    true,
                ),
                (
                    "$.evidence[0].inventory.unit_key".into(),
                    serde_json::json!("changed"),
                    true,
                ),
            ];
            for (path, value, moves) in changes {
                let macro_only = [
                    "macro",
                    "replay_covered",
                    "decided",
                    "kind",
                    "module_path",
                    "name",
                    "origin",
                    "unit_key",
                ]
                .iter()
                .any(|key| path == format!("$.evidence[0].{key}"));
                if (macro_only && reason != "UnsupportedMacroGeneratedModule")
                    || (path.contains(".targets[") && reason == "UnsupportedMacroGeneratedModule")
                {
                    continue;
                }
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_gaps SET detail=jsonb_set(jsonb(?1),?2,jsonb(?3))",
                    rusqlite::params![detail.to_string(), path, value.to_string()],
                )
                .unwrap();
                assert_eq!(
                    before != digest(&conn, 1).unwrap(),
                    moves,
                    "{reason}: {path}"
                );
            }
        }
    }

    #[test]
    fn every_consumer_kind_reads_the_test_surface() {
        use crate::analyzer::store::rust_crates::derivation::{Surface, consumer_surface};
        use brokk_bifrost_rust::selected_context::RustCallerTargetKind::*;
        for kind in [Library, Binary, Example, Test, Bench, Build, Detached] {
            assert_eq!(consumer_surface(kind), Surface::Test);
        }
        assert_eq!(Surface::from_column("test"), Surface::Test);
    }

    #[test]
    fn a_new_dense_export_reader_requires_its_own_classification() {
        assert_eq!(
            classified_reader(
                "unregistered_reader",
                EXPORTS,
                "declaration_site_surface_ordinal"
            ),
            None
        );
        assert_eq!(
            classified_reader(
                "unregistered_reader",
                "resolution_unit_summary_members",
                "blob_id"
            ),
            None
        );
        assert_eq!(
            classified_reader(
                "rust_binding_foreign",
                EXPORTS,
                "declaration_site_surface_ordinal"
            ),
            None
        );
    }

    /// The store source files that mention the Rust summary export table. A file may read
    /// or write it only with the one `test` projection until #12409 writes another, so a new
    /// file that mentions the table must be reviewed for it and added here.
    const EXPORT_TABLE_FILES: &[&str] = &[
        "analyzer/store/mod.rs",
        // Test-only populated query-plan fixture; no product read surface.
        "analyzer/store/native_query_plan_tests.rs",
        "analyzer/store/planner_statistics.rs",
        "analyzer/store/resolution_operation/rust_crate_context.rs",
        "analyzer/store/resolution_operation/rust_crate_point_export.sql",
        "analyzer/store/resolution_operation/rust_crate_point_targets.sql",
        "analyzer/store/resolution_operation/rust_crate_rows.rs",
        "analyzer/store/resolution_operation/rust_reverse_rows.rs",
        "analyzer/store/resolution_typed.rs",
        // Selected point-member lookups use own dense locators and resolve
        // foreign endpoints through the selected owner's symbolic export rows.
        "analyzer/store/resolution_typed/rust_members.rs",
        "analyzer/store/rust_copy_absence.rs",
        "analyzer/store/rust_copy_absence.sql",
        "analyzer/store/rust_crate_capture_canonical_declarations.sql",
        "analyzer/store/rust_crate_capture_binding_foreign.sql",
        "analyzer/store/rust_crate_capture_conflict.sql",
        "analyzer/store/rust_crate_capture_dependency_exports.sql",
        "analyzer/store/rust_crate_capture_macro_use.sql",
        // Reexport steps keep only routes with a type-namespace reexport export
        // row on the capture surface (#14219).
        "analyzer/store/rust_crate_capture_reexport_steps.sql",
        "analyzer/store/rust_crate_capture_surface_aliases.sql",
        "analyzer/store/rust_crate_capture_surface_bindings.sql",
        "analyzer/store/rust_crate_capture_surface_lookup.sql",
        "analyzer/store/rust_crate_capture_surface_lookup_aliases.sql",
        "analyzer/store/rust_crate_impl_chase_groups.sql",
        "analyzer/store/rust_crate_derivation.rs",
        // Provider-family domains read only selector names across both stored
        // surfaces. Actual canonical values still come from each original
        // capture query bound to shared_capture_surface; domains are supersets.
        "analyzer/store/rust_crate_foreign_capture.rs",
        // The provider change stream compares two immutable publications row by
        // row, including each export's surface column and identity digest.
        "analyzer/store/rust_crate_summary_changes.sql",
        // Drop questions/answers read the sole test projection. Their export
        // identity, namespace and target fields are in the M5 output surface.
        "analyzer/store/rust_drop_inventory_answer.sql",
        "analyzer/store/rust_drop_inventory_question.sql",
        "analyzer/store/rust_impl_children_gaps.sql",
        "analyzer/store/rust_impl_children_impls.sql",
        "analyzer/store/rust_impl_children_subjects.sql",
        "analyzer/store/rust_inventory.rs",
        // Placement routes read the settled unit's selected export surface.
        "analyzer/store/rust_placement_root_routes.rs",
        "analyzer/store/rust_reverse_exports.sql",
        "analyzer/store/rust_unit_summaries.rs",
        "analyzer/store/rust_unit_summaries/export_walk.rs",
        "analyzer/store/rust_unit_summaries/output_supplement.rs",
        "analyzer/store/rust_unit_summaries/placement_impl.rs",
        "analyzer/store/rust_unit_summaries/structural_output.rs",
        "analyzer/store/sealed_families.rs",
        // Unseeded Rust root classification checks local declaration presence
        // (origin = 'declaration') in the enclosing module on the sole surface (#13601).
        "analyzer/store/selected_read/queries/rust.rs",
        "analyzer/store/selected_read/relations.rs",
    ];

    #[test]
    fn every_store_file_that_reads_the_summary_exports_is_reviewed_for_its_surface() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        for entry in walkdir::WalkDir::new(&root) {
            let path = entry.unwrap().into_path();
            if path
                .extension()
                .is_some_and(|extension| extension == "rs" || extension == "sql")
                && std::fs::read_to_string(&path).unwrap().contains(EXPORTS)
            {
                found.insert(
                    path.strip_prefix(&root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
        assert_eq!(
            found,
            EXPORT_TABLE_FILES
                .iter()
                .map(|file| (*file).to_owned())
                .collect::<BTreeSet<_>>()
        );
    }

    // Exercise the three real reader row domains whose union is the export
    // interface. Cross namespace, origin and visibility, including block-like
    // declarations: no source-location predicate may narrow this relation.
    #[test]
    fn interface_export_rows_equal_the_foreign_reader_union() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));
") .unwrap();
        let mut keys = Vec::new();
        let mut expected = BTreeSet::new();
        for namespace in ["type", "value", "macro"] {
            for origin in ["declaration", "reexport", "glob_reexport"] {
                for visibility in ["public", "private", "crate", "restricted"] {
                    let name = format!("{namespace}_{origin}_{visibility}");
                    conn.execute("INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name)
                        VALUES(1,'crate',?1,?2,1,?3,CASE ?3 WHEN 'restricted' THEN 'crate' END,?4,CASE WHEN ?4<>'declaration' THEN zeroblob(32) END,CASE WHEN ?4<>'declaration' THEN 1 END,CASE WHEN ?4<>'declaration' THEN 'crate' END,CASE WHEN ?4<>'declaration' THEN ?2 END)",
                        rusqlite::params![namespace,name,visibility,origin]).unwrap();
                    keys.push((namespace.to_owned(), name));
                }
            }
        }
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            LookupKey, Reader, capture_direct_raw,
        };
        let owner = brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing();
        let token = crate::CancellationToken::default();
        let unit = [0; 32];
        let selected = [(unit, 1)];
        let module = LookupKey::Module {
            unit_key: unit,
            module_path: "crate".into(),
        };
        let captured = capture_direct_raw(
            &conn,
            Reader::DependencyExports,
            &[module],
            &selected,
            &owner,
            &token,
        )
        .unwrap();
        for row in &captured.captures[0].rows {
            expected.insert(row.execution[3].as_str().unwrap().to_owned());
        }
        for (namespace, name) in &keys {
            let declaration = LookupKey::Name {
                unit_key: unit,
                module_path: "crate".into(),
                namespace: namespace.clone(),
                name: name.clone(),
            };
            let captured = capture_direct_raw(
                &conn,
                Reader::CanonicalDeclarations,
                &[declaration],
                &selected,
                &owner,
                &token,
            )
            .unwrap();
            if !captured.captures[0].rows.is_empty() {
                expected.insert(name.clone());
            }
            let presence = LookupKey::ExportPresence {
                unit_key: unit,
                module_path: "crate".into(),
                name: name.clone(),
            };
            let captured = capture_direct_raw(
                &conn,
                Reader::SurfaceAliases,
                &[presence],
                &selected,
                &owner,
                &token,
            )
            .unwrap();
            if !captured.captures[0].rows.is_empty() {
                expected.insert(name.clone());
            }
        }
        let actual = conn
            .prepare(super::super::structural_output::INTERFACE_EXPORTS_SQL)
            .unwrap()
            .query_map([1], |row| row.get::<_, String>(2))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        assert_eq!(
            actual, expected,
            "the interface must select exactly the union of the foreign reader row domains"
        );
    }

    #[test]
    fn interface_gap_rows_equal_the_foreign_reader_domain() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO rust_summary_inventory_seals VALUES(1);").unwrap();
        for kind in [
            "open_export_inventory",
            "unknown_activation",
            "unresolved_visibility",
            "unresolved_import",
            "point_only",
        ] {
            for detail in [
                "{}",
                r#"{"evidence":[{"subject_level":"binding","member_blob":7,"binder_scope":8}]}"#,
                r#"{"evidence":[{"subject_level":"binding","member_blob":7,"binder_scope":8},{"subject_level":"binding","member_blob":0,"binder_scope":0}]}"#,
            ] {
                conn.execute("DELETE FROM rust_resolution_unit_summary_gaps", [])
                    .unwrap();
                conn.execute("INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail) VALUES(1,?1,'crate',jsonb(?2))",[kind, detail]).unwrap();
                let unit = [0; 32];
                let key = crate::analyzer::store::rust_crates::derivation::foreign_capture::LookupKey::Module {
                    unit_key: unit, module_path: "crate".into(),
                };
                let captured = crate::analyzer::store::rust_crates::derivation::foreign_capture::capture_direct_raw(
                    &conn,
                    crate::analyzer::store::rust_crates::derivation::foreign_capture::Reader::BindingOpen,
                    &[key], &[(unit, 1)],
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                ).unwrap();
                let selected = !captured.captures[0].rows.is_empty();
                let projected: bool = conn
                    .prepare(&super::super::structural_output::INTERFACE_GAPS_SQL)
                    .unwrap()
                    .query([1])
                    .unwrap()
                    .next()
                    .unwrap()
                    .is_some();
                assert_eq!(
                    projected, selected,
                    "{kind}: interface row domain must match the reader, including negative membership"
                );
            }
        }
    }

    #[test]
    fn every_summary_child_column_has_a_coverage_classification() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        // A column added to these tables must be classified before it can be read.
        let mut missing = Vec::new();
        for table in [
            "resolution_unit_summary_members",
            "resolution_unit_summary_placements",
            EXPORTS,
            BINDINGS,
            TRAIT_ENDPOINTS,
            ROUTES,
            CONTAINERS,
            "rust_resolution_unit_summary_gap_references",
            "rust_resolution_unit_summary_binding_alternatives",
            "rust_resolution_unit_summary_binding_blockers",
            "rust_resolution_unit_summary_binding_names",
            "rust_resolution_unit_summary_binding_owners",
            "rust_resolution_unit_summary_contexts",
            "rust_resolution_unit_summary_path_probes",
            "rust_resolution_unit_summary_gaps",
            "rust_resolution_unit_summary_generated_names",
            "rust_resolution_unit_summary_glob_reexport_routes",
        ] {
            let mut statement = conn
                .prepare(&format!("SELECT name FROM pragma_table_xinfo('{table}')"))
                .unwrap();
            for column in statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
            {
                let column = column.unwrap();
                if classified(table, &column).is_none() {
                    missing.push(format!("{table}.{column}"));
                }
            }
            for (listed_table, column, _) in COLUMNS {
                if *listed_table == table {
                    let exists: bool = conn
                        .query_row(
                            &format!(
                                "SELECT EXISTS(SELECT 1 FROM pragma_table_xinfo('{table}') \
                                 WHERE name = ?1)"
                            ),
                            [column],
                            |row| row.get(0),
                        )
                        .unwrap();
                    assert!(exists, "{table}.{column} is classified but is not a column");
                }
            }
        }
        assert!(
            missing.is_empty(),
            "columns of the Rust child tables that no coverage list names: {missing:?}"
        );
    }
}
