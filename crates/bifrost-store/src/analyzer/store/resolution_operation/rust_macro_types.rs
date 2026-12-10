//! Source-local candidates and selected authority for compiler-owned macro types.
use super::*;
use crate::analyzer::resolution::fact_source::ConditionalTypeProduction;
use brokk_bifrost_core::analyzer::resolution_facts::*;
use brokk_bifrost_rust::graph_support::RustCargoRouteError;
use brokk_bifrost_rust::macro_matcher::{
    StandardMacroAuthority, StandardMacroIdentity, StandardMacroIdentityUnknown,
    StandardMacroResolution, certify_standard_macro,
};
use rusqlite::{Transaction, params};

fn qualified_glob_inventory_refusal(
    absence: brokk_bifrost_rust::graph_support::RustGlobNameAbsence,
) -> Option<StandardMacroIdentity> {
    absence
        .is_inventory_unavailable()
        .then_some(StandardMacroIdentity::Unknown(
            StandardMacroIdentityUnknown::ExternalGlobInventoryUnavailable,
        ))
}

/// The catalog key of one source type slot in a published blob. Every slot has
/// a catalog row, so a missing one is a publication defect, not an absence.
pub(super) fn catalog_slot_key(
    tx: &Transaction<'_>,
    blob: i64,
    slot: ResolutionTypeSlotId,
) -> Result<u32> {
    let identity = crate::analyzer::resolution::fact_lowering::type_slot_semantic_identity(slot);
    Ok(tx.prepare_cached("SELECT local_key FROM resolution_semantic_catalog WHERE blob_id=?1 AND identity_digest=?2")?.query_row(params![blob, identity.fragment_local_digest().as_slice()], |row| row.get(0))?)
}

pub fn publish(
    tx: &Transaction<'_>,
    blob: i64,
    facts: &FileResolutionFacts,
    cancellation: &CancellationToken,
) -> Result<()> {
    tx.prepare_cached("DELETE FROM resolution_macro_type_candidates WHERE blob_id=?1")?
        .execute([blob])?;
    let slot_key = |slot| catalog_slot_key(tx, blob, slot);
    for candidate in &facts.macro_type_candidates {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let output = slot_key(candidate.output)?;
        tx.prepare_cached("INSERT INTO resolution_macro_type_candidates(blob_id,output_slot,reference_site,invocation_site,element_count,segment_count,lexical_import_shadow) VALUES(?1,?2,?3,?4,?5,?6,?7)")?.execute(params![blob,output,candidate.reference.get(),candidate.site.get(),candidate.elements.len(),candidate.path.len(),candidate.lexical_import_shadow])?;
        for (ordinal, &element) in candidate.elements.iter().enumerate() {
            tx.prepare_cached("INSERT INTO resolution_macro_type_elements(blob_id,output_slot,ordinal,element_slot) VALUES(?1,?2,?3,?4)")?.execute(params![blob,output,ordinal,slot_key(element)?])?;
        }
        for (ordinal, segment) in candidate.path.iter().enumerate() {
            tx.prepare_cached("INSERT INTO resolution_macro_type_segments(blob_id,output_slot,ordinal,spelling) VALUES(?1,?2,?3,?4)")?.execute(params![blob,output,ordinal,segment])?;
        }
    }
    Ok(())
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub fn productions(
    selection: &SelectedResolutionMountInventory<'_>,
    source: Option<&dyn super::super::language_support::SelectedTypeHeadSource>,
    slots: &[SemanticId],
    cancellation: &CancellationToken,
) -> Result<Vec<ConditionalTypeProduction>> {
    let conn = selection.connection();
    // SlotPrep retains these immutable rows (including absent candidates) and
    // only asks again for newly demanded slots. Page the request relation so
    // ordinary Rust slots without candidates cost one statement per page.
    let mut requested = Vec::new();
    for &slot in slots {
        let (Some(ordinal), Some(key)) = (slot.ordinal(), slot.local_key()) else {
            continue;
        };
        if ordinal as usize >= selection.persisted_mount_count() {
            continue;
        }
        let mount =
            selection.mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        if mount.semantic_language() == Language::Rust {
            requested.push((ordinal, key, mount.blob_id()));
        }
    }
    let mut result = Vec::new();
    for page in requested.chunks(512) {
        if cancellation.is_cancelled() {
            return Ok(Vec::new());
        }
        let request = serde_json::json!(page).to_string();
        let candidates = conn
            .prepare_cached(
                "SELECT json_extract(request.value,'$[0]'), candidate.output_slot,
                    candidate.blob_id,candidate.reference_site,candidate.element_count,
                    candidate.segment_count,candidate.lexical_import_shadow
             FROM json_each(?1) request
             JOIN resolution_macro_type_candidates candidate
               ON candidate.blob_id=json_extract(request.value,'$[2]')
              AND candidate.output_slot=json_extract(request.value,'$[1]')",
            )?
            .query_map([request], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, u32>(3)?,
                    row.get::<_, usize>(4)?,
                    row.get::<_, usize>(5)?,
                    row.get::<_, bool>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (ordinal, key, blob, reference, element_count, segment_count, lexical_import_shadow) in
            candidates
        {
            if cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            let slot = SemanticId::local(ordinal, key);
            let segments = conn.prepare_cached("SELECT ordinal, spelling FROM resolution_macro_type_segments WHERE blob_id=?1 AND output_slot=?2 ORDER BY ordinal")?.query_map(params![blob,key],|row| Ok((row.get::<_,usize>(0)?,row.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let elements = conn.prepare_cached("SELECT ordinal, element_slot FROM resolution_macro_type_elements WHERE blob_id=?1 AND output_slot=?2 ORDER BY ordinal")?.query_map(params![blob,key],|row| Ok((row.get::<_,usize>(0)?,row.get::<_,u32>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            if segments.len() != segment_count
                || elements.len() != element_count
                || !segments
                    .iter()
                    .enumerate()
                    .all(|(expected, (ordinal, _))| expected == *ordinal)
                || !elements
                    .iter()
                    .enumerate()
                    .all(|(expected, (ordinal, _))| expected == *ordinal)
            {
                return Err(StoreError::corrupt(
                    "macro type candidate is missing source rows",
                ));
            }
            let segments = segments
                .into_iter()
                .map(|(_, segment)| segment)
                .collect::<Vec<_>>();
            let elements = elements
                .into_iter()
                .map(|(_, element)| element)
                .collect::<Vec<_>>();
            let [member] = segments.as_slice() else {
                continue;
            };
            // All selected placements must prove a closed macro lookup and std
            // prelude. No positive-root/partial-route exception is admitted here.
            if let Some(source) = source {
                let mount = selection
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
                source.record_selected_derivation(
                    crate::analyzer::semantic::derivation::DerivationKindId(
                        "derivation:rust_file_units:v1",
                    ),
                    &crate::analyzer::semantic::derivation::DerivationQuestion {
                        language: Some(Language::Rust),
                        subject: None,
                        rel_path: Some(mount.persisted_relative_path().into()),
                        name: None,
                    },
                );
            }
            let placements = conn.prepare_cached("SELECT DISTINCT placement.summary_id,placement.container_path FROM resolution_rust_reference_contexts context JOIN selected_rust_container_placements placement ON placement.mount_ordinal=?1 AND placement.module_declaration IS context.module_declaration WHERE context.blob_id=?2 AND context.source_site=?3")?.query_map(params![ordinal,blob,reference],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut closed = !placements.is_empty();
            // Source lowering excludes visible local transcribers, including
            // unsupported arms; selected module lookup checks imported authorities.
            for (crate_summary, path) in placements {
                // The same closure supplies macro-use providers and imported
                // macro targets. Certify every unit before consulting its rows.
                let roots = conn
                    .prepare_cached(
                        "SELECT unit_key FROM selected_rust_unit_summaries WHERE summary_id=?1",
                    )?
                    .query_map([crate_summary], |row| row.get::<_, [u8; 32]>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let units = selection.rust_unit_closure_keys(&roots)?;
                assert!(
                    !units.is_empty(),
                    "a selected placement has its unit closure"
                );
                if let Some(source) = source {
                    for unit in units {
                        source.record_selected_derivation(
                            crate::analyzer::semantic::derivation::DerivationKindId(
                                "derivation:rust_unit_inputs:v4",
                            ),
                            &crate::analyzer::semantic::derivation::DerivationQuestion {
                                language: Some(Language::Rust),
                                subject: Some(unit),
                                rel_path: None,
                                name: None,
                            },
                        );
                    }
                }
                let complete = conn.prepare_cached("SELECT COALESCE(MIN(context.broad_complete),0) FROM selected_rust_unit_summaries unit JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=unit.summary_id WHERE unit.summary_id=?1")?.query_row([crate_summary],|row|row.get::<_,bool>(0))?;
                closed &= complete;
                let roots=conn.prepare_cached("SELECT DISTINCT member.blob_id FROM selected_rust_unit_summaries unit JOIN temp.rust_unit_summary_placements placement ON placement.summary_id=unit.summary_id AND placement.module_path='crate' JOIN temp.selected_unit_member_blobs member ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal WHERE unit.summary_id=?1")?.query_map([crate_summary],|row|row.get::<_,i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                let [root] = roots.as_slice() else {
                    closed = false;
                    continue;
                };
                let suppressed=conn.prepare_cached("SELECT 1 FROM source_rust_inner_attributes WHERE blob_id=?1 AND name IN ('no_implicit_prelude','no_core','no_std','cfg_attr')")?.exists([root])?;
                closed &= !suppressed;
                let prelude = conn
                    .prepare_cached(super::rust_crate_context::TOPOLOGY_PRELUDE)?
                    .query_row([crate_summary], |row| row.get::<_, String>(1))?;
                let non_standard_std = conn
                    .prepare_cached(NON_STANDARD_DEPENDENCY)?
                    .exists(params![crate_summary, "std"])?;
                closed &= prelude == "std"
                    && !non_standard_std
                    && super::rust_derive_helpers::helper_absent_from_macro_lookup(
                        conn,
                        crate_summary,
                        &path,
                        member,
                    )?;
            }
            let names = segments.iter().map(String::as_str).collect::<Vec<_>>();
            let identity = certify_standard_macro(
                &names,
                &InvocationAuthority {
                    exact: None,
                    lexical: lexical_import_shadow.then_some(StandardMacroIdentity::Shadowed),
                    prelude: (!closed).then_some(StandardMacroIdentity::Unknown(
                        StandardMacroIdentityUnknown::Unresolved,
                    )),
                    root: Some(StandardMacroIdentity::Unknown(
                        StandardMacroIdentityUnknown::Unresolved,
                    )),
                },
            );
            let head = matches!(identity, StandardMacroIdentity::Standard { member, .. } if member == "vec")
                .then_some("alloc.vec.Vec");
            result.push(ConditionalTypeProduction {
                output: slot,
                elements: elements
                    .into_iter()
                    .map(|key| SemanticId::local(ordinal, key))
                    .collect(),
                head,
                language: Language::Rust,
            });
        }
    }
    Ok(result)
}

/// Whether a selected Rust unit declares an explicit non-standard dependency
/// (workspace or external registry) under the given Cargo extern name (#14956).
const NON_STANDARD_DEPENDENCY: &str = "SELECT 1
 FROM main.rust_unit_summary_dependency_names AS name
 JOIN main.resolution_unit_summary_dependencies AS dependency
   ON dependency.summary_id=name.summary_id
  AND dependency.dependency_ordinal=name.dependency_ordinal
 WHERE name.summary_id=?1 AND name.extern_name=?2 AND dependency.boundary<>'standard'
 LIMIT 1";

fn has_non_standard_dependency(
    conn: &rusqlite::Connection,
    topology: i64,
    extern_name: &str,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<Option<bool>> {
    if !charge(1) {
        return Ok(None);
    }
    Ok(Some(
        conn.prepare_cached(NON_STANDARD_DEPENDENCY)?
            .exists(params![topology, extern_name])?,
    ))
}

/// Forward invocation identity. All module/import and macro-use lookups are
/// rooted in the selected placements of this file, never in reverse importers.
#[allow(clippy::too_many_arguments)]
impl SelectedResolutionMountInventory<'_> {
    /// Resolve a standard macro invocation's identity through this inventory.
    pub fn rust_invocation_identity(
        &self,
        record: &dyn Fn(
            crate::analyzer::semantic::derivation::DerivationKindId,
            &crate::analyzer::semantic::derivation::DerivationQuestion,
        ),
        file: &Path,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        cancellation: &CancellationToken,
        charge: &mut dyn FnMut(usize) -> bool,
        root_prelude: &mut dyn FnMut(
            &Path,
            brokk_bifrost_store_api::Oid,
        ) -> std::result::Result<
            brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
            StandardMacroIdentityUnknown,
        >,
        services: &dyn brokk_bifrost_resolution::operation::services::SelectedAnalyzerServices,
        rootless_prelude: &mut dyn FnMut() -> StandardMacroIdentityUnknown,
    ) -> Result<StandardMacroIdentity> {
        invocation_identity(
            self,
            record,
            file,
            syntax,
            cancellation,
            charge,
            root_prelude,
            services,
            rootless_prelude,
        )
    }
}

/// Forward invocation identity. All module/import and macro-use lookups are
/// rooted in the selected placements of this file, never in reverse importers.
#[allow(clippy::too_many_arguments)]
pub fn invocation_identity(
    selection: &SelectedResolutionMountInventory<'_>,
    record: &dyn Fn(
        crate::analyzer::semantic::derivation::DerivationKindId,
        &crate::analyzer::semantic::derivation::DerivationQuestion,
    ),
    file: &Path,
    syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
    cancellation: &CancellationToken,
    charge: &mut dyn FnMut(usize) -> bool,
    root_prelude: &mut dyn FnMut(
        &Path,
        git2::Oid,
    ) -> std::result::Result<
        brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
        StandardMacroIdentityUnknown,
    >,
    services: &dyn brokk_bifrost_resolution::operation::services::SelectedAnalyzerServices,
    rootless_prelude: &mut dyn FnMut() -> StandardMacroIdentityUnknown,
) -> Result<StandardMacroIdentity> {
    let read = super::super::selected_read::SelectedRead::new(selection, services);
    let mut implicit_prelude =
        |summary_id, module: &str, rel_path: &str, admitted: &mut dyn FnMut(usize) -> bool| {
            if !admitted(1) {
                return Ok(None);
            }
            let Some(content) = read.mount_by_path(Language::Rust, rel_path)? else {
                return Ok(Some(
                    brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Unknown,
                ));
            };
            read.rust_implicit_prelude_with_admission(
                content, summary_id, module, rel_path, true, admitted,
            )
        };
    invocation_identity_with_memo(
        selection,
        record,
        file,
        syntax,
        cancellation,
        charge,
        root_prelude,
        rootless_prelude,
        &mut implicit_prelude,
        &std::cell::RefCell::new(SelectedTextualMacroWalkMemo::default()),
    )
}

type ImplicitPreludeReader<'a> = dyn FnMut(
        i64,
        &str,
        &str,
        &mut dyn FnMut(usize) -> bool,
    ) -> Result<Option<brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude>>
    + 'a;

#[allow(clippy::too_many_arguments)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: selected macro authority records unit inputs before reading their rows"
)]
fn invocation_identity_with_memo(
    selection: &SelectedResolutionMountInventory<'_>,
    record: &dyn Fn(
        crate::analyzer::semantic::derivation::DerivationKindId,
        &crate::analyzer::semantic::derivation::DerivationQuestion,
    ),
    file: &Path,
    syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
    cancellation: &CancellationToken,
    charge: &mut dyn FnMut(usize) -> bool,
    root_prelude: &mut dyn FnMut(
        &Path,
        git2::Oid,
    ) -> std::result::Result<
        brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
        StandardMacroIdentityUnknown,
    >,
    rootless_prelude: &mut dyn FnMut() -> StandardMacroIdentityUnknown,
    implicit_prelude: &mut ImplicitPreludeReader<'_>,
    memo: &std::cell::RefCell<SelectedTextualMacroWalkMemo>,
) -> Result<StandardMacroIdentity> {
    use crate::analyzer::semantic::derivation::{DerivationKindId, DerivationQuestion};
    use brokk_bifrost_rust::macro_matcher::{
        StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
    };
    let unknown = || Identity::Unknown(Unknown::Unresolved);
    let mut admitted = |count| !cancellation.is_cancelled() && charge(count);
    if !admitted(0) {
        return Ok(Identity::Unknown(Unknown::Route(
            RustCargoRouteError::Cancelled,
        )));
    }
    let Some((names, absolute)) = syntax.path() else {
        return Ok(Identity::NotStandard);
    };
    let shadow = {
        let progress = std::cell::RefCell::new(&mut admitted);
        syntax.textual_shadow(&|| (progress.borrow_mut())(0))
    };
    if let Some(shadow) = &shadow
        && !matches!(shadow, Identity::LocallyBound)
    {
        return Ok(shadow.clone());
    }
    let Some(member) = names.last().copied() else {
        return Ok(Identity::NotStandard);
    };
    let root = brokk_bifrost_core::analyzer::tree_walk::root_node(syntax.lexical_context);
    debug_assert_eq!(
        root.id(),
        syntax.tree.root_node().id(),
        "the borrowed tree owns the lexical context"
    );
    let mut inventories = Vec::new();
    for tree in std::iter::once(syntax.tree).chain(syntax.enclosing_fragments.iter().copied()) {
        let module = brokk_bifrost_rust::imports::rust_module_extent_at(
            tree.root_node(),
            syntax.source,
            syntax.invocation.start_byte(),
        );
        let prepared = syntax.projected_imports(tree);
        let cached = if prepared.is_some() {
            None
        } else {
            let progress = std::cell::RefCell::new(&mut admitted);
            match brokk_bifrost_rust::lexical_scope::rust_import_projection_with(
                syntax.lexical_caches,
                tree,
                syntax.source,
                &|| (progress.borrow_mut())(0),
            ) {
                Ok(projection) => Some(projection),
                Err(error) => return Ok(Identity::Unknown(Unknown::Route(error))),
            }
        };
        inventories.push((tree, module, prepared, cached));
    }
    let imports = inventories
        .iter()
        .flat_map(|(_, module, prepared, cached)| {
            let imports: &[brokk_bifrost_rust::imports::RustProjectedImport] = match prepared {
                Some(imports) => imports,
                None => cached
                    .as_ref()
                    .expect("unprepared syntax has a cached projection"),
            };
            imports.iter().filter(move |import| {
                import
                    .owner
                    .visible_at(*module, syntax.invocation.start_byte())
            })
        })
        .collect::<Vec<_>>();
    let mut local_qualifier_globs = Vec::new();
    if names.len() > 1 && !absolute && !matches!(names[0], "crate" | "self" | "super") {
        for import in &imports {
            if let brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { start, end, .. } =
                import.owner
                && import.import.binding_name().is_glob()
            {
                local_qualifier_globs.push((end - start, *import));
            }
        }
        local_qualifier_globs.sort_by_key(|&(extent, _)| extent);
    }
    // Named use binders have precedence over globs and the implicit prelude.
    // The compiler-owned path is read from structured import segments.
    let mut imported_standard = None;
    let mut import_starts = Vec::new();
    let mut nearest_root_use_scope: Option<(usize, usize)> = None;
    if let Some(root_name) = names.first().filter(|_| names.len() > 1 && !absolute) {
        let scope_of =
            |import: &&&brokk_bifrost_rust::imports::RustProjectedImport| match import.owner {
                brokk_bifrost_rust::imports::RustImportOwner::Module { start, end, .. }
                | brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { start, end, .. } => {
                    (start, end)
                }
            };
        let extent = |import: &&&brokk_bifrost_rust::imports::RustProjectedImport| {
            let (start, end) = scope_of(import);
            end - start
        };
        let bindings = imports
            .iter()
            .filter(|import| import.import.binding_name().named() == Some(*root_name))
            .collect::<Vec<_>>();
        if let Some(nearest) = bindings.iter().map(extent).min() {
            for import in bindings
                .into_iter()
                .filter(|import| extent(import) == nearest)
            {
                nearest_root_use_scope.get_or_insert_with(|| scope_of(&import));
                let preserving = import.import.info.path.as_ref().and_then(|path| {
                    let [owner] = path.segments.as_slice() else {
                        return None;
                    };
                    if owner.as_str() == *root_name {
                        return None;
                    }
                    let expanded = std::iter::once(owner.as_str())
                        .chain(names[1..].iter().copied())
                        .collect::<Vec<_>>();
                    brokk_bifrost_rust::macro_matcher::rust_standard_macro_qualified_path(&expanded)
                        .map(|(owner, member)| (owner.to_owned(), member.to_owned()))
                });
                let path = import.import.info.path.as_ref();
                if !path.is_some_and(|path| path.segments.as_slice() == [*root_name]) {
                    let Some(path) = path else {
                        return Ok(Identity::Shadowed);
                    };
                    import_starts.push(path.declaration_start_byte);
                }
                if let Some(identity) = preserving {
                    if imported_standard
                        .as_ref()
                        .is_some_and(|previous| previous != &identity)
                    {
                        return Ok(Identity::Unknown(Unknown::Ambiguous));
                    }
                    imported_standard = Some(identity);
                }
            }
        }
    }

    let mut unqualified_local_scopes: std::collections::BTreeMap<
        (usize, usize, usize),
        UnqualifiedLocalScope<'_>,
    > = std::collections::BTreeMap::new();
    let mut unqualified_module_named = UnqualifiedNamedScope::default();
    if names.len() == 1 && !absolute {
        for &import in &imports {
            let binding = import.import.binding_name();
            let is_named = binding.named() == Some(member);
            let is_glob = binding.is_glob();
            if !is_named && !is_glob {
                continue;
            }
            match import.owner {
                brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { start, end, .. } => {
                    let scope = unqualified_local_scopes
                        .entry((end - start, start, end))
                        .or_default();
                    if is_named {
                        scope.named.push(import);
                    }
                    if is_glob {
                        scope.globs.push(import);
                    }
                }
                brokk_bifrost_rust::imports::RustImportOwner::Module { .. } => {
                    if is_named {
                        unqualified_module_named.push(import);
                    }
                }
            }
        }
    }
    // A qualified dependency route is usable only after its lexical root
    // binder is known to preserve that crate. Non-primary operand fragments
    // are not indexed, so their root shadows must precede exact target
    // certification. The primary tree's root shadow runs only when exact
    // target certification finds no binding, so an indexed block-local
    // `mod std { pub use ::std::println; }` keeps its proven standard target.
    let is_primary_tree = |tree: &tree_sitter::Tree| {
        syntax.primary_tree.map_or_else(
            || syntax.enclosing_fragments.is_empty() && std::ptr::eq(syntax.tree, tree),
            |primary| std::ptr::eq(primary, tree),
        )
    };
    let mut primary_root_shadow = false;
    let mut primary_non_module_shadow = false;
    if !absolute && names.len() > 1 {
        let owner = names[0];
        for tree in std::iter::once(syntax.tree).chain(syntax.enclosing_fragments.iter().copied()) {
            if is_primary_tree(tree) {
                let shadow = brokk_bifrost_rust::macro_matcher::rust_macro_primary_root_shadow(
                    tree.root_node(),
                    syntax.source,
                    syntax.invocation.start_byte(),
                    owner,
                );
                primary_root_shadow |= shadow.mod_shadow;
                if let Some((shadow_start, shadow_end)) = shadow.non_module_scope {
                    let rebound_inner =
                        nearest_root_use_scope.is_some_and(|(use_start, use_end)| {
                            shadow_start <= use_start
                                && use_end <= shadow_end
                                && (use_end - use_start) < (shadow_end - shadow_start)
                        });
                    if !rebound_inner {
                        return Ok(Identity::Shadowed);
                    }
                    primary_non_module_shadow = true;
                }
            } else if brokk_bifrost_rust::macro_matcher::rust_macro_fragment_root_shadow(
                tree.root_node(),
                syntax.source,
                syntax.invocation.start_byte(),
                owner,
            ) {
                return Ok(Identity::Shadowed);
            }
        }
    }
    let path = selected_path_key(file);
    record(
        DerivationKindId("derivation:rust_file_units:v1"),
        &DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some(path.clone().into()),
            name: None,
        },
    );
    if !admitted(1) {
        return Ok(unknown());
    }
    let conn = selection.connection();
    let pub_read = super::rust_crate_context::MacroPublicationRead {
        conn,
        selection,
        surface_equality: &selection.macro_surface_equality,
        caller_path: &path,
    };
    if conn
        .prepare_cached(super::super::rust_unit_summaries::RUST_ADDED_EDGE_TARGET_SQL)?
        .query_row([&path], |row| row.get::<_, bool>(0))?
    {
        // An existing placement does not account for a newly selected Cargo
        // route that has not yet published its own lexical/prelude authority.
        return Ok(unknown());
    }
    if !admitted(1) {
        return Ok(unknown());
    }
    let placements = conn.prepare_cached(
        "SELECT DISTINCT placement.summary_id,placement.container_path,placement.unit_key
         FROM temp.selected_resolution_mounts mount
         CROSS JOIN source_rust_module_scopes scope ON scope.blob_id=mount.blob_id
         LEFT JOIN source_rust_module_declarations module
           ON module.blob_id=scope.blob_id AND module.declaration_id=scope.declaration_id
         CROSS JOIN selected_rust_container_placements placement
           ON placement.mount_ordinal=mount.mount_ordinal AND placement.scope_ordinal=scope.ordinal
         WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1
           AND ?2>=COALESCE(module.body_start_byte,0) AND ?2<COALESCE(module.body_end_byte,?3)
           AND NOT EXISTS (
             SELECT 1 FROM source_rust_module_scopes inner_scope
             CROSS JOIN source_rust_module_declarations inner_module
               ON inner_module.blob_id=inner_scope.blob_id AND inner_module.declaration_id=inner_scope.declaration_id
             WHERE inner_scope.blob_id=scope.blob_id AND inner_scope.ordinal<>scope.ordinal
               AND ?2>=inner_module.body_start_byte AND ?2<inner_module.body_end_byte
               AND inner_module.body_start_byte>=COALESCE(module.body_start_byte,0)
               AND inner_module.body_end_byte<=COALESCE(module.body_end_byte,?3))"
    )?.query_map(params![path,syntax.invocation.start_byte(),syntax.source.len().saturating_add(1)], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,String>(1)?,row.get::<_,[u8;32]>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    if placements.is_empty() {
        return Ok(Identity::Unknown(Unknown::Route(
            RustCargoRouteError::Unavailable,
        )));
    }
    if !admitted(1) {
        return Ok(unknown());
    }
    let roots = placements
        .iter()
        .map(|(_, _, unit)| *unit)
        .collect::<Vec<_>>();
    let units = selection.rust_unit_closure_keys(&roots)?;
    if units.is_empty() {
        return Ok(unknown());
    }
    for unit in units {
        record(
            DerivationKindId("derivation:rust_unit_inputs:v4"),
            &DerivationQuestion {
                language: Some(Language::Rust),
                subject: Some(unit),
                rel_path: None,
                name: None,
            },
        );
    }
    // Even a syntactically local macro is selected using cfg and walked
    // module inputs. Record their closure before returning a store-derived
    // source identity; the invoking File alone cannot validate that proof.
    // An enclosing operand can own the binder even when the innermost
    // fragment has none. Never project that evidence onto a physical-file ID.
    let fragment_local = {
        let progress = std::cell::RefCell::new(&mut admitted);
        syntax.has_fragment_textual_definition(&|| (progress.borrow_mut())(0))
    };
    match fragment_local {
        Ok(true) => return Ok(Identity::LocallyBound),
        Err(error) => return Ok(Identity::Unknown(Unknown::Route(error))),
        Ok(false) => (),
    }
    if let Some(shadow) = shadow {
        if matches!(shadow, Identity::LocallyBound) {
            // Syntax proves shadowing; only the selected source owner may
            // strengthen it to one canonical declaration, including cfg.
            match super::rust_textual_macro::Lookup::new(selection, memo, &mut admitted)
                .select_visible_textual_macro(
                    file,
                    syntax.invocation.start_byte(),
                    names[0],
                    cancellation,
                )? {
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved((
                    file,
                    declaration,
                ))) => return source_macro_identity(conn, file, declaration, &mut admitted),
                RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing { .. }) => (),
                RustSelectedBuildOutcome::Ready(
                    RustMacroDefinitionOutcome::UnprovenActivation
                    | RustMacroDefinitionOutcome::Ambiguous,
                )
                | RustSelectedBuildOutcome::Stopped => return Ok(unknown()),
            }
        }
        return Ok(shadow);
    }
    let mut textual_definition = None;
    if names.len() == 1 && !absolute {
        match super::rust_textual_macro::Lookup::new(selection, memo, &mut admitted)
            .select_visible_textual_macro(
                file,
                syntax.invocation.start_byte(),
                member,
                cancellation,
            )? {
            RustSelectedBuildOutcome::Stopped => return Ok(unknown()),
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Resolved((
                file,
                declaration,
            ))) => {
                if !imports
                    .iter()
                    .any(|import| import.import.binding_name().is_glob())
                    && import_starts.is_empty()
                    && unqualified_local_scopes.is_empty()
                    && unqualified_module_named.is_empty()
                {
                    return source_macro_identity(conn, file, declaration, &mut admitted);
                }
                textual_definition = Some((file, declaration));
            }
            RustSelectedBuildOutcome::Ready(
                RustMacroDefinitionOutcome::UnprovenActivation
                | RustMacroDefinitionOutcome::Ambiguous,
            ) => return Ok(unknown()),
            RustSelectedBuildOutcome::Ready(RustMacroDefinitionOutcome::Missing { .. }) => (),
        }
    }
    let mut selected = None;
    let mut selected_declaration = None;
    for (topology, module, _) in placements {
        let mut placement_declaration = None;
        let identity = (|| -> Result<StandardMacroIdentity> {
            if !super::rust_crate_context::macro_publication_module_is_current(
                pub_read,
                topology,
                &module,
                &mut admitted,
            )? {
                return Ok(unknown());
            }
            if !admitted(1) {
                return Ok(unknown());
            }
            let (edition, prelude, kind) = conn
                .prepare_cached(super::rust_crate_context::TOPOLOGY_PRELUDE)?
                .query_row([topology], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?;
            if absolute && names.len() == 1 {
                // Rust 2015 starts an absolute path in the crate root. In
                // newer editions a leading :: instead requires an extern
                // crate qualifier. Neither route uses the bare macro prelude.
                if edition != "2015" || kind == "detached" {
                    return Ok(unknown());
                }
                let Some(proof) = published_macro_identity(
                    pub_read,
                    topology,
                    "crate",
                    member,
                    topology,
                    &module,
                    PublishedMacroScope::Module,
                    &mut admitted,
                )?
                else {
                    return Ok(unknown());
                };
                placement_declaration = proof.declaration;
                return match proof.identity {
                    Identity::Standard { .. }
                        if proof.declaration.is_some_and(|key| key.0 == topology) =>
                    {
                        // A same-crate endpoint is the selected source
                        // definition even if the crate is spelled std.
                        match proof.source_definition(conn, &mut admitted)? {
                            RustSelectedBuildOutcome::Ready(Some((file, declaration))) => {
                                source_macro_identity(conn, file, declaration, &mut admitted)
                            }
                            _ => Ok(unknown()),
                        }
                    }
                    Identity::Shadowed => Ok(unknown()),
                    identity => Ok(identity),
                };
            }
            let mut exact_identity = None;
            let mut imported_modules = BTreeSet::new();
            let mut qualifier_binders = 0;
            // Unqualified macros walk lexical scopes strictly innermost to
            // outermost, checking named imports before globs in each scope
            // (#15550) so outer named imports cannot bypass inner block globs
            // and nested named binders shadow outer scopes instead of colliding.
            // When an inner block resolves through a glob, continue walking
            // outer scopes (including module scope and implicit prelude) to
            // detect rustc `GlobVsOuter` (E0659) ambiguity.
            let mut inner_glob_proof: Option<PublishedMacroIdentity> = None;
            if names.len() == 1 && !absolute {
                let mut unqualified_resolved = None;
                for local_scope in unqualified_local_scopes.values() {
                    let mut scope_named_matched_glob = false;
                    if !local_scope.named.is_empty() {
                        match resolve_unqualified_named_imports(
                            pub_read,
                            topology,
                            &module,
                            &path,
                            &edition,
                            member,
                            &local_scope.named,
                            textual_definition.is_some(),
                            root,
                            syntax.source,
                            &mut admitted,
                        )? {
                            UnqualifiedScopeOutcome::Resolved(proof) => {
                                if let Some(inner_glob) = &inner_glob_proof {
                                    if &proof != inner_glob {
                                        return Ok(Identity::Unknown(Unknown::Ambiguous));
                                    }
                                    scope_named_matched_glob = true;
                                } else {
                                    unqualified_resolved = Some(proof);
                                    break;
                                }
                            }
                            UnqualifiedScopeOutcome::Terminal(identity) => return Ok(identity),
                            UnqualifiedScopeOutcome::Absent => {}
                        }
                    }
                    if !scope_named_matched_glob && !local_scope.globs.is_empty() {
                        if kind == "detached" {
                            return Ok(Identity::Unknown(rootless_prelude()));
                        }
                        match resolve_unqualified_local_globs(
                            pub_read,
                            topology,
                            &module,
                            &path,
                            &edition,
                            member,
                            &local_scope.globs,
                            &mut admitted,
                        )? {
                            UnqualifiedScopeOutcome::Resolved(proof) => {
                                if let Some(inner_glob) = &inner_glob_proof {
                                    if &proof != inner_glob {
                                        return Ok(Identity::Unknown(Unknown::Ambiguous));
                                    }
                                } else {
                                    inner_glob_proof = Some(proof);
                                }
                            }
                            UnqualifiedScopeOutcome::Terminal(identity) => return Ok(identity),
                            UnqualifiedScopeOutcome::Absent => {}
                        }
                    }
                }
                if unqualified_resolved.is_none() && !unqualified_module_named.is_empty() {
                    match resolve_unqualified_named_imports(
                        pub_read,
                        topology,
                        &module,
                        &path,
                        &edition,
                        member,
                        &unqualified_module_named,
                        textual_definition.is_some(),
                        root,
                        syntax.source,
                        &mut admitted,
                    )? {
                        UnqualifiedScopeOutcome::Resolved(proof) => {
                            if let Some(inner_glob) = &inner_glob_proof {
                                if &proof != inner_glob {
                                    return Ok(Identity::Unknown(Unknown::Ambiguous));
                                }
                            } else {
                                unqualified_resolved = Some(proof);
                            }
                        }
                        UnqualifiedScopeOutcome::Terminal(identity) => return Ok(identity),
                        UnqualifiedScopeOutcome::Absent => {}
                    }
                }
                if let Some(proof) = unqualified_resolved {
                    placement_declaration = proof.declaration;
                    if let Some(textual) = &textual_definition {
                        return proof.agree_with_textual_definition(conn, textual, &mut admitted);
                    }
                    return Ok(proof.identity);
                }
            }
            for &start in &import_starts {
                let bound_name = names[0];
                let namespace = "type";
                let matched_imports = imports
                    .iter()
                    .filter(|import| {
                        import
                            .import
                            .info
                            .path
                            .as_ref()
                            .is_some_and(|path| path.declaration_start_byte == start)
                            && import.import.binding_name().named() == Some(bound_name)
                    })
                    .collect::<Vec<_>>();
                let mut has_local_import = false;
                for &import in &matched_imports {
                    let path = import
                        .import
                        .info
                        .path
                        .as_ref()
                        .expect("matched import path");
                    let prefix = path.segments.iter().map(String::as_str).collect::<Vec<_>>();
                    let is_local_import = matches!(
                        import.owner,
                        brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { .. }
                    );
                    has_local_import |= is_local_import;
                    if !is_local_import
                        && let Err(reason) =
                            super::rust_crate_context::macro_import_publications_are_current(
                                pub_read,
                                topology,
                                &module,
                                &prefix,
                                import,
                                None,
                                &edition,
                                &mut admitted,
                            )?
                    {
                        return Ok(Identity::Unknown(reason));
                    }
                }
                if !admitted(1) {
                    return Ok(unknown());
                }
                let scopes=conn.prepare_cached(
                "SELECT DISTINCT mount.blob_id,imported.native_scope,placement.placement_blob,imported.local_start IS NOT NULL,
                        cr_cfg(imported.cfg_condition,json(context.cfg_atoms))=-1
                 FROM temp.selected_resolution_mounts mount
                 JOIN selected_rust_container_placements placement
                   ON placement.mount_ordinal=mount.mount_ordinal AND placement.summary_id=?4 AND placement.container_path=?5
                 JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=placement.summary_id
                 JOIN source_rust_import_targets imported ON imported.blob_id=mount.blob_id
                 JOIN source_imports source ON source.blob_id=imported.blob_id AND source.import_id=imported.source_import_id
                 WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1
                   AND source.declaration_start_byte=?2 AND imported.bound_name=?3"
            )?.query_map(params![path,start,names[0],topology,module],|row| Ok((row.get::<_,i64>(0)?,row.get::<_,Option<u32>>(1)?,row.get::<_,i64>(2)?,row.get::<_,bool>(3)?,row.get::<_,bool>(4)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
                if has_local_import
                    && !scopes
                        .iter()
                        .any(|(_, scope, _, is_local, _)| *is_local && scope.is_some())
                {
                    return Ok(unknown());
                }
                let mut proved = false;
                let mut value_only = !scopes.is_empty();
                for (blob, scope, persisted_blob, is_local, unknown_activation) in scopes {
                    if is_local && unknown_activation {
                        return Ok(unknown());
                    }
                    let Some(scope) = scope else {
                        value_only = false;
                        continue;
                    };
                    let local_scope =
                        is_local.then_some(super::rust_crate_context::MacroImportLocalScope {
                            blob,
                            persisted_blob,
                            scope: i64::from(scope),
                        });
                    if let Some(local_scope) = local_scope {
                        for &import in &matched_imports {
                            if !matches!(
                                import.owner,
                                brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { .. }
                            ) {
                                continue;
                            }
                            let path = import
                                .import
                                .info
                                .path
                                .as_ref()
                                .expect("matched import path");
                            let prefix =
                                path.segments.iter().map(String::as_str).collect::<Vec<_>>();
                            if let Err(reason) =
                                super::rust_crate_context::macro_import_publications_are_current(
                                    pub_read,
                                    topology,
                                    &module,
                                    &prefix,
                                    import,
                                    Some(local_scope),
                                    &edition,
                                    &mut admitted,
                                )?
                            {
                                return Ok(Identity::Unknown(reason));
                            }
                        }
                    }
                    if !admitted(1) {
                        return Ok(unknown());
                    }
                    if !super::rust_crate_context::macro_publication_inputs_are_current(
                        pub_read,
                        topology,
                        &module,
                        super::rust_crate_context::MacroPublicationOwner::Import {
                            blob,
                            persisted_blob,
                            scope: i64::from(scope),
                            is_local,
                        },
                        bound_name,
                        namespace,
                        &mut admitted,
                    )? {
                        return Ok(unknown());
                    }
                    let prefixes = conn
                        .prepare_cached(super::rust_crate_context::IMPORT_MODULE_PREFIX_STARTS)?
                        .query_map(
                            params![
                                topology,
                                module,
                                persisted_blob,
                                scope,
                                bound_name,
                                namespace,
                                blob
                            ],
                            |row| {
                                Ok((
                                    row.get::<_, i64>(0)?,
                                    row.get::<_, String>(1)?,
                                    row.get::<_, String>(2)?,
                                ))
                            },
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    for (target, target_module, name) in prefixes {
                        if !admitted(1) {
                            return Ok(unknown());
                        }
                        if !super::rust_crate_context::macro_publication_module_is_current(
                            pub_read,
                            target,
                            &target_module,
                            &mut admitted,
                        )? {
                            return Ok(unknown());
                        }
                        let starts = super::rust_crate_context::published_module_starts(
                            conn,
                            target,
                            &target_module,
                            &name,
                            topology,
                            &module,
                        )?;
                        proved |= !starts.is_empty();
                        imported_modules.extend(starts);
                    }
                    if !proved {
                        let Some(is_value_only) =
                            super::rust_crate_context::imported_binding_is_value_only(
                                pub_read,
                                topology,
                                &module,
                                blob,
                                persisted_blob,
                                scope,
                                is_local,
                                bound_name,
                                &mut admitted,
                            )?
                        else {
                            return Ok(unknown());
                        };
                        value_only &= is_value_only;
                    }
                }
                if proved {
                    qualifier_binders += 1;
                    if qualifier_binders > 1 {
                        // Two explicit nearest-scope binders conflict even if
                        // their selected module routes reach one declaration.
                        return Ok(Identity::Unknown(Unknown::Ambiguous));
                    }
                }
                if !proved {
                    if value_only {
                        // A complete value-only use binds no path qualifier.
                        // Keep looking in the extern/type prelude instead.
                        continue;
                    }
                    return Ok(
                        if brokk_bifrost_rust::macro_matcher::rust_standard_macro_qualified_path(
                            &names,
                        )
                        .is_some()
                        {
                            Identity::Shadowed
                        } else {
                            Identity::NotStandard
                        },
                    );
                }
            }
            if primary_non_module_shadow && !import_starts.is_empty() && qualifier_binders == 0 {
                // The strictly inner `use` binder was value-only, so it did not
                // rebind the type-namespace root shadowed by an outer non-module item.
                return Ok(Identity::Shadowed);
            }
            // Follow the invocation's own selected module route. Import spelling
            // is not an endpoint: a facade or std itself can re-export a macro.
            if names.len() > 1 {
                let named_extent = if qualifier_binders != 0 {
                    nearest_root_use_scope.map(|(start, end)| end - start)
                } else {
                    None
                };
                let mut glob_extent = None;
                let mut glob_modules = BTreeSet::new();
                for &(extent, import) in &local_qualifier_globs {
                    if named_extent.is_some_and(|named| named <= extent)
                        || glob_extent.is_some_and(|nearest| nearest != extent)
                    {
                        break;
                    }
                    let routes = match super::rust_crate_context::selected_macro_glob_routes(
                        pub_read,
                        (topology, &module),
                        &path,
                        import,
                        &edition,
                        &mut admitted,
                    )? {
                        Ok(routes) => routes,
                        Err(reason) => return Ok(Identity::Unknown(reason)),
                    };
                    let roots = match super::rust_crate_context::local_glob_qualifier_starts(
                        pub_read,
                        routes,
                        names[0],
                        &mut admitted,
                    )? {
                        Ok(roots) => roots,
                        Err(reason) => return Ok(Identity::Unknown(reason)),
                    };
                    if !roots.is_empty() {
                        if primary_root_shadow {
                            return Ok(unknown());
                        }
                        glob_extent = Some(extent);
                        glob_modules.extend(roots);
                    }
                }
                let local_glob_root = glob_extent.is_some();
                let explicit_root = qualifier_binders != 0 || local_glob_root;
                if local_glob_root {
                    imported_modules = glob_modules;
                }
                let starts = if !explicit_root {
                    super::rust_crate_context::macro_invocation_module_starts(
                        pub_read,
                        topology,
                        &module,
                        &names[..names.len() - 1],
                        absolute,
                        &edition,
                        &mut admitted,
                    )?
                } else {
                    super::rust_crate_context::continue_macro_module_starts(
                        pub_read,
                        imported_modules,
                        &names[1..names.len() - 1],
                        topology,
                        &module,
                        &mut admitted,
                    )?
                };
                let starts = match starts {
                    Ok(starts) => starts,
                    Err(reason) => return Ok(Identity::Unknown(reason)),
                };
                let mut resolved = None;
                for (target, target_module) in starts {
                    // An indexed workspace crate has no sysroot provenance, even
                    // if its package or extern name is `std`/`core`/`alloc` (#14956).
                    // Only its exact custom source declaration may survive; if it
                    // does not export `member`, never fall through to Standard.
                    let noncanonical_standard_root = if target != topology
                        && matches!(names.first(), Some(&"std" | &"core" | &"alloc"))
                    {
                        if primary_root_shadow && !explicit_root {
                            // A block-local type-namespace item (e.g. `struct std;`)
                            // is not a module start, so it must still block an
                            // external standard crate route. An indexed block-local
                            // `mod std` resolves to `target == topology` instead.
                            return Ok(Identity::Shadowed);
                        }
                        !explicit_root
                    } else {
                        false
                    };
                    let proof = published_macro_identity(
                        pub_read,
                        target,
                        &target_module,
                        member,
                        topology,
                        &module,
                        PublishedMacroScope::Module,
                        &mut admitted,
                    )?;
                    if noncanonical_standard_root
                        && !matches!(
                            proof.as_ref().map(|proof| &proof.identity),
                            Some(Identity::SourceDefinition { .. } | Identity::Unknown(_))
                        )
                    {
                        // An alias of a standard root grants no standard exemption.
                        // Only its exact custom source declaration may survive.
                        return Ok(Identity::Shadowed);
                    }
                    if let Some(proof) = proof {
                        if resolved.as_ref().is_some_and(|previous| previous != &proof) {
                            return Ok(Identity::Unknown(Unknown::Ambiguous));
                        }
                        resolved = Some(proof);
                    }
                }
                if resolved.is_none() && local_glob_root {
                    return Ok(unknown());
                }
                if resolved.is_none() && explicit_root {
                    return Ok(
                        if brokk_bifrost_rust::macro_matcher::rust_standard_macro_qualified_path(
                            &names,
                        )
                        .is_some()
                        {
                            Identity::Shadowed
                        } else {
                            Identity::NotStandard
                        },
                    );
                }
                if let Some(proof) = resolved {
                    placement_declaration = proof.declaration;
                    match proof.identity {
                        Identity::Standard { owner, member } => {
                            exact_identity = Some((owner.as_str().to_owned(), member, true));
                        }
                        Identity::Shadowed
                            if proof.declaration.is_some_and(|key| key.0 == topology)
                                && brokk_bifrost_rust::macro_matcher::rust_standard_macro_qualified_path(
                                    &names,
                                )
                                .is_none() =>
                        {
                            return Ok(Identity::NotStandard);
                        }
                        other @ (Identity::NotStandard
                        | Identity::LocallyBound
                        | Identity::SourceDefinition { .. }
                        | Identity::Shadowed
                        | Identity::Unknown(_)) => return Ok(other),
                    }
                }
            }
            if names.len() > 1
                && exact_identity.is_none()
                && imported_standard.is_none()
                && brokk_bifrost_rust::macro_matcher::rust_standard_macro_qualified_path(&names)
                    .is_none()
            {
                // An unbound qualified member cannot borrow the caller's
                // unqualified macro-use or implicit prelude binding.
                return Ok(Identity::NotStandard);
            }
            let mut authority = InvocationAuthority {
                exact: exact_identity,
                lexical: None,
                prelude: None,
                root: None,
            };
            if authority.exact.is_none() {
                if primary_root_shadow {
                    return Ok(Identity::Shadowed);
                }
                let qualified_root = imported_standard
                    .as_ref()
                    .map(|(owner, _)| owner.as_str())
                    .or_else(|| {
                        brokk_bifrost_rust::macro_matcher::rust_standard_macro_qualified_path(
                            &names,
                        )
                        .map(|(owner, _)| owner)
                    });
                if absolute && kind == "detached" {
                    return Ok(Identity::Shadowed);
                }
                if let Some(owner) = qualified_root {
                    // An explicit non-standard Cargo dependency (workspace or
                    // registry) under that extern name shadows the language's
                    // sysroot crate (#14956). The calling crate's own target name
                    // does NOT bind itself into its own extern prelude.
                    match has_non_standard_dependency(conn, topology, owner, &mut admitted)? {
                        None => return Ok(unknown()),
                        Some(true) => return Ok(Identity::Shadowed),
                        Some(false) => {}
                    }
                    // The Rust 2015 fallback conservatively treats a visible glob
                    // as a possible crate-root binding, even without indexed exports.
                    if !absolute
                        && edition == "2015"
                        && imported_standard.is_none()
                        && imports
                            .iter()
                            .any(|import| import.import.binding_name().is_glob())
                    {
                        return Ok(Identity::Shadowed);
                    }
                    if absolute && edition == "2015" {
                        if !admitted(1) {
                            return Ok(unknown());
                        }
                        let glob = conn.prepare_cached(
                    "SELECT 1 FROM selected_rust_unit_summaries unit
                     JOIN temp.rust_unit_summary_placements placement ON placement.summary_id=unit.summary_id AND placement.module_path='crate'
                     JOIN temp.selected_unit_member_blobs member ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                     JOIN source_rust_import_targets imported ON imported.blob_id=member.blob_id AND imported.owner_module=''
                     WHERE unit.summary_id=?1 AND imported.is_glob AND imported.local_start IS NULL"
                )?.exists([topology])?;
                        if glob {
                            return Ok(Identity::Shadowed);
                        }
                    }
                    // Modern absolute roots still observe crate-root extern aliases.
                    if absolute && edition != "2015" {
                        if !admitted(1) {
                            return Ok(unknown());
                        }
                        let shadow = conn.prepare_cached(
                    "SELECT 1 FROM selected_rust_unit_summaries unit
                     CROSS JOIN temp.rust_unit_summary_placements placement ON placement.summary_id=unit.summary_id AND placement.module_path='crate'
                     CROSS JOIN temp.selected_unit_member_blobs member ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                     CROSS JOIN source_rust_import_targets imported ON imported.blob_id=member.blob_id AND imported.owner_module=''
                     WHERE unit.summary_id=?1 AND imported.is_extern_crate AND imported.bound_name=?2 AND imported.imported_name<>?2 AND imported.local_start IS NULL"
                )?.exists(params![topology,owner])?;
                        if shadow {
                            return Ok(Identity::Shadowed);
                        }
                    }
                    // A modern absolute path uses the extern prelude. Other paths
                    // must prove the selected module does not bind its crate root.
                    if !(absolute && edition != "2015") {
                        if !admitted(1) {
                            return Ok(unknown());
                        }
                        let root_module = if absolute { "crate" } else { &module };
                        let shadow = conn
                            .prepare_cached(super::rust_crate_context::PUBLISHED_EXPORT)?
                            .exists(params![
                                topology,
                                root_module,
                                "type",
                                owner,
                                topology,
                                root_module
                            ])?;
                        if shadow {
                            return Ok(Identity::Shadowed);
                        }
                        if absolute {
                            if !admitted(1) {
                                return Ok(unknown());
                            }
                            let prefixes = super::rust_crate_context::published_module_starts(
                                conn, topology, "crate", owner, topology, "crate",
                            )?;
                            if prefixes.len() > 1 {
                                return Ok(Identity::Unknown(Unknown::Ambiguous));
                            }
                            if !prefixes.is_empty() {
                                // Any indexed crate/module bound at the crate root
                                // is a workspace crate, never the language sysroot (#14956).
                                return Ok(Identity::Shadowed);
                            }
                            if !admitted(1) {
                                return Ok(unknown());
                            }
                            let external = conn.prepare_cached(super::rust_crate_context::EXTERNAL_BINDING)?
                        .exists(params![topology,"crate","type",owner,topology,"crate",
                            crate::analyzer::store::resolution_prepare::resolution_rows::namespace_code(ResolutionNamespace::Type)])?;
                            if external {
                                if !admitted(1) {
                                    return Ok(unknown());
                                }
                                // An unindexed root binder preserves std/core/alloc
                                // only when the parser facts name that crate directly.
                                let preserving: bool = conn.prepare_cached(
                            "SELECT COUNT(*)>0 AND MIN(imported.imported_name IS NOT NULL AND imported.imported_name=?2 AND NOT EXISTS(
                               SELECT 1 FROM source_rust_import_module_segments segment
                               WHERE segment.blob_id=imported.blob_id AND segment.import_ordinal=imported.ordinal))
                             FROM selected_rust_unit_summaries unit
                             CROSS JOIN temp.rust_unit_summary_placements placement
                               ON placement.summary_id=unit.summary_id AND placement.module_path='crate'
                             CROSS JOIN temp.selected_unit_member_blobs member
                               ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                             CROSS JOIN source_rust_import_targets imported
                               ON imported.blob_id=member.blob_id AND imported.owner_module=''
                             WHERE unit.summary_id=?1 AND imported.bound_name=?2 AND imported.local_start IS NULL"
                        )?.query_row(params![topology,owner], |row| row.get(0))?;
                                if !preserving {
                                    return Ok(Identity::Shadowed);
                                }
                            }
                            if !admitted(1) {
                                return Ok(unknown());
                            }
                            match super::rust_crate_context::published_inventory(
                                conn, topology, "crate", "type", owner, topology, "crate",
                            )? {
                                super::rust_crate_context::PublishedInventory::Current(details)
                                    if details.is_empty() => {}
                                _ => return Ok(unknown()),
                            }
                        }
                    }
                } else {
                    use super::rust_derive_helpers::{
                        MacroLookupAuthority as Lookup, invocation_macro_lookup_authority,
                    };
                    // Detached source ownership does not establish a Cargo macro
                    // prelude. The usage bridge refines a missing root's incomplete
                    // route reason through the existing forward route demand owner.
                    if kind == "detached" {
                        return Ok(Identity::Unknown(rootless_prelude()));
                    }
                    // The inherited prelude and its absence proof read
                    // publication rows from the same live crate root.
                    if !super::rust_crate_context::macro_publication_module_is_current(
                        pub_read,
                        topology,
                        "crate",
                        &mut admitted,
                    )? || !admitted(1)
                    {
                        return Ok(unknown());
                    }
                    let roots = conn
                        .prepare_cached(
                            "SELECT DISTINCT member.rel_path,mount.blob_oid,EXISTS(
                                 SELECT 1 FROM source_imports imported
                                 WHERE imported.blob_id=mount.blob_id AND imported.path_kind='extern_crate')
                             FROM selected_rust_unit_summaries unit
                             CROSS JOIN temp.rust_unit_summary_placements placement
                               ON placement.summary_id=unit.summary_id AND placement.module_path='crate'
                             CROSS JOIN temp.selected_unit_member_blobs member
                               ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                             CROSS JOIN temp.selected_resolution_mounts mount
                               ON mount.storage_language='rust' AND mount.persisted_relative_path=member.rel_path
                              AND (mount.blob_id=member.blob_id
                                   OR EXISTS(SELECT 1 FROM temp.selected_resolution_transient_placements transient
                                             WHERE transient.mount_ordinal=mount.mount_ordinal
                                               AND transient.summary_id=unit.summary_id
                                               AND transient.member_ordinal=member.member_ordinal
                                               AND transient.container_path=''))
                             WHERE unit.summary_id=?1 AND placement.source_kind='declared'
                               AND placement.scope_ordinal IS NOT NULL",
                        )?
                        .query_map([topology], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let [(root_path, root_oid, has_extern_crate)] = roots.as_slice() else {
                        return Ok(unknown());
                    };
                    if *has_extern_crate {
                        // The import projection retains only blanket macro-use.
                        // Check associated attributes on the exact root before
                        // treating inherited macro-use as fully enumerated.
                        let oid = git2::Oid::from_str(root_oid).expect("blob OID schema encoding");
                        if let Err(reason) = root_prelude(Path::new(root_path), oid) {
                            return Ok(Identity::Unknown(reason));
                        }
                    }
                    if !super::rust_crate_context::macro_publication_inputs_are_current(
                        pub_read,
                        topology,
                        &module,
                        super::rust_crate_context::MacroPublicationOwner::Module,
                        member,
                        "macro",
                        &mut admitted,
                    )? {
                        return Ok(unknown());
                    }
                    let mut module_globs_closed = true;
                    let mut direct_globs = None;
                    for import in imports.iter().filter(|import| {
                        matches!(
                            import.owner,
                            brokk_bifrost_rust::imports::RustImportOwner::Module { .. }
                        ) && import.import.binding_name().is_glob()
                    }) {
                        let Some(path) = &import.import.info.path else {
                            return Ok(unknown());
                        };
                        let prefix = path.segments.iter().map(String::as_str).collect::<Vec<_>>();
                        let closure =
                            if inner_glob_proof.is_none() && brokk_bifrost_rust::macro_matcher::rust_glob_cannot_shadow_prelude_macro(member) {
                                super::rust_crate_context::prelude_macro_import_publications_are_current(
                                pub_read, topology, &module, &prefix, import, &edition, &mut direct_globs, &mut admitted,
                            )?
                            } else {
                                super::rust_crate_context::macro_import_publications_are_current(
                                    pub_read,
                                    topology,
                                    &module,
                                    &prefix,
                                    import,
                                    None,
                                    &edition,
                                    &mut admitted,
                                )?
                            };
                        match closure {
                            Ok(closed) => module_globs_closed &= closed,
                            Err(reason) => return Ok(Identity::Unknown(reason)),
                        }
                    }
                    if let (Some(inner_glob), Some(textual)) =
                        (&inner_glob_proof, &textual_definition)
                    {
                        if !module_globs_closed {
                            return Ok(unknown());
                        }
                        // Module imports can conflict with a textual macro, but the
                        // macro-use and implicit preludes cannot outrank it. Check
                        // only the module's own bindings before deciding agreement.
                        if let Some(outer) = published_macro_identity(
                            pub_read,
                            topology,
                            &module,
                            member,
                            topology,
                            &module,
                            PublishedMacroScope::Module,
                            &mut admitted,
                        )? {
                            if outer.declaration.is_none() {
                                return Ok(outer.identity);
                            }
                            if &outer != inner_glob {
                                return Ok(Identity::Unknown(Unknown::Ambiguous));
                            }
                        }
                        placement_declaration = inner_glob.declaration;
                        return inner_glob.agree_with_textual_definition(
                            conn,
                            textual,
                            &mut admitted,
                        );
                    }
                    let mut prelude_external_glob = false;
                    authority.prelude = match invocation_macro_lookup_authority(
                        conn,
                        topology,
                        &module,
                        member,
                        &mut admitted,
                    )? {
                        Lookup::Present => {
                            match published_macro_identity(
                                pub_read,
                                topology,
                                &module,
                                member,
                                topology,
                                &module,
                                PublishedMacroScope::Invocation,
                                &mut admitted,
                            )? {
                                Some(proof) => {
                                    if let Some(inner_glob) = &inner_glob_proof {
                                        if proof.declaration.is_none() {
                                            Some(proof.identity)
                                        } else if &proof != inner_glob {
                                            Some(Identity::Unknown(Unknown::Ambiguous))
                                        } else {
                                            None
                                        }
                                    } else {
                                        placement_declaration = proof.declaration;
                                        let resolved = if let Some(textual) = &textual_definition {
                                            proof.agree_with_textual_definition(
                                                conn,
                                                textual,
                                                &mut admitted,
                                            )?
                                        } else {
                                            proof.identity
                                        };
                                        match resolved {
                                            Identity::Standard { owner, member } => {
                                                authority.exact =
                                                    Some((owner.as_str().to_owned(), member, true));
                                                None
                                            }
                                            other => Some(other),
                                        }
                                    }
                                }
                                None => Some(unknown()),
                            }
                        }
                        Lookup::External => {
                            Some(Identity::Unknown(Unknown::ExternalGlobInventoryUnavailable))
                        }
                        Lookup::Open => {
                            // Keep the shared glob owner's specific incomplete
                            // inventory cause. This only refines a refusal; it
                            // cannot turn an open binding into a standard proof.
                            for import in imports.iter().filter(|import| {
                                matches!(
                                    import.owner,
                                    brokk_bifrost_rust::imports::RustImportOwner::Module { .. }
                                ) && import.import.binding_name().is_glob()
                            }) {
                                let Some(path) = &import.import.info.path else {
                                    continue;
                                };
                                if let Some(identity) = qualified_glob_inventory_refusal(super::super::AnalyzerStore::rust_local_glob_name_absence_with_progress(
                                    conn, &selected_path_key(file), path.declaration_start_byte,
                                    &path.segments, brokk_bifrost_rust::graph_support::RustGlobNamespace::Macro,
                                    member, &mut admitted,
                                )?) {
                                    return Ok(identity);
                                }
                            }
                            Some(unknown())
                        }
                        lookup @ (Lookup::Absent | Lookup::PreludeExternalGlob) => {
                            prelude_external_glob = matches!(lookup, Lookup::PreludeExternalGlob);
                            // An absent name cannot use the prelude until every
                            // actual glob input has selected, closed authority.
                            if !module_globs_closed {
                                return Ok(unknown());
                            }
                            if inner_glob_proof.is_none()
                                && let Some((file, declaration)) = &textual_definition
                            {
                                return source_macro_identity(
                                    conn,
                                    file.clone(),
                                    *declaration,
                                    &mut admitted,
                                );
                            }
                            None
                        }
                    };
                    if inner_glob_proof.is_some()
                        && let Some(refusal) = authority.prelude
                    {
                        return Ok(refusal);
                    }
                    if let Some(inner_glob) = inner_glob_proof {
                        let controls = match selected_root_macro_prelude_for_glob(
                            conn,
                            topology,
                            "std",
                            &mut admitted,
                            root_prelude,
                        )? {
                            Ok(controls) => controls,
                            Err(reason) => return Ok(Identity::Unknown(reason)),
                        };
                        if controls.enabled {
                            match has_non_standard_dependency(conn, topology, "std", &mut admitted)?
                            {
                                None => return Ok(unknown()),
                                Some(true) if prelude_external_glob => {
                                    return Ok(Identity::Unknown(
                                        Unknown::ExternalGlobInventoryUnavailable,
                                    ));
                                }
                                Some(true) => return Ok(Identity::Shadowed),
                                Some(false) => {}
                            }
                        }
                        let tier =
                            brokk_bifrost_rust::macro_matcher::rust_implicit_macro_tier(member);
                        use brokk_bifrost_rust::macro_matcher::RustImplicitMacroTier as Tier;
                        let needs_module = matches!(tier, Tier::StdOnly | Tier::CorePrelude)
                            && !controls.no_core
                            && !controls.no_implicit_prelude
                            && !(tier == Tier::StdOnly && controls.no_std);
                        let module_prelude = if needs_module {
                            let Some(state) =
                                implicit_prelude(topology, &module, &path, &mut admitted)?
                            else {
                                return Ok(unknown());
                            };
                            state
                        } else {
                            brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Enabled
                        };
                        let binds = match implicit_macro_binding(
                            macro_root_state(&controls),
                            module_prelude,
                            tier,
                        ) {
                            Some(binds) => binds,
                            None => return Ok(unknown()),
                        };
                        // The unindexed external glob is discharged only by an
                        // active prelude binding of this name.
                        if prelude_external_glob && !binds {
                            return Ok(Identity::Unknown(
                                Unknown::ExternalGlobInventoryUnavailable,
                            ));
                        }
                        placement_declaration = inner_glob.declaration;
                        if binds {
                            return Ok(Identity::Unknown(Unknown::Ambiguous));
                        }
                        return Ok(inner_glob.identity);
                    }
                    if authority.prelude.is_none() {
                        let controls = match selected_root_macro_prelude(
                            conn,
                            topology,
                            "std",
                            &mut admitted,
                            root_prelude,
                        )? {
                            Ok(controls) => controls,
                            Err(reason) => return Ok(Identity::Unknown(reason)),
                        };
                        if !controls.enabled {
                            authority.prelude = Some(Identity::Unknown(Unknown::PreludeDisabled));
                        }
                    }
                    if authority.prelude.is_none() {
                        match has_non_standard_dependency(conn, topology, "std", &mut admitted)? {
                            None => return Ok(unknown()),
                            Some(true) => authority.prelude = Some(Identity::Shadowed),
                            Some(false) => {}
                        }
                    }
                    if authority.prelude.is_none()
                        && (prelude != "std"
                            || !brokk_bifrost_rust::syntax::rust_implicit_prelude_contains_type(
                                root,
                                syntax.source,
                                "String",
                            )
                            || syntax.primary_tree.is_some_and(|primary| {
                                !brokk_bifrost_rust::syntax::rust_implicit_prelude_contains_type(
                                    primary.root_node(),
                                    syntax.source,
                                    "String",
                                )
                            }))
                    {
                        authority.prelude = Some(Identity::Unknown(Unknown::PreludeDisabled));
                    }
                    if prelude_external_glob && authority.prelude.is_some() {
                        return Ok(Identity::Unknown(Unknown::ExternalGlobInventoryUnavailable));
                    }
                }
            }
            Ok(certify_standard_macro(&names, &authority))
        })()?;
        let identity = if matches!(&identity, Identity::Standard { member: resolved, .. } if resolved.as_str() != member)
        {
            // An indexed crate's spelling does not prove sysroot provenance.
            // Keep the established same-name trust boundary, but a rename
            // cannot acquire a standard model through its resolved spelling.
            let endpoint = PublishedMacroIdentity {
                identity,
                declaration: placement_declaration,
            };
            match endpoint.source_definition(conn, &mut admitted)? {
                RustSelectedBuildOutcome::Ready(Some((file, declaration))) => {
                    source_macro_identity(conn, file, declaration, &mut admitted)?
                }
                RustSelectedBuildOutcome::Ready(None) | RustSelectedBuildOutcome::Stopped => {
                    return Ok(unknown());
                }
            }
        } else {
            identity
        };
        let placement_declaration =
            matches!(identity, Identity::Standard { .. }).then_some(placement_declaration);
        if selected.as_ref().is_some_and(|previous| {
            previous != &identity || selected_declaration != placement_declaration
        }) {
            // Competing endpoints inside one placement retain Ambiguous.
            // Different selected placements prove no single shared identity;
            // this is incomplete rather than an ambiguous single Rust scope.
            return Ok(unknown());
        }
        selected = Some(identity);
        selected_declaration = placement_declaration;
    }
    if !admitted(0) {
        return Ok(unknown());
    }
    Ok(selected.expect("nonempty selected placements"))
}

#[derive(Default)]
struct UnqualifiedNamedScope<'a> {
    by_start: std::collections::BTreeMap<
        usize,
        Vec<&'a brokk_bifrost_rust::imports::RustProjectedImport>,
    >,
    has_opaque: bool,
}

impl<'a> UnqualifiedNamedScope<'a> {
    fn is_empty(&self) -> bool {
        self.by_start.is_empty() && !self.has_opaque
    }

    fn push(&mut self, import: &'a brokk_bifrost_rust::imports::RustProjectedImport) {
        if let Some(path) = &import.import.info.path {
            self.by_start
                .entry(path.declaration_start_byte)
                .or_default()
                .push(import);
        } else {
            self.has_opaque = true;
        }
    }
}

#[derive(Default)]
struct UnqualifiedLocalScope<'a> {
    named: UnqualifiedNamedScope<'a>,
    globs: Vec<&'a brokk_bifrost_rust::imports::RustProjectedImport>,
}

enum UnqualifiedScopeOutcome {
    Resolved(PublishedMacroIdentity),
    Terminal(StandardMacroIdentity),
    Absent,
}

#[allow(clippy::too_many_arguments)]
fn resolve_unqualified_named_imports(
    pub_read: super::rust_crate_context::MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    path: &str,
    edition: &str,
    member: &str,
    named_scope: &UnqualifiedNamedScope<'_>,
    has_textual_definition: bool,
    root: tree_sitter::Node<'_>,
    source: &str,
    admitted: &mut dyn FnMut(usize) -> bool,
) -> Result<UnqualifiedScopeOutcome> {
    use StandardMacroIdentity as Identity;
    use StandardMacroIdentityUnknown as Unknown;

    if named_scope.has_opaque {
        return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Shadowed));
    }

    let conn = pub_read.conn;
    let unknown = || Identity::Unknown(Unknown::Unresolved);
    let mut imported_proof: Option<PublishedMacroIdentity> = None;

    for (&start, matched_imports) in &named_scope.by_start {
        let mut written_macro_prefixes = Vec::new();
        let mut has_local_import = false;
        for &import in matched_imports {
            let import_path = import
                .import
                .info
                .path
                .as_ref()
                .expect("matched import path");
            let prefix_len = import_path.segments.len().saturating_sub(1);
            let prefix = import_path.segments[..prefix_len]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let is_local_import = matches!(
                import.owner,
                brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { .. }
            );
            has_local_import |= is_local_import;
            if let Some(imported_name) = import_path.segments.last().map(String::as_str) {
                written_macro_prefixes.push((
                    prefix.clone(),
                    imported_name,
                    import.import.info.is_global,
                    is_local_import,
                ));
            }
            if !is_local_import
                && let Err(reason) =
                    super::rust_crate_context::macro_import_publications_are_current(
                        pub_read, topology, module, &prefix, import, None, edition, admitted,
                    )?
            {
                return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Unknown(reason)));
            }
        }
        if !admitted(1) {
            return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
        }
        let scopes = conn
            .prepare_cached(
                "SELECT DISTINCT mount.blob_id,imported.native_scope,placement.placement_blob,imported.local_start IS NOT NULL,
                        cr_cfg(imported.cfg_condition,json(context.cfg_atoms))
                 FROM temp.selected_resolution_mounts mount
                 JOIN selected_rust_container_placements placement
                   ON placement.mount_ordinal=mount.mount_ordinal AND placement.summary_id=?4 AND placement.container_path=?5
                 JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=placement.summary_id
                 JOIN source_rust_import_targets imported ON imported.blob_id=mount.blob_id
                 JOIN source_imports source ON source.blob_id=imported.blob_id AND source.import_id=imported.source_import_id
                 WHERE mount.storage_language='rust' AND mount.persisted_relative_path=?1
                   AND source.declaration_start_byte=?2 AND imported.bound_name=?3",
            )?
            .query_map(params![path, start, member, topology, module], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<u32>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if has_local_import
            && !scopes
                .iter()
                .any(|(_, scope, _, is_local, _)| *is_local && scope.is_some())
        {
            return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
        }
        let mut proved = false;
        let mut closed_macro_absence = !scopes.is_empty();
        for (blob, scope, persisted_blob, is_local, cfg_state) in scopes {
            if cfg_state == -1 {
                return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
            }
            let Some(scope) = scope else {
                closed_macro_absence = false;
                continue;
            };
            let local_scope =
                is_local.then_some(super::rust_crate_context::MacroImportLocalScope {
                    blob,
                    persisted_blob,
                    scope: i64::from(scope),
                });
            if let Some(local_scope) = local_scope {
                for &import in matched_imports {
                    if !matches!(
                        import.owner,
                        brokk_bifrost_rust::imports::RustImportOwner::LocalOnly { .. }
                    ) {
                        continue;
                    }
                    let import_path = import
                        .import
                        .info
                        .path
                        .as_ref()
                        .expect("matched import path");
                    let prefix_len = import_path.segments.len().saturating_sub(1);
                    let prefix = import_path.segments[..prefix_len]
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    if let Err(reason) =
                        super::rust_crate_context::macro_import_publications_are_current(
                            pub_read,
                            topology,
                            module,
                            &prefix,
                            import,
                            Some(local_scope),
                            edition,
                            admitted,
                        )?
                    {
                        return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Unknown(reason)));
                    }
                }
            }
            if !admitted(1) {
                return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
            }
            if !super::rust_crate_context::macro_publication_inputs_are_current(
                pub_read,
                topology,
                module,
                super::rust_crate_context::MacroPublicationOwner::Import {
                    blob,
                    persisted_blob,
                    scope: i64::from(scope),
                    is_local,
                },
                member,
                "macro",
                admitted,
            )? {
                return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
            }
            let prefixes = conn
                .prepare_cached(super::rust_crate_context::IMPORT_MODULE_PREFIX_STARTS)?
                .query_map(
                    params![
                        topology,
                        module,
                        persisted_blob,
                        scope,
                        member,
                        "macro",
                        blob
                    ],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut scope_proved_macro = false;
            // Routes are keyed by (module, scope, bound name, namespace), not
            // by import start, and exist only for macro bindings. A
            // function-only import therefore has an empty route set, and so
            // does an unresolved `use ext::println;`. Emptiness proves
            // nothing: absence rests on every written prefix below resolving
            // to an indexed module whose macro binding for the name is closed
            // and current (#15965, #16151).
            let mut scope_proved_absence = true;
            for (target, target_module, name) in prefixes {
                let proof = published_macro_identity(
                    pub_read,
                    target,
                    &target_module,
                    &name,
                    topology,
                    module,
                    PublishedMacroScope::Module,
                    admitted,
                )?;
                scope_proved_absence &= proof.is_none();
                if let Some(proof) = proof {
                    if proof.declaration.is_none() {
                        return Ok(UnqualifiedScopeOutcome::Terminal(proof.identity));
                    }
                    if imported_proof
                        .as_ref()
                        .is_some_and(|previous| previous != &proof)
                    {
                        return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Unknown(
                            Unknown::Ambiguous,
                        )));
                    }
                    imported_proof = Some(proof);
                    proved = true;
                    scope_proved_macro = true;
                }
            }
            // Inactive `#[cfg]` imports stay closed-shadowed (#15550).
            if cfg_state != 1 {
                closed_macro_absence = false;
            }
            closed_macro_absence &= scope_proved_absence;
            if scope_proved_macro || closed_macro_absence {
                // `IMPORT_MODULE_PREFIX_STARTS` flattens through re-exports
                // to the terminal defining crate; also verify that the
                // written source module's binding for the imported name
                // (resolved in the import's own lexical scope, falling back
                // to the importing binding's own completeness when the
                // prefix yields no module start) is complete so an open
                // intermediate facade cannot be erased (#14620, #15491).
                // A failed check refuses a proved macro; for an absence it
                // only means this import cannot be skipped. An absence holds
                // only if every written prefix of this scope resolves to an
                // indexed module whose macro binding for the name is closed,
                // and that module and its transitive glob providers are
                // current and closed. The resolves-nowhere fallback below
                // (the import's own completeness) is accepted only when a
                // macro is proved.
                // A refusal is a semantic answer from the checks below: they
                // cannot prove an absence, so this import is not skipped. An
                // incomplete walk (budget, cancellation, stale publication
                // data) reaches here as an Unknown reason instead and must
                // fail closed with it.
                let mut absence_refused = false;
                let open_reason: Option<Identity> = 'closure: {
                    if written_macro_prefixes.is_empty() {
                        absence_refused = true;
                        break 'closure None;
                    }
                    let mut checked_prefix = false;
                    for (prefix, imported_name, is_global, prefix_is_local) in
                        &written_macro_prefixes
                    {
                        if *prefix_is_local != is_local {
                            continue;
                        }
                        checked_prefix = true;
                        let starts = match super::rust_crate_context::macro_import_module_starts(
                            pub_read,
                            topology,
                            module,
                            prefix,
                            *is_global,
                            local_scope,
                            edition,
                            admitted,
                        )? {
                            Ok(starts) => starts,
                            Err(reason) => {
                                break 'closure Some(Identity::Unknown(reason));
                            }
                        };
                        if starts.is_empty() {
                            if !scope_proved_macro {
                                // The import's own completeness stands in for
                                // a prefix that resolves nowhere only when a
                                // macro is proved; it cannot prove that an
                                // unresolved import binds none.
                                absence_refused = true;
                                break 'closure None;
                            }
                            if !admitted(1) {
                                return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                            }
                            let import_closed = if is_local {
                                conn.prepare_cached(
                                    super::rust_crate_context::PUBLISHED_MACRO_LOCAL_BINDING_COMPLETE,
                                )?
                                .query_row(
                                    params![topology, module, persisted_blob, scope, member],
                                    |row| row.get::<_, Option<bool>>(0),
                                )?
                            } else {
                                conn.prepare_cached(
                                    super::rust_crate_context::PUBLISHED_MACRO_OWN_BINDING_COMPLETE,
                                )?
                                .query_row(params![topology, module, member], |row| {
                                    row.get::<_, bool>(0)
                                })
                                .optional()?
                            };
                            if import_closed != Some(true) {
                                break 'closure Some(unknown());
                            }
                        } else {
                            // A block-local import's own binding completeness
                            // is required to certify a proved macro (#14620,
                            // #15491). It is scope-level: the persisted local
                            // owner is shared by every import in the native
                            // scope, so a sibling open glob leaves it open and
                            // would refuse an otherwise closed function-only
                            // named import, erasing #15799's same-scope
                            // GlobVsOuter unknown. An absence instead proves
                            // the written prefix's macro binding closed and
                            // current below, and the start-module check above
                            // catches a macro binding that contradicts the
                            // empty route set.
                            if is_local && scope_proved_macro {
                                if !admitted(1) {
                                    return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                                }
                                let local_closed = conn
                                    .prepare_cached(
                                        super::rust_crate_context::PUBLISHED_MACRO_LOCAL_BINDING_COMPLETE,
                                    )?
                                    .query_row(
                                        params![topology, module, persisted_blob, scope, member],
                                        |row| row.get::<_, Option<bool>>(0),
                                    )?;
                                if local_closed != Some(true) {
                                    // `SOURCE_OPEN_SQL` can open an import rooted at
                                    // `std`/`core`/`alloc` (for example when no live
                                    // selected dependency backs that root), leaving the
                                    // local name certificate incomplete although the
                                    // prefix resolved only to foreign crates. Accept
                                    // that case only when every matching local owner is
                                    // closed, no other macro blocker applies to
                                    // `member` or owner-wide `''`, and every matching
                                    // gap is the external boundary for exactly this
                                    // import path.
                                    let indexed_sysroot_prefix = matches!(
                                        prefix.first().copied(),
                                        Some("std" | "core" | "alloc")
                                    ) && starts
                                        .iter()
                                        .all(|(start_topology, _)| *start_topology != topology);
                                    if !indexed_sysroot_prefix {
                                        break 'closure Some(unknown());
                                    }
                                    if !admitted(1) {
                                        return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                                    }
                                    let expected_import_path = serde_json::to_string(
                                        &prefix
                                            .iter()
                                            .copied()
                                            .chain(std::iter::once(*imported_name))
                                            .collect::<Vec<_>>(),
                                    )
                                    .expect("import path is strings");
                                    let owner_unblocked = conn
                                        .prepare_cached(
                                            super::rust_crate_context::PUBLISHED_MACRO_LOCAL_OWNER_UNBLOCKED,
                                        )?
                                        .query_row(
                                            params![
                                                topology,
                                                module,
                                                persisted_blob,
                                                scope,
                                                member,
                                                expected_import_path
                                            ],
                                            |row| row.get::<_, Option<bool>>(0),
                                        )?;
                                    if owner_unblocked != Some(true) {
                                        break 'closure Some(unknown());
                                    }
                                }
                            }
                            // The persisted closure flag and a route's terminal
                            // module cannot see a provider that a transient edit
                            // now gives this name a macro binding (a stale
                            // negative, or a stale unique endpoint that should be
                            // ambiguous). Validate each start module, its
                            // transitive glob providers and the named re-exports
                            // of the name. Only an absence also needs every
                            // provider selected and closed: a proved macro keeps
                            // the binding certificate's override.
                            match super::rust_crate_context::macro_publication_targets_are_current(
                                pub_read,
                                starts.clone(),
                                true,
                                Some(imported_name),
                                admitted,
                            )? {
                                Ok(closed) => {
                                    if !closed && !scope_proved_macro {
                                        break 'closure Some(unknown());
                                    }
                                }
                                Err(reason) => {
                                    break 'closure Some(Identity::Unknown(reason));
                                }
                            }
                            for (start_topology, start_module) in starts {
                                if !scope_proved_macro
                                    && let Some(proof) = published_macro_identity(
                                        pub_read,
                                        start_topology,
                                        &start_module,
                                        imported_name,
                                        topology,
                                        module,
                                        PublishedMacroScope::Module,
                                        admitted,
                                    )?
                                {
                                    // A start module that binds the name as a
                                    // macro contradicts an empty route set.
                                    return Ok(UnqualifiedScopeOutcome::Terminal(
                                        if proof.declaration.is_none() {
                                            proof.identity
                                        } else {
                                            unknown()
                                        },
                                    ));
                                }
                                if !published_macro_binding_is_closed(
                                    conn,
                                    start_topology,
                                    &start_module,
                                    imported_name,
                                    PublishedMacroScope::Module,
                                    admitted,
                                )? {
                                    break 'closure Some(unknown());
                                }
                            }
                        }
                    }
                    if !checked_prefix {
                        absence_refused = true;
                        break 'closure None;
                    }
                    None
                };
                if absence_refused {
                    if scope_proved_macro {
                        return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                    }
                    // A block-local type item may be an unmodeled
                    // container, so its missing route cannot prove that
                    // the named import is a nonstandard macro.
                    if is_local
                        && written_macro_prefixes.iter().any(|(prefix, _, absolute, local)| {
                            *local && !*absolute && prefix.first().is_some_and(|head| {
                                let shadow = brokk_bifrost_rust::macro_matcher::rust_macro_primary_root_shadow(
                                    root, source, start, head,
                                );
                                shadow.mod_shadow || shadow.non_module_scope.is_some()
                            })
                        })
                    {
                        return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                    }
                    closed_macro_absence = false;
                } else if let Some(open_reason) = open_reason {
                    // The shared closure did not complete. For a proved macro
                    // its reason is the answer. For an absence the walk never
                    // established that the name is unshadowed: budget
                    // exhaustion, cancellation or stale publication data all
                    // arrive here as Unknown, so fail closed with that reason
                    // rather than converting an unproven absence into
                    // Shadowed.
                    return Ok(UnqualifiedScopeOutcome::Terminal(open_reason));
                }
            }
        }
        if !proved {
            if closed_macro_absence {
                continue;
            }
            if has_textual_definition {
                return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
            }
            return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Shadowed));
        }
    }

    Ok(match imported_proof {
        Some(proof) => UnqualifiedScopeOutcome::Resolved(proof),
        None => UnqualifiedScopeOutcome::Absent,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_unqualified_local_globs(
    pub_read: super::rust_crate_context::MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    path: &str,
    edition: &str,
    member: &str,
    globs: &[&brokk_bifrost_rust::imports::RustProjectedImport],
    admitted: &mut dyn FnMut(usize) -> bool,
) -> Result<UnqualifiedScopeOutcome> {
    use StandardMacroIdentity as Identity;
    use StandardMacroIdentityUnknown as Unknown;
    use brokk_bifrost_rust::graph_support::{RustGlobNameAbsence as Absence, RustGlobNamespace};

    let conn = pub_read.conn;
    let unknown = || Identity::Unknown(Unknown::Unresolved);
    let mut glob_proof: Option<PublishedMacroIdentity> = None;
    let mut glob_prefix_uncertified = false;

    for &import in globs {
        let Some(import_path) = &import.import.info.path else {
            return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
        };
        if !admitted(1) {
            return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
        }
        let segments =
            serde_json::to_string(&import_path.segments).expect("import path is strings");
        let cfg_states = conn
            .prepare_cached(
                "SELECT DISTINCT cr_cfg(imported.cfg_condition, json(context.cfg_atoms))
                 FROM temp.selected_resolution_mounts AS mount
                 JOIN selected_rust_container_placements AS placement
                   ON placement.mount_ordinal=mount.mount_ordinal
                  AND placement.summary_id=?1
                  AND placement.container_path=?2
                 JOIN main.rust_resolution_unit_summary_contexts AS context
                   ON context.summary_id=placement.summary_id
                 JOIN source_rust_import_targets AS imported
                   ON imported.blob_id=mount.blob_id
                  AND imported.is_glob=1
                  AND imported.local_start IS NOT NULL
                 JOIN source_imports AS source
                   ON source.blob_id=imported.blob_id
                  AND source.import_id=imported.source_import_id
                 WHERE mount.storage_language='rust'
                   AND mount.persisted_relative_path=?3
                   AND source.declaration_start_byte=?4
                   AND json((SELECT json_group_array(segment ORDER BY ordinal)
                             FROM source_import_segments
                             WHERE blob_id=source.blob_id AND import_id=source.import_id))=json(?5)",
            )?
            .query_map(
                params![
                    topology,
                    module,
                    path,
                    import_path.declaration_start_byte,
                    segments
                ],
                |row| row.get::<_, i64>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if cfg_states.contains(&-1) {
            return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
        }
        if !cfg_states.is_empty() && cfg_states.iter().all(|&state| state == 0) {
            continue;
        }
        let super::rust_crate_context::SelectedMacroGlobRoutes {
            closed: glob_closed,
            prefix_certified,
            routes,
        } = match super::rust_crate_context::selected_macro_glob_routes(
            pub_read,
            (topology, module),
            path,
            import,
            edition,
            admitted,
        )? {
            Ok(routes) => routes,
            Err(reason) => return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Unknown(reason))),
        };
        match super::rust_crate_context::local_glob_name_absence_for_routes(
            conn,
            &routes,
            RustGlobNamespace::Macro,
            member,
            admitted,
        )? {
            Absence::ClosedAbsent => {
                if !glob_closed {
                    return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                }
            }
            Absence::Present => {
                let mut proved = false;
                // One shared file can belong to several Cargo targets.
                // Only this placement can authorize its endpoint.
                for (requester, requester_module, target, target_module, _) in routes {
                    let (Some(requester_module), Some(target), Some(target_module)) =
                        (requester_module, target, target_module)
                    else {
                        return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                    };
                    if let Some(proof) = published_macro_identity(
                        pub_read,
                        target,
                        &target_module,
                        member,
                        requester,
                        &requester_module,
                        PublishedMacroScope::Module,
                        admitted,
                    )? {
                        if proof.declaration.is_none() {
                            return Ok(UnqualifiedScopeOutcome::Terminal(proof.identity));
                        }
                        if glob_proof
                            .as_ref()
                            .is_some_and(|previous| previous != &proof)
                        {
                            return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Unknown(
                                Unknown::Ambiguous,
                            )));
                        }
                        proved = true;
                        glob_prefix_uncertified |= !prefix_certified;
                        glob_proof = Some(proof);
                    }
                }
                if !proved {
                    return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                }
            }
            Absence::Incomplete => return Ok(UnqualifiedScopeOutcome::Terminal(unknown())),
            Absence::ExternalGlobInventoryUnavailable | Absence::SelectedGlobRouteMissing => {
                // A valid-code standard-prelude macro cannot be shadowed by a
                // glob-imported macro, so an unindexed external glob keeps the
                // prelude candidate open (#16450). `panic` is excluded because
                // rustc's panic hack may select the glob-imported macro.
                if brokk_bifrost_rust::macro_matcher::rust_glob_cannot_shadow_prelude_macro(member)
                {
                    if !admitted(1) {
                        return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
                    }
                    let is_unindexed_external: bool = conn
                        .prepare_cached(super::rust_crate_context::PRELUDE_LOCAL_EXTERNAL_GLOB)?
                        .query_row(
                            params![
                                topology,
                                module,
                                path,
                                import_path.declaration_start_byte,
                                segments
                            ],
                            |row| row.get(0),
                        )?;
                    if is_unindexed_external {
                        continue;
                    }
                }
                return Ok(UnqualifiedScopeOutcome::Terminal(Identity::Unknown(
                    Unknown::ExternalGlobInventoryUnavailable,
                )));
            }
        }
    }
    if glob_prefix_uncertified {
        return Ok(UnqualifiedScopeOutcome::Terminal(unknown()));
    }
    Ok(match glob_proof {
        Some(proof) => UnqualifiedScopeOutcome::Resolved(proof),
        None => UnqualifiedScopeOutcome::Absent,
    })
}

#[derive(Clone, PartialEq, Eq)]
struct PublishedMacroIdentity {
    identity: StandardMacroIdentity,
    // Target unit topology, selected blob, source site, native declaration.
    // Two routes to one declaration agree; two versions of std do not.
    declaration: Option<(i64, i64, Option<u32>, Option<u32>)>,
}

type MacroSourceDefinition = (PathBuf, SourceDeclarationId);

/// Pin a canonical declaration to the same immutable selected mount that proved it.
fn source_macro_identity(
    conn: &rusqlite::Connection,
    file: PathBuf,
    declaration: SourceDeclarationId,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<StandardMacroIdentity> {
    let unknown = || StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Unresolved);
    if !charge(1) {
        return Ok(unknown());
    }
    let oid: Option<String> = conn
        .prepare_cached(
            "SELECT blob_oid FROM temp.selected_resolution_mounts
         WHERE storage_language='rust' AND persisted_relative_path=?1",
        )?
        .query_row([selected_path_key(&file)], |row| row.get(0))
        .optional()?;
    let Some(oid) = oid else {
        return Ok(unknown());
    };
    let source_oid = git2::Oid::from_str(&oid).map_err(|error| {
        StoreError::corrupt(format!("invalid selected Rust source OID: {error}"))
    })?;
    Ok(StandardMacroIdentity::SourceDefinition {
        file,
        source_oid,
        declaration,
    })
}

impl PublishedMacroIdentity {
    fn source_definition(
        &self,
        conn: &rusqlite::Connection,
        charge: &mut dyn FnMut(usize) -> bool,
    ) -> Result<RustSelectedBuildOutcome<Option<MacroSourceDefinition>>> {
        if let StandardMacroIdentity::SourceDefinition {
            file, declaration, ..
        } = &self.identity
        {
            // This endpoint already carries the canonical bridge; do not query it twice.
            return Ok(RustSelectedBuildOutcome::Ready(Some((
                file.clone(),
                *declaration,
            ))));
        }
        let Some((topology, blob, site, declaration)) = self.declaration else {
            return Ok(RustSelectedBuildOutcome::Ready(None));
        };
        if !charge(1) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        };
        // Read the exact selected source bridge of the endpoint already proved
        // by the publication owner; never choose a declaration by its spelling.
        let mut sources = conn
            .prepare_cached(
                "SELECT DISTINCT mount.persisted_relative_path,bridge.declaration_id
             FROM temp.selected_resolution_mounts mount
             JOIN selected_rust_container_placements placement
               ON placement.mount_ordinal=mount.mount_ordinal AND placement.summary_id=?1
             JOIN source_native_declaration_bridges bridge ON bridge.blob_id=mount.blob_id
             WHERE mount.storage_language='rust' AND mount.blob_id=?2
               AND (bridge.source_site=?3 OR bridge.declaration_id=?4)",
            )?
            .query_map(params![topology, blob, site, declaration], |row| {
                Ok((
                    PathBuf::from(row.get::<_, String>(0)?),
                    SourceDeclarationId::new(row.get(1)?),
                ))
            })?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        Ok(RustSelectedBuildOutcome::Ready(
            (sources.len() == 1).then(|| sources.pop_first().expect("one source bridge")),
        ))
    }

    /// A macro-use definition and a path binding agree only at the same
    /// canonical source declaration. A different definition is Rust's E0659.
    fn agree_with_textual_definition(
        &self,
        conn: &rusqlite::Connection,
        textual: &MacroSourceDefinition,
        charge: &mut dyn FnMut(usize) -> bool,
    ) -> Result<StandardMacroIdentity> {
        use StandardMacroIdentity as Identity;
        use StandardMacroIdentityUnknown as Unknown;
        if let Identity::Unknown(_) = self.identity {
            return Ok(self.identity.clone());
        }
        let RustSelectedBuildOutcome::Ready(Some(source)) = self.source_definition(conn, charge)?
        else {
            return Ok(Identity::Unknown(Unknown::Unresolved));
        };
        if &source == textual {
            source_macro_identity(conn, source.0, source.1, charge)
        } else {
            Ok(Identity::Unknown(Unknown::Ambiguous))
        }
    }
}

impl From<StandardMacroIdentity> for PublishedMacroIdentity {
    fn from(identity: StandardMacroIdentity) -> Self {
        Self {
            identity,
            declaration: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PublishedMacroScope {
    Module,
    Invocation,
}

impl PublishedMacroScope {
    fn export_sql(self) -> &'static str {
        match self {
            Self::Module => super::rust_crate_context::PUBLISHED_MODULE_EXPORT,
            Self::Invocation => super::rust_crate_context::INVOCATION_MACRO_EXPORT,
        }
    }
}

/// Whether the published macro binding is closed for `name` in `scope`.
/// Returns `Ok(false)` when budget stops, when the own module's binding is
/// incomplete, or (for bare invocations) when any active or cfg-unknown
/// crate-root `#[macro_use] extern crate` provider is unindexed, unplaced, or
/// open for `name`.
fn published_macro_binding_is_closed(
    conn: &rusqlite::Connection,
    topology: i64,
    module: &str,
    name: &str,
    scope: PublishedMacroScope,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<bool> {
    if !charge(1) {
        return Ok(false);
    }
    let own_closed = conn
        .prepare_cached(super::rust_crate_context::PUBLISHED_MACRO_OWN_BINDING_COMPLETE)?
        .query_row(params![topology, module, name], |row| row.get::<_, bool>(0))
        .optional()?;
    if own_closed != Some(true) {
        return Ok(false);
    }
    if scope == PublishedMacroScope::Invocation {
        if !charge(1) {
            return Ok(false);
        }
        let prelude_closed: bool = conn
            .prepare_cached(super::rust_crate_context::PUBLISHED_MACRO_PRELUDE_COMPLETE)?
            .query_row(params![topology, name], |row| row.get(0))?;
        if !prelude_closed {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Read the selected declaration behind a published macro binding once for
/// named imports, qualified calls and globs. Published workspace endpoints
/// never carry sysroot provenance, so they certify a canonical source
/// definition or `Shadowed` rather than a compiler-owned standard macro.
#[allow(clippy::too_many_arguments)]
fn published_macro_identity(
    pub_read: super::rust_crate_context::MacroPublicationRead<'_>,
    topology: i64,
    module: &str,
    name: &str,
    requester_topology: i64,
    requester_module: &str,
    scope: PublishedMacroScope,
    charge: &mut dyn FnMut(usize) -> bool,
) -> Result<Option<PublishedMacroIdentity>> {
    use brokk_bifrost_rust::macro_matcher::{
        StandardMacroIdentity as Identity, StandardMacroIdentityUnknown as Unknown,
    };
    let conn = pub_read.conn;
    let unknown = || Some(Identity::Unknown(Unknown::Unresolved).into());
    if !charge(1) {
        return Ok(unknown());
    }
    if !super::rust_crate_context::macro_publication_module_is_current(
        pub_read, topology, module, charge,
    )? {
        return Ok(unknown());
    }
    if !super::rust_crate_context::macro_publication_inputs_are_current(
        pub_read,
        topology,
        module,
        super::rust_crate_context::MacroPublicationOwner::Module,
        name,
        "macro",
        charge,
    )? {
        return Ok(unknown());
    }
    let single_endpoint = {
        let mut statement = conn.prepare_cached(scope.export_sql())?;
        let mut rows = statement.query(params![
            topology,
            module,
            "macro",
            name,
            requester_topology,
            requester_module
        ])?;
        if let Some(endpoint) = rows.next()? {
            let blob = endpoint.get::<_, i64>(0)?;
            let site = endpoint.get::<_, Option<u32>>(1)?;
            let target = endpoint.get::<_, i64>(2)?;
            let declaration = endpoint.get::<_, Option<u32>>(5)?;
            let unplaced = endpoint.get::<_, Option<String>>(6)?.is_some();
            if unplaced {
                return Ok(unknown());
            }
            if rows.next()?.is_some() {
                return Ok(Some(Identity::Unknown(Unknown::Ambiguous).into()));
            }
            Some((blob, site, target, declaration))
        } else {
            None
        }
    };
    let Some((blob, site, target, declaration)) = single_endpoint else {
        return Ok(
            if published_macro_binding_is_closed(conn, topology, module, name, scope, charge)? {
                None
            } else {
                unknown()
            },
        );
    };
    // Require the binding (and active macro-use prelude for bare invocations)
    // to be complete even when one branch supplied a single known endpoint, so
    // an open glob or unindexed macro-use dependency cannot be erased (#14620).
    if !published_macro_binding_is_closed(conn, topology, module, name, scope, charge)? {
        return Ok(unknown());
    }
    let proof = |identity| PublishedMacroIdentity {
        identity,
        declaration: Some((target, blob, site, declaration)),
    };
    // Bifrost never mounts toolchain sysroot sources into selected workspace
    // summaries or `selected_resolution_mounts`.
    // Every published endpoint here belongs to an indexed workspace crate
    // (`is_sysroot = false`), so `certify_standard_macro` never certifies
    // `Standard` and we resolve its canonical source bridge directly without
    // spending extra crate-name or declaration-name SQL lookups (#14956).
    let mut source = proof(certify_standard_macro(
        &[name],
        &InvocationAuthority {
            exact: Some((String::new(), name.to_owned(), false)),
            lexical: None,
            prelude: None,
            root: None,
        },
    ));
    match source.source_definition(conn, charge)? {
        RustSelectedBuildOutcome::Ready(Some((file, declaration))) => {
            source.identity = source_macro_identity(conn, file, declaration, charge)?;
        }
        RustSelectedBuildOutcome::Ready(None) => (),
        RustSelectedBuildOutcome::Stopped => return Ok(unknown()),
    }
    Ok(Some(source))
}

struct InvocationAuthority {
    exact: Option<(String, String, bool)>,
    lexical: Option<StandardMacroIdentity>,
    prelude: Option<StandardMacroIdentity>,
    root: Option<StandardMacroIdentity>,
}
impl StandardMacroAuthority for InvocationAuthority {
    fn resolution(&self) -> StandardMacroResolution<'_> {
        match &self.exact {
            Some((owner, member, is_sysroot)) => StandardMacroResolution::Exact {
                crate_root: owner,
                member,
                is_macro: true,
                is_sysroot: *is_sysroot,
            },
            None => StandardMacroResolution::Unresolved,
        }
    }
    fn exact_is_locally_bound(&self) -> bool {
        false
    }
    fn lexical_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
        self.lexical.clone()
    }
    fn prelude_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
        self.prelude.clone()
    }
    fn root_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
        self.root.clone()
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Borrow the active selected operation; this never acquires or prepares one.
    #[allow(clippy::too_many_arguments)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: selected forward macro identity read owner"
    )]
    pub fn standard_macro_identity(
        &self,
        file: &Path,
        syntax: &brokk_bifrost_rust::macro_matcher::StandardMacroInvocation<'_, '_>,
        cancellation: &CancellationToken,
        charge: &mut dyn FnMut(usize) -> bool,
        root_prelude: &mut dyn FnMut(
            &Path,
            git2::Oid,
        ) -> std::result::Result<
            brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
            StandardMacroIdentityUnknown,
        >,
        rootless_prelude: &mut dyn FnMut() -> StandardMacroIdentityUnknown,
    ) -> Result<SelectedResolutionOperationOutcome<StandardMacroIdentity>> {
        if let Some(reason) = self.ready.terminal_stale() {
            return Ok(SelectedResolutionOperationOutcome::Stale(reason));
        }
        brokk_bifrost_core::profile_count!("rust.macro_identity.native", 1);
        use crate::analyzer::store::language_support::SelectedTypeHeadSource;
        if let Some(services) = self
            .ready
            .rust_macro_invocation_services
            .as_deref()
            .or(self.ready.analyzer)
        {
            services.record_source_read(&ProjectFile::new(self.ready.project.root(), file));
        }
        let identity = match super::super::resolution::with_resolution_read_progress_handler(
            self.ready.inventory.connection(),
            cancellation,
            |_| {
                self.ready
                    .macro_walk
                    .with_memo(self.ready.store.retention_budget(), || {
                        invocation_identity_with_memo(
                            &self.ready.inventory,
                            &|kind, question| self.ready.record_selected_derivation(kind, question),
                            file,
                            syntax,
                            cancellation,
                            charge,
                            root_prelude,
                            rootless_prelude,
                            &mut |summary_id, module, rel_path, admitted| {
                                if !admitted(1) { return Ok(None); }
                                let read = self.ready.recorded_read();
                                let Some(content) = read.mount_by_path(Language::Rust, rel_path)? else {
                                    return Ok(Some(brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Unknown));
                                };
                                read.rust_implicit_prelude_with_admission(content, summary_id, module, rel_path, true, admitted)
                            },
                            &self.ready.macro_walk,
                        )
                    })
            },
        ) {
            Ok(identity) => identity,
            Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    ResolutionCompletion::incomplete([
                        crate::analyzer::resolution::model::ResolutionIncompleteReason::Cancelled,
                    ]),
                ));
            }
            Err(error) => return Err(error),
        };
        self.ready
            .finish_read(identity, &ResolutionCompletion::Complete, cancellation)
    }
}

/// Apply the same root controls for identity and forward binding presence.
// File-top-level inner attributes only; enclosing-module #[no_implicit_prelude] is not seen.
fn macro_prelude_controls(
    owner: &str,
    plain_control: bool,
    core_disabled: bool,
    cfg_attr: bool,
    conditional: impl FnOnce() -> std::result::Result<bool, StandardMacroIdentityUnknown>,
) -> std::result::Result<bool, StandardMacroIdentityUnknown> {
    if plain_control {
        return Ok(owner == "core" && !core_disabled && !cfg_attr);
    }
    if cfg_attr { conditional() } else { Ok(true) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MacroControl {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
struct MacroRootState {
    no_std: MacroControl,
    no_core: MacroControl,
    no_implicit_prelude: MacroControl,
}

fn implicit_macro_binding(
    root: MacroRootState,
    module: brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude,
    tier: brokk_bifrost_rust::macro_matcher::RustImplicitMacroTier,
) -> Option<bool> {
    use MacroControl as C;
    use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude as P;
    use brokk_bifrost_rust::macro_matcher::RustImplicitMacroTier as T;
    if matches!(tier, T::NeverConflicts | T::MacroUseStdOnly) {
        return Some(false);
    }
    if root.no_core == C::Enabled {
        return Some(false);
    }
    if tier != T::SurvivesNoImplicitPrelude {
        if root.no_implicit_prelude == C::Enabled
            || module == P::Disabled
            || (tier == T::StdOnly && root.no_std == C::Enabled)
        {
            return Some(false);
        }
        if root.no_implicit_prelude == C::Unknown
            || module == P::Unknown
            || (tier == T::StdOnly && root.no_std == C::Unknown)
        {
            return None;
        }
    }
    if root.no_core == C::Unknown {
        return None;
    }
    Some(true)
}

fn macro_root_state(controls: &RootMacroPreludeControls) -> MacroRootState {
    fn state(plain: bool, conditional: bool) -> MacroControl {
        if plain {
            MacroControl::Enabled
        } else if conditional {
            MacroControl::Unknown
        } else {
            MacroControl::Disabled
        }
    }
    MacroRootState {
        no_std: state(controls.no_std, controls.conditional_no_std),
        no_core: state(controls.no_core, controls.conditional_no_core),
        no_implicit_prelude: state(
            controls.no_implicit_prelude,
            controls.conditional_no_implicit_prelude,
        ),
    }
}

/// Crate-root prelude controls aggregated across every selected root.
pub(super) struct RootMacroPreludeControls {
    pub(super) enabled: bool,
    pub(super) roots: usize,
    no_core: bool,
    no_std: bool,
    no_implicit_prelude: bool,
    conditional_no_core: bool,
    conditional_no_std: bool,
    conditional_no_implicit_prelude: bool,
}

pub(super) fn selected_root_macro_prelude(
    conn: &rusqlite::Connection,
    topology: i64,
    owner: &str,
    charge: &mut dyn FnMut(usize) -> bool,
    root_prelude: &mut dyn FnMut(
        &Path,
        git2::Oid,
    ) -> std::result::Result<
        brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
        StandardMacroIdentityUnknown,
    >,
) -> Result<std::result::Result<RootMacroPreludeControls, StandardMacroIdentityUnknown>> {
    if !charge(1) {
        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
    }
    let roots = conn
        .prepare_cached(ROOT_MACRO_PRELUDE_CONTROLS)?
        .query_map([topology], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
                row.get::<_, bool>(3)?,
                row.get::<_, bool>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut enabled = true;
    for (root, oid, plain, root_core_disabled, root_cfg_attr) in &roots {
        if !enabled {
            continue;
        }
        match macro_prelude_controls(owner, *plain, *root_core_disabled, *root_cfg_attr, || {
            root_prelude(
                Path::new(root),
                git2::Oid::from_str(oid).expect("blob OID schema encoding"),
            )
            .map(|controls| controls.enabled)
        }) {
            Ok(true) => (),
            Ok(false) => enabled = false,
            Err(reason) => return Ok(Err(reason)),
        }
    }
    Ok(Ok(RootMacroPreludeControls {
        enabled,
        roots: roots.len(),
        no_core: false,
        no_std: false,
        no_implicit_prelude: false,
        conditional_no_core: false,
        conditional_no_std: false,
        conditional_no_implicit_prelude: false,
    }))
}

fn selected_root_macro_prelude_for_glob(
    conn: &rusqlite::Connection,
    topology: i64,
    owner: &str,
    charge: &mut dyn FnMut(usize) -> bool,
    root_prelude: &mut dyn FnMut(
        &Path,
        git2::Oid,
    ) -> std::result::Result<
        brokk_bifrost_rust::macro_matcher::RootMacroPrelude,
        StandardMacroIdentityUnknown,
    >,
) -> Result<std::result::Result<RootMacroPreludeControls, StandardMacroIdentityUnknown>> {
    if !charge(1) {
        return Ok(Err(StandardMacroIdentityUnknown::Unresolved));
    }
    let roots = conn
        .prepare_cached(ROOT_MACRO_PRELUDE_CONTROLS)?
        .query_map([topology], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
                row.get::<_, bool>(3)?,
                row.get::<_, bool>(4)?,
                row.get::<_, bool>(5)?,
                row.get::<_, bool>(6)?,
                row.get::<_, bool>(7)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut enabled = true;
    let (mut no_core, mut no_std, mut no_implicit_prelude) = (false, false, false);
    let (mut conditional_no_core, mut conditional_no_std, mut conditional_no_implicit_prelude) =
        (false, false, false);
    for (root, oid, plain, root_core_disabled, root_cfg_attr, nc, ns, nip) in &roots {
        no_core |= *nc;
        no_std |= *ns;
        no_implicit_prelude |= *nip;
        let root_controls = if *root_cfg_attr {
            match root_prelude(
                Path::new(root),
                git2::Oid::from_str(oid).expect("blob OID schema encoding"),
            ) {
                Ok(value) => {
                    conditional_no_core |= value.conditional_no_core;
                    conditional_no_std |= value.conditional_no_std;
                    conditional_no_implicit_prelude |= value.conditional_no_implicit_prelude;
                    Some(value)
                }
                Err(reason) => return Ok(Err(reason)),
            }
        } else {
            None
        };
        if !enabled {
            continue;
        }
        match macro_prelude_controls(owner, *plain, *root_core_disabled, *root_cfg_attr, || {
            Ok(root_controls.expect("cfg_attr root controls").enabled)
        }) {
            Ok(true) => (),
            Ok(false) => enabled = false,
            Err(reason) => return Ok(Err(reason)),
        }
    }
    Ok(Ok(RootMacroPreludeControls {
        enabled,
        roots: roots.len(),
        no_core,
        no_std,
        no_implicit_prelude,
        conditional_no_core,
        conditional_no_std,
        conditional_no_implicit_prelude,
    }))
}

pub(super) fn selected_file_macro_prelude(
    conn: &rusqlite::Connection,
    blob: i64,
    owner: &str,
) -> Result<bool> {
    let (plain, core_disabled, cfg_attr) = conn.prepare_cached(
        "SELECT COALESCE(MAX(name<>'cfg_attr'),0), COALESCE(MAX(name IN ('no_implicit_prelude','no_core')),0), COALESCE(MAX(name='cfg_attr'),0)
         FROM source_rust_inner_attributes WHERE blob_id=?1 AND name IN ('no_implicit_prelude','no_core','no_std','cfg_attr')")?.query_row(
        [blob], |row| Ok((row.get::<_,bool>(0)?,row.get::<_,bool>(1)?,row.get::<_,bool>(2)?)),
    )?;
    Ok(matches!(
        macro_prelude_controls(owner, plain, core_disabled, cfg_attr, || Err(
            StandardMacroIdentityUnknown::Unresolved
        )),
        Ok(true)
    ))
}

const ROOT_MACRO_PRELUDE_CONTROLS: &str = "SELECT member.rel_path,mount.blob_oid,COALESCE(MAX(attribute.name<>'cfg_attr'),0), COALESCE(MAX(attribute.name IN ('no_implicit_prelude','no_core')),0), COALESCE(MAX(attribute.name='cfg_attr'),0), COALESCE(MAX(attribute.name='no_core'),0), COALESCE(MAX(attribute.name='no_std'),0), COALESCE(MAX(attribute.name='no_implicit_prelude'),0)
                     FROM selected_rust_unit_summaries unit
                     CROSS JOIN temp.rust_unit_summary_placements placement
                       ON placement.summary_id=unit.summary_id AND placement.module_path='crate'
                     CROSS JOIN temp.selected_unit_member_blobs member
                       ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
                     CROSS JOIN temp.selected_resolution_mounts mount
                       ON mount.storage_language='rust' AND mount.persisted_relative_path=member.rel_path
                      AND (mount.blob_id=member.blob_id
                           OR EXISTS(SELECT 1 FROM temp.selected_resolution_transient_placements transient
                                     WHERE transient.mount_ordinal=mount.mount_ordinal
                                       AND transient.summary_id=unit.summary_id
                                       AND transient.member_ordinal=member.member_ordinal
                                       AND transient.container_path=''))
                     LEFT JOIN source_rust_inner_attributes attribute ON attribute.blob_id=mount.blob_id AND attribute.name IN ('no_implicit_prelude','no_core','no_std','cfg_attr')
                     WHERE unit.summary_id=?1
                     GROUP BY member.rel_path,mount.blob_oid";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::derivation::{DerivationKindId, DerivationQuestion};
    use crate::analyzer::store::language_support::SelectedTypeHeadSource;
    use crate::analyzer::store::resolution_selection::{
        SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
    };
    use crate::analyzer::store::{AnalyzerStore, WorkspaceSnapshotId};
    use std::cell::RefCell;

    #[test]
    fn implicit_macro_binding_matrix() {
        use MacroControl::{Disabled as D, Enabled as E, Unknown as U};
        use brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude as P;
        use brokk_bifrost_rust::macro_matcher::RustImplicitMacroTier as T;
        let tiers = [
            T::StdOnly,
            T::CorePrelude,
            T::SurvivesNoImplicitPrelude,
            T::MacroUseStdOnly,
            T::NeverConflicts,
        ];
        let cases = [
            (
                MacroRootState {
                    no_std: D,
                    no_core: D,
                    no_implicit_prelude: D,
                },
                P::Enabled,
                [Some(true), Some(true), Some(true), Some(false), Some(false)],
            ),
            (
                MacroRootState {
                    no_std: E,
                    no_core: D,
                    no_implicit_prelude: D,
                },
                P::Enabled,
                [
                    Some(false),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(false),
                ],
            ),
            (
                MacroRootState {
                    no_std: D,
                    no_core: D,
                    no_implicit_prelude: E,
                },
                P::Disabled,
                [
                    Some(false),
                    Some(false),
                    Some(true),
                    Some(false),
                    Some(false),
                ],
            ),
            (
                MacroRootState {
                    no_std: D,
                    no_core: E,
                    no_implicit_prelude: D,
                },
                P::Enabled,
                [Some(false); 5],
            ),
            (
                MacroRootState {
                    no_std: U,
                    no_core: D,
                    no_implicit_prelude: D,
                },
                P::Enabled,
                [None, Some(true), Some(true), Some(false), Some(false)],
            ),
            (
                MacroRootState {
                    no_std: D,
                    no_core: U,
                    no_implicit_prelude: D,
                },
                P::Enabled,
                [None, None, None, Some(false), Some(false)],
            ),
            (
                MacroRootState {
                    no_std: D,
                    no_core: D,
                    no_implicit_prelude: U,
                },
                P::Enabled,
                [None, None, Some(true), Some(false), Some(false)],
            ),
            (
                MacroRootState {
                    no_std: D,
                    no_core: D,
                    no_implicit_prelude: D,
                },
                P::Unknown,
                [None, None, Some(true), Some(false), Some(false)],
            ),
            (
                MacroRootState {
                    no_std: E,
                    no_core: U,
                    no_implicit_prelude: D,
                },
                P::Disabled,
                [Some(false), Some(false), None, Some(false), Some(false)],
            ),
        ];
        for (root, module, expected) in cases {
            for (tier, expected) in tiers.into_iter().zip(expected) {
                assert_eq!(
                    implicit_macro_binding(root, module, tier),
                    expected,
                    "{root:?} {module:?} {tier:?}"
                );
            }
        }
    }

    #[test]
    fn qualified_glob_missing_route_keeps_inventory_diagnostic() {
        use brokk_bifrost_rust::graph_support::RustGlobNameAbsence as Absence;
        let external = qualified_glob_inventory_refusal(Absence::ExternalGlobInventoryUnavailable);
        let missing = qualified_glob_inventory_refusal(Absence::SelectedGlobRouteMissing);
        assert_eq!(missing, external);
        assert_eq!(
            missing,
            Some(StandardMacroIdentity::Unknown(
                StandardMacroIdentityUnknown::ExternalGlobInventoryUnavailable
            ))
        );
        assert!(qualified_glob_inventory_refusal(Absence::Incomplete).is_none());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn macro_certification_records_empty_file_units_before_new_placement() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(
                AnalyzerStore::open_ephemeral().unwrap(), Language::Rust,
            );
        let snapshot = snapshots["rust"].clone();
        let writer_snapshot = snapshot.clone();
        store.conn.execute(move |conn| {
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
            let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
            conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,0,0,0,0,0,0,0,1,0,'building')", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,4,0,1,1,1,1,0,0,1)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_syntax VALUES(?1,0,0)", [blob]).unwrap();
            conn.execute("INSERT INTO source_rust_item_contexts VALUES(?1,0,0,NULL,NULL,0,0,0,0,NULL)", [blob]).unwrap();
            conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'),?1,1,zeroblob(32),'complete')", [crate::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity()]).unwrap();
            conn.execute("INSERT INTO rust_summary_coordinate_families VALUES(1,'placement_impl',?1)", [crate::analyzer::store::surface_relations::surface_list_digest("rust")]).unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,zeroblob(32),1,1)", params![writer_snapshot.workspace_id.as_str(),writer_snapshot.generation.0]).unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',?2,zeroblob(32),1,1)", params![writer_snapshot.workspace_id.as_str(),writer_snapshot.generation.0]).unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES(1,'lib','fixture','2021','std',jsonb('[]'),1,0,1)", []).unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,?1,'fixture.rust','source')", [blob]).unwrap();
        });
        let selection = match store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                &[],
                &CancellationToken::new(),
            )
            .unwrap()
        {
            SelectedResolutionMountInventoryOutcome::Ready(selection) => selection,
            SelectedResolutionMountInventoryOutcome::Unavailable(reason) => {
                panic!("unavailable: {reason:?}")
            }
            SelectedResolutionMountInventoryOutcome::Stale(reason) => panic!("stale: {reason:?}"),
            SelectedResolutionMountInventoryOutcome::Cancelled => panic!("cancelled"),
        };
        let conn = selection.connection();
        let mount = selection
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
            .unwrap();
        let blob = mount.blob_id();
        let install_temp_fixture = |conn: &rusqlite::Connection, placed: bool| {
            // These TEMP fixtures deliberately bypass product reachability: normal
            // orphan/cfg files retain membership, while unplacing overlays stop
            // before macro certification. The empty recording is defensive.
            conn.execute_batch(
                "CREATE TEMP TABLE macro_attachments AS SELECT * FROM selected_unit_member_blobs LIMIT 0;
                DROP VIEW IF EXISTS selected_unit_member_blobs;
                DROP TABLE IF EXISTS temp.selected_unit_member_blobs;
                CREATE TEMP TABLE selected_unit_member_blobs AS SELECT * FROM macro_attachments;
                DROP TABLE macro_attachments;
                CREATE TEMP TABLE macro_placements AS SELECT * FROM rust_unit_summary_placements LIMIT 0;
                DROP VIEW IF EXISTS rust_unit_summary_placements;
                DROP TABLE IF EXISTS temp.rust_unit_summary_placements;
                CREATE TEMP TABLE rust_unit_summary_placements AS SELECT * FROM macro_placements;
                DROP TABLE macro_placements;
                DROP VIEW IF EXISTS selected_rust_container_placements;
                DROP TABLE IF EXISTS temp.selected_rust_container_placements;
                CREATE TEMP TABLE selected_rust_container_placements(mount_ordinal,blob_id,scope_ordinal,module_declaration,unit_key,summary_id,member_ordinal,container_path,placement_blob);
                DROP TABLE IF EXISTS temp.resolution_macro_type_candidates;
                CREATE TEMP TABLE resolution_macro_type_candidates(blob_id,output_slot,reference_site,element_count,segment_count,lexical_import_shadow);
                DROP TABLE IF EXISTS temp.resolution_macro_type_segments;
                CREATE TEMP TABLE resolution_macro_type_segments(blob_id,output_slot,ordinal,spelling);
                DROP TABLE IF EXISTS temp.resolution_macro_type_elements;
                CREATE TEMP TABLE resolution_macro_type_elements(blob_id,output_slot,ordinal,element_slot);
                DROP TABLE IF EXISTS temp.resolution_rust_reference_contexts;
                CREATE TEMP TABLE resolution_rust_reference_contexts AS SELECT * FROM main.resolution_rust_reference_contexts LIMIT 0;",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_macro_type_candidates VALUES(?1,0,0,0,1,0)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_macro_type_segments VALUES(?1,0,0,'vec')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_rust_reference_contexts VALUES(?1,0,0,0,0,NULL,jsonb('[]'))",
                [blob],
            )
            .unwrap();
            if placed {
                conn.execute(
                    "INSERT INTO selected_unit_member_blobs(summary_id,member_ordinal,rel_path,blob_id) VALUES(1,0,'fixture.rust',?1)",
                    [blob],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO rust_unit_summary_placements(summary_id,member_ordinal,module_path) VALUES(1,0,'crate')",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO selected_rust_container_placements(mount_ordinal,summary_id,container_path,module_declaration) VALUES(0,1,'crate',NULL)",
                    [],
                )
                .unwrap();
            }
        };
        install_temp_fixture(conn, false);

        type MembershipRead = (DerivationKindId, DerivationQuestion, Vec<[u8; 32]>);
        struct Receipt<'a> {
            conn: &'a rusqlite::Connection,
            snapshot: &'a WorkspaceSnapshotId,
            keys: RefCell<Vec<MembershipRead>>,
        }
        impl SelectedTypeHeadSource for Receipt<'_> {
            fn named_reason(&self, _: SemanticId) -> Option<(&'static str, std::sync::Arc<str>)> {
                unreachable!("macro certification only records derivations")
            }
            fn cached_external_type_import_paths(&self, _: SemanticId) -> Vec<Vec<String>> {
                unreachable!("macro certification only records derivations")
            }
            fn external_type_import_path(&mut self, _: SemanticId) -> Result<Option<Vec<String>>> {
                unreachable!("macro certification only records derivations")
            }

            fn record_selected_derivation(
                &self,
                kind: DerivationKindId,
                question: &DerivationQuestion,
            ) {
                if kind.0 == "derivation:rust_file_units:v1" {
                    let answer = crate::analyzer::store::rust_unit_summaries::rust_file_units(
                        self.conn,
                        self.snapshot,
                        question.rel_path.as_deref().unwrap(),
                    )
                    .unwrap();
                    self.keys
                        .borrow_mut()
                        .push((kind, question.clone(), answer));
                }
            }
        }
        let receipt = Receipt {
            conn,
            snapshot: &snapshot,
            keys: RefCell::new(Vec::new()),
        };
        let slots = [SemanticId::local(0, 0)];
        let empty = productions(
            &selection,
            Some(&receipt),
            &slots,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].head, None);
        let keys = receipt.keys.borrow();
        let [(kind, question, answer)] = keys.as_slice() else {
            panic!("{keys:?}")
        };
        assert_eq!(kind.0, "derivation:rust_file_units:v1");
        assert_eq!(question.language, Some(Language::Rust));
        assert_eq!(question.rel_path.as_deref(), Some("fixture.rust"));
        assert!(question.subject.is_none() && question.name.is_none());
        assert!(answer.is_empty());
        // A new selected target attaches and places the previously unplaced file.
        conn.execute("INSERT INTO selected_unit_member_blobs(summary_id,member_ordinal,rel_path,blob_id) VALUES(1,0,'fixture.rust',?1)", [blob]).unwrap();
        conn.execute("INSERT INTO rust_unit_summary_placements(summary_id,member_ordinal,module_path) VALUES(1,0,'crate')", []).unwrap();
        conn.execute(
            "INSERT INTO selected_rust_container_placements(mount_ordinal,summary_id,container_path,module_declaration) VALUES(0,1,'crate',NULL)",
            [],
        )
        .unwrap();
        let verified = crate::analyzer::store::rust_unit_summaries::rust_file_units(
            conn,
            &snapshot,
            question.rel_path.as_deref().unwrap(),
        )
        .unwrap();
        assert_ne!(
            &verified, answer,
            "the earlier membership receipt must reject reuse"
        );
        assert_eq!(verified, vec![[0; 32]]);
        drop(keys);
        let placed = productions(
            &selection,
            Some(&receipt),
            &slots,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(placed.len(), 1);
        assert_eq!(placed[0].head, Some("alloc.vec.Vec"));
        assert_eq!(receipt.keys.borrow().last().unwrap().2, verified);
        drop(receipt);
        drop(selection);

        // #14956: an explicit non-standard Cargo dependency named `std` (external or
        // workspace) must prevent `vec![]` from certifying `alloc.vec.Vec`.
        store.conn.execute(|conn| {
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute(
                "INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary,provenance) VALUES(1,0,zeroblob(32),zeroblob(32),'external',NULL)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_dependency_names(summary_id,role,name,dependency_ordinal) VALUES(1,'normal','std',0)",
                [],
            )
            .unwrap();
        });
        store.recycle_readers_for_new_statistics();
        let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
            .open_selected_resolution_mount_inventory(
                &workspace,
                &snapshots,
                &[SelectedResolutionLanguage::new("rust", Language::Rust)],
                &[],
                &CancellationToken::new(),
            )
            .unwrap()
        else {
            panic!("reopened selection must be ready");
        };
        install_temp_fixture(selection.connection(), true);
        let shadowed = productions(&selection, None, &slots, &CancellationToken::new()).unwrap();
        assert_eq!(shadowed.len(), 1);
        assert_eq!(
            shadowed[0].head, None,
            "external Cargo dependency named std must block vec! standard type head"
        );
    }
}
