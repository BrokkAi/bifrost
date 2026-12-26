//! #15587 M2a: persisted vocabulary codes, tags and shapes that the SQL CHECK
//! constraints admit no value for must fail closed as a corrupt-store error
//! at their read boundary, never panic and never decode to a valid default.
//! Each test first publishes a valid row and reads it through the production
//! reader of a selected Go fixture, then rewrites the row with
//! `PRAGMA ignore_check_constraints = ON` (restoring `OFF` at once) while the
//! CHECK is still part of the schema, and reads it again.

use super::*;
use crate::analyzer::resolution::SemanticId;
use crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture;
use crate::analyzer::store::resolution_selection::{
    SelectedResolutionLanguage, SelectedResolutionMountInventoryOutcome,
};
use crate::analyzer::store::{AnalyzerStore, WorkspaceId, WorkspaceSnapshots};
use brokk_bifrost_test_macros::hardwon;

type Fixture = (AnalyzerStore, WorkspaceId, WorkspaceSnapshots);

const BLOB: &str = "(SELECT id FROM blobs)";

fn write_ignoring_checks(store: &AnalyzerStore, sql: &str) {
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON")
        .unwrap();
    let written = conn.execute_batch(sql);
    conn.execute_batch("PRAGMA ignore_check_constraints=OFF; PRAGMA foreign_keys=ON")
        .unwrap();
    written.unwrap();
}

/// Open the fixture's selection and hand `read` the typed source, the
/// selection, the ordinal of its only mount and a live cancellation token.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn with_typed<R>(
    fixture: &Fixture,
    read: impl FnOnce(
        &SelectedResolutionTypedSource<'_, '_>,
        &crate::analyzer::store::resolution_selection::SelectedResolutionMountInventory<'_>,
        u32,
        &CancellationToken,
    ) -> R,
) -> R {
    let (store, workspace, snapshots) = fixture;
    let cancellation = CancellationToken::new();
    let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
    let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
        .open_selected_resolution_mount_inventory(
            workspace,
            snapshots,
            &languages,
            &[],
            &cancellation,
        )
        .unwrap()
    else {
        panic!("fixture must select");
    };
    let ordinal: u32 = selection
        .connection()
        .query_row(
            "SELECT mount_ordinal FROM temp.selected_resolution_mounts",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let typed = SelectedResolutionTypedSource::new_on_demand(&selection);
    read(&typed, &selection, ordinal, &cancellation)
}

fn drain<T>(
    visit: impl FnOnce(&mut TypedFactPageVisitor<'_, T>) -> StoreResult<TypedFactReadOutcome>,
) -> (usize, StoreResult<TypedFactReadOutcome>) {
    let mut rows = 0;
    let mut sink = |page: &[T]| {
        rows += page.len();
        Ok(true)
    };
    let outcome = visit(&mut TypedFactPageVisitor::new(&mut sink));
    (rows, outcome)
}

#[track_caller]
fn assert_one_valid_row((rows, outcome): (usize, StoreResult<TypedFactReadOutcome>)) {
    outcome.unwrap();
    assert_eq!(rows, 1, "the valid row must reach its decoder");
}

#[track_caller]
fn assert_corrupt(
    label: &str,
    (rows, outcome): (usize, StoreResult<TypedFactReadOutcome>),
    needle: &str,
) {
    let error = outcome
        .err()
        .unwrap_or_else(|| panic!("{label}: a corrupt row must fail the read"));
    assert!(error.is_corrupt(), "{label}: {error:?}");
    assert!(error.to_string().contains(needle), "{label}: {error}");
    assert_eq!(rows, 0, "{label}: a corrupt row must not yield a row");
}

#[test]
#[hardwon(
    "#15587: a stored type transfer value transform outside its vocabulary panicked the reader"
)]
#[hardwon("#16378: a stored reference without mutability cannot prove a shared borrow")]
fn corrupt_type_transfer_fails_closed() {
    let fixture = qualifier_completion_gap_fixture();
    write_ignoring_checks(
        &fixture.0,
        &format!(
            "INSERT INTO resolution_type_transfers(blob_id, source_slot, rule, target_slot, kind, indirection_delta, reference_indirection_delta, value_transform, completion)
             VALUES({BLOB}, 0, 0, 1, 0, 0, 0, 0, NULL)"
        ),
    );
    let read = |fixture: &Fixture| {
        with_typed(fixture, |typed, _, ordinal, cancellation| {
            drain(|visitor| {
                typed.visit_type_transfer_pages_from_sources(
                    TypedFactRequest::new(&[SemanticId::local(ordinal, 0)]),
                    cancellation,
                    visitor,
                )
            })
        })
    };
    assert_one_valid_row(read(&fixture));
    write_ignoring_checks(
        &fixture.0,
        "UPDATE resolution_type_transfers SET value_transform=99",
    );
    assert_corrupt(
        "value_transform 99",
        read(&fixture),
        "value transform code 99",
    );
    write_ignoring_checks(
        &fixture.0,
        "UPDATE resolution_type_transfers SET value_transform=0, kind=9999",
    );
    assert_corrupt("kind 9999", read(&fixture), "type transfer kind");
    write_ignoring_checks(
        &fixture.0,
        "UPDATE resolution_type_transfers SET kind=0, indirection_delta=1, reference_indirection_delta=1, mutable_references=1",
    );
    assert_one_valid_row(read(&fixture));
    write_ignoring_checks(
        &fixture.0,
        "UPDATE resolution_type_transfers SET mutable_references=NULL",
    );
    assert_corrupt(
        "missing reference mutability",
        read(&fixture),
        "invalid type layers",
    );
}

#[test]
#[hardwon(
    "#15587: unrecognized persisted member owner kind, access and compatibility tags panicked the reader"
)]
fn corrupt_member_owner_tags_fail_closed() {
    let fixture = qualifier_completion_gap_fixture();
    write_ignoring_checks(
        &fixture.0,
        &format!(
            "INSERT INTO resolution_member_owner_properties(blob_id, definition_semantic_key, owner_definition_semantic_key, owner_scope_head_node_key, member_kind, member_access, qualifier_compatibility, member_name)
             VALUES({BLOB}, 0, 0, 0, 'method', 'instance', 'runtime_only', 'm')"
        ),
    );
    let read = |fixture: &Fixture| {
        with_typed(fixture, |typed, _, ordinal, cancellation| {
            drain(|visitor| {
                typed.visit_member_owner_pages_for_definitions(
                    TypedFactRequest::new(&[SemanticId::local(ordinal, 0)]),
                    cancellation,
                    visitor,
                )
            })
        })
    };
    assert_one_valid_row(read(&fixture));
    for (column, valid) in [
        ("member_kind", "method"),
        ("member_access", "instance"),
        ("qualifier_compatibility", "runtime_only"),
    ] {
        write_ignoring_checks(
            &fixture.0,
            &format!("UPDATE resolution_member_owner_properties SET {column}='bogus'"),
        );
        assert_corrupt(column, read(&fixture), "bogus");
        write_ignoring_checks(
            &fixture.0,
            &format!("UPDATE resolution_member_owner_properties SET {column}='{valid}'"),
        );
        assert_one_valid_row(read(&fixture));
    }
}

#[test]
#[hardwon(
    "#15587: a type component whose constructor and kind break the compound CHECK was decoded"
)]
fn corrupt_type_component_pairing_fails_closed() {
    let fixture = qualifier_completion_gap_fixture();
    write_ignoring_checks(
        &fixture.0,
        &format!(
            "INSERT INTO resolution_type_components(blob_id, container_slot, constructor, kind, component_slot)
             VALUES({BLOB}, 0, 0, 0, 0)"
        ),
    );
    let read = |fixture: &Fixture| {
        with_typed(fixture, |typed, _, ordinal, cancellation| {
            drain(|visitor| {
                typed.visit_type_component_pages_for_containers(
                    TypedFactRequest::new(&[SemanticId::local(ordinal, 0)]),
                    cancellation,
                    visitor,
                )
            })
        })
    };
    assert_one_valid_row(read(&fixture));
    for (label, constructor, kind) in [
        ("constructor 1 with kind 0", 1, 0),
        ("constructor 0 with kind 1", 0, 1),
        ("constructor 0 with kind 2", 0, 2),
    ] {
        write_ignoring_checks(
            &fixture.0,
            &format!(
                "UPDATE resolution_type_components SET constructor={constructor}, kind={kind}"
            ),
        );
        assert_corrupt(label, read(&fixture), "pairs constructor");
    }
}

#[test]
#[hardwon(
    "#15587: a type production whose constructor or length token breaks its CHECK was decoded"
)]
fn corrupt_type_production_shape_fails_closed() {
    let fixture = qualifier_completion_gap_fixture();
    write_ignoring_checks(
        &fixture.0,
        &format!(
            "INSERT INTO resolution_type_productions(blob_id, output_slot, element_slot, constructor, length_token)
             VALUES({BLOB}, 0, 0, 3, NULL)"
        ),
    );
    let read = |fixture: &Fixture| {
        with_typed(fixture, |typed, _, ordinal, cancellation| {
            drain(|visitor| {
                typed.visit_type_production_pages_for_outputs(
                    TypedFactRequest::new(&[SemanticId::local(ordinal, 0)]),
                    cancellation,
                    visitor,
                )
            })
        })
    };
    assert_one_valid_row(read(&fixture));
    for (label, update, needle) in [
        (
            "constructor outside the persisted pair",
            "constructor=9, length_token=NULL",
            "outside its persisted vocabulary",
        ),
        (
            "constructor 4 without a length token",
            "constructor=4, length_token=NULL",
            "length token presence",
        ),
        (
            "constructor 3 with a length token",
            "constructor=3, length_token='n'",
            "length token presence",
        ),
    ] {
        {
            let conn = fixture.0.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute(
                &format!("UPDATE resolution_type_productions SET {update}"),
                [],
            )
            .unwrap();
        }
        assert_corrupt(label, read(&fixture), needle);
    }
}

#[test]
#[hardwon(
    "#15587: a persisted gap origin code outside its vocabulary panicked the provenance reader"
)]
fn corrupt_gap_origin_code_fails_closed() {
    let fixture = qualifier_completion_gap_fixture();
    let read = |fixture: &Fixture| {
        with_typed(fixture, |typed, _, ordinal, cancellation| {
            drain(|visitor| {
                typed.visit_gap_reason_provenance_pages_for_reasons(
                    TypedFactRequest::new(&[SemanticId::local(ordinal, 2)]),
                    cancellation,
                    visitor,
                )
            })
        })
    };
    assert_one_valid_row(read(&fixture));
    write_ignoring_checks(&fixture.0, "UPDATE resolution_gap_reasons SET origin=9999");
    assert_corrupt("origin 9999", read(&fixture), "gap origin kind");
}

#[test]
#[hardwon(
    "#15587: a persisted lookup recipe with an out-of-vocabulary language or namespace code panicked the reader"
)]
fn corrupt_lookup_recipe_codes_fail_closed() {
    use crate::analyzer::store::resolution_prepare::resolution_rows::{
        language_code, namespace_code, read_stored_lookup_recipes,
    };
    let fixture = qualifier_completion_gap_fixture();
    let go = language_code(Language::Go);
    let value =
        namespace_code(brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Value);
    // The identity row is immutable once filled, so each case is its own row.
    let cases = [
        (1001_i64, go, value, true, "valid", ""),
        (
            1002,
            99999,
            value,
            false,
            "language outside its vocabulary",
            "language code",
        ),
        (
            1003,
            language_code(Language::None),
            value,
            false,
            "Language::None is no analyzable domain",
            "analyzable identity domain",
        ),
        (
            1004,
            go,
            99999,
            false,
            "namespace outside its vocabulary",
            "resolution namespace",
        ),
    ];
    for (id, language, namespace, _, _, _) in cases {
        write_ignoring_checks(
            &fixture.0,
            &format!(
                "INSERT INTO resolution_identities(id, identity_digest, semantic_language, namespace, spelling)
                 VALUES({id}, x'{id:064x}', {language}, {namespace}, 'x')"
            ),
        );
    }
    for (id, _, _, valid, label, needle) in cases {
        let result = with_typed(&fixture, |_, selection, _, cancellation| {
            read_stored_lookup_recipes(selection, &[id], cancellation)
        });
        if valid {
            assert_eq!(result.unwrap().unwrap().len(), 1);
            continue;
        }
        let error = result.unwrap_err();
        assert!(error.is_corrupt(), "{label}: {error:?}");
        assert!(error.to_string().contains(needle), "{label}: {error}");
    }
}

#[test]
#[hardwon(
    "#15587: a declaration access boundary that breaks its compound CHECK was decoded into a visibility boundary"
)]
fn corrupt_declaration_access_boundary_shape_fails_closed() {
    let fixture = qualifier_completion_gap_fixture();
    // The production decoder over rows of the real boundary table. The
    // selecting statement binds the blob and the key list like the production
    // visibility statement, so the page reader runs unchanged.
    const SQL: &str = "SELECT declaration_id, 'public', boundary_kind, package_region, template_declaration_id \
        FROM source_declaration_access_boundaries \
        WHERE blob_id = ?1 AND declaration_id IN (SELECT value FROM json_each(?2))";
    let read = |fixture: &Fixture| {
        with_typed(fixture, |typed, _, ordinal, cancellation| {
            let mounts = typed
                .local_keys_by_mount(
                    &[SemanticId::local(ordinal, 0)],
                    TypedFactRelation::DeclarationVisibilityDefinition,
                    cancellation,
                )
                .unwrap()
                .expect("not cancelled");
            drain(|visitor| {
                typed.visit_typed_rows(
                    &mounts,
                    SQL,
                    cancellation,
                    visitor,
                    decode_declaration_visibility,
                )
            })
        })
    };
    write_ignoring_checks(
        &fixture.0,
        &format!(
            "INSERT INTO source_declaration_access_boundaries(blob_id, declaration_id, boundary_kind, package_region, template_declaration_id)
             VALUES({BLOB}, 0, 0, 'pkg', NULL)"
        ),
    );
    assert_one_valid_row(read(&fixture));
    for (label, set, needle) in [
        (
            "package without a region",
            "boundary_kind=0, package_region=NULL, template_declaration_id=NULL",
            "no package region",
        ),
        (
            "package with an empty region",
            "boundary_kind=0, package_region='', template_declaration_id=NULL",
            "empty package region",
        ),
        (
            "package carrying a template",
            "boundary_kind=0, package_region='pkg', template_declaration_id=0",
            "carries a template declaration",
        ),
        (
            "template carrying a region",
            "boundary_kind=1, package_region='pkg', template_declaration_id=0",
            "carries a package region",
        ),
        (
            "template without a declaration",
            "boundary_kind=1, package_region=NULL, template_declaration_id=NULL",
            "no template declaration",
        ),
    ] {
        write_ignoring_checks(
            &fixture.0,
            &format!("UPDATE source_declaration_access_boundaries SET {set}"),
        );
        assert_corrupt(label, read(&fixture), needle);
    }
}
