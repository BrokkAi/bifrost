pub use super::test_blob_oid as oid_for;

use super::*;

use crate::analyzer::model::StructuredTypeIdentityBuilder;
use crate::analyzer::model::StructuredTypeName;

/// Exercise the writer's explicit-repair envelopes with cancellation and exact
/// mutation accounting. Both writer backends use this same connection entry.
#[doc(hidden)]
pub fn repair_prepared_blobs(
    store: &AnalyzerStore,
    prepared: Vec<PreparedParsedBlob>,
    cancellation: &CancellationToken,
    limits: PersistBatchTargets,
) -> Result<(Vec<PersistBlobOutcome>, PersistBatchStats)> {
    let prepared = prepared
        .into_iter()
        .map(PreparedParsedBlob::into_store_payload::<PreparedParsedBlobRows>)
        .collect::<Result<Vec<_>>>()?;
    let counters = store.prepared_write_counters();
    let cancellation = cancellation.clone();
    let (outcomes, stats) = store.conn.execute(move |conn| {
        super::source_publication::repair_prepared_blobs_on_connection(
            conn,
            prepared,
            counters,
            cancellation,
            limits,
        )
    });
    Ok((
        outcomes
            .into_iter()
            .map(|outcome| PersistPreparedOutcome {
                prepared: prepared_api::seal(outcome.prepared),
                error: outcome.error,
            })
            .collect(),
        stats,
    ))
}

#[doc(hidden)]
pub fn blob_id(conn: &Connection, oid: Oid) -> i64 {
    conn.query_row(
        "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'rust'",
        [oid.to_string()],
        |row| row.get(0),
    )
    .expect("published Rust blob id")
}

/// One `SignatureMetadata` with every field carrying a non-default value.
///
/// The round-trip test below is only as strong as this value is complete:
/// a field that stays at its default here would round-trip through a
/// column that the encoder never writes and the decoder never reads.
#[doc(hidden)]
pub fn fully_populated_signature_metadata() -> SignatureMetadata {
    let named = |path: &str| {
        StructuredTypeName::new(vec![path.to_string()], vec!["outer".to_string()], true)
            .expect("structured type name")
    };
    let mut builder = StructuredTypeIdentityBuilder::default();
    let key = builder.named(named("String")).unwrap();
    let value = builder.named(named("Widget")).unwrap();
    let map = builder.map(key, value).unwrap();
    let base = builder.named(named("Registry")).unwrap();
    let generic = builder.generic(base, vec![map]).unwrap();
    let return_type_identity = builder.finish(generic).expect("return identity");

    let mut underlying = StructuredTypeIdentityBuilder::default();
    let element = underlying.named(named("Operation")).unwrap();
    let pointer = underlying.pointer(element).unwrap();
    let array = underlying.array(pointer).unwrap();
    let underlying_type_identity = underlying.finish(array).expect("underlying identity");

    let mut receiver = StructuredTypeIdentityBuilder::default();
    let receiver_named = receiver.named(named("Receiver")).unwrap();
    let receiver_slice = receiver.slice(receiver_named).unwrap();
    let extension_receiver_type_identity = receiver.finish(receiver_slice).expect("receiver");

    // Two declared results, so the round trip pins the positional column
    // rather than only the single `return_type_identity` beside it. A
    // reader that dropped this column would still decode every other
    // field, which is exactly how it went unnoticed the first time.
    let mut first_result = StructuredTypeIdentityBuilder::default();
    let first_named = first_result.named(named("Tx")).unwrap();
    let first_pointer = first_result.pointer(first_named).unwrap();
    let first_result_identity = first_result.finish(first_pointer).expect("first result");
    let mut second_result = StructuredTypeIdentityBuilder::default();
    let second_named = second_result.named(named("error")).unwrap();
    let second_result_identity = second_result.finish(second_named).expect("second result");

    SignatureMetadata::new(
        "fn build(first: String, second: Widget) -> Registry<Map<String, Widget>>",
        vec![
            ParameterMetadata::new("first: String", 9, 22).with_name("first"),
            ParameterMetadata::new("second: Widget", 24, 38).with_name("second"),
        ],
    )
    .with_return_type_text(Some("Registry<Map<String, Widget>>"))
    .with_return_type_identity(Some(return_type_identity))
    .with_parameter_type_identities(vec![Some(first_result_identity.clone()), None])
    .with_result_type_identities(vec![first_result_identity, second_result_identity])
    .with_callable_override_modifier(CallableOverrideModifier::Override)
    .with_underlying_type_identity(Some(underlying_type_identity))
    .with_declaration_only(true)
    .with_callable_arity(CallableArity::new(2, 3, true))
    // The recorded builder, so the round trip pins the flag column beside
    // the list. `bare` beside this row is the unrecorded reading, which is
    // what a row written before #1651 reads back as.
    .with_recorded_type_parameters(vec!["T".to_string(), "U".to_string()])
    .with_bare_return_type_parameter(Some("T"))
    .with_callable_linkage(CallableLinkage::External)
    .with_dispatch_extensibility(DispatchExtensibility::Closed)
    .with_extension_receiver_type(Some("Receiver"))
    .with_extension_receiver_type_identity(Some(extension_receiver_type_identity))
    .with_extension_receiver_is_unconstrained_type_parameter(true)
    .with_field_modifiers(true, true)
    .with_field_initializer(true)
    .with_cpp_field_linkage(CppFieldLinkage::InternalUnlessExternalPeer)
    .with_companion_object(true)
    .with_callable_modifiers(true, true, DeclaredVisibility::PackagePrivate)
    .with_overload_discriminator(Some([0x75; 32]))
    .with_callable_parameter_types(vec!["String".to_string(), "Widget".to_string()])
    .with_callable_native(true)
    .with_class_like_kind(brokk_bifrost_core::analyzer::model::ClassLikeKind::Interface)
    .with_class_like_static(true)
}

#[doc(hidden)]
pub fn replace_test_metadata_bridges(state: &mut FileState, target: &CodeUnit, count: usize) {
    let original = state
        .source_declaration_metadata
        .iter()
        .filter(|link| link.unit == *target && link.metadata_ordinal == 0)
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        !original.is_empty(),
        "fixture metadata needs source declarations"
    );
    state
        .source_declaration_metadata
        .retain(|link| link.unit != *target);
    for link in original {
        state
            .source_declaration_metadata
            .extend((0..count).map(|metadata_ordinal| {
                let mut alternative = link.clone();
                alternative.metadata_ordinal = metadata_ordinal;
                alternative
            }));
    }
}

#[doc(hidden)]
pub fn assert_file_state_equivalent(expected: &FileState, actual: &FileState) {
    assert_eq!(actual.package_name, expected.package_name);
    assert_eq!(actual.completeness, expected.completeness);
    assert_eq!(
        actual.top_level_declarations,
        expected.top_level_declarations
    );
    assert_eq!(actual.declarations, expected.declarations);
    assert_eq!(actual.scala_exports, expected.scala_exports);
    assert_eq!(
        actual.definition_lookup_units,
        expected.definition_lookup_units
    );
    assert_eq!(actual.imports, expected.imports);
    assert_eq!(
        non_empty_vec_entries(&actual.raw_supertypes),
        non_empty_vec_entries(&expected.raw_supertypes)
    );
    assert_eq!(
        non_empty_vec_entries(&actual.supertype_lookup_paths),
        non_empty_vec_entries(&expected.supertype_lookup_paths)
    );
    assert_eq!(actual.type_identifiers, expected.type_identifiers);
    assert_eq!(actual.signatures, expected.signatures);
    assert_eq!(actual.signature_metadata, expected.signature_metadata);
    assert_eq!(
        actual.signature_metadata_signature_ordinals,
        expected.signature_metadata_signature_ordinals
    );
    assert_eq!(
        actual.materialization_records,
        expected.materialization_records
    );
    assert_eq!(actual.cpp_template_metadata, expected.cpp_template_metadata);
    assert_eq!(actual.ranges, expected.ranges);
    assert_eq!(
        non_empty_vec_entries(&actual.children),
        non_empty_vec_entries(&expected.children)
    );
    assert_eq!(actual.type_aliases, expected.type_aliases);
    assert_eq!(
        actual.ruby_method_dispatch_modes,
        expected.ruby_method_dispatch_modes
    );
    assert_eq!(actual.scala_traits, expected.scala_traits);
    assert_eq!(actual.contains_tests, expected.contains_tests);
    assert_eq!(actual.test_region_units, expected.test_region_units);
    assert!(actual.source.is_empty());
    assert!(actual.parse_errors.is_none());
}

#[doc(hidden)]
pub fn non_empty_vec_entries<T: Clone>(
    map: &HashMap<CodeUnit, Vec<T>>,
) -> HashMap<CodeUnit, Vec<T>> {
    map.iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(unit, values)| (unit.clone(), values.clone()))
        .collect()
}

#[doc(hidden)]
pub fn assert_rust_source_read_cancellation_retries<T>(
    mut read: impl FnMut(&dyn Fn() -> bool) -> Option<T>,
    minimum_checkpoints: usize,
    check_retry: impl FnOnce(&T, &T),
) {
    let checks = std::cell::Cell::new(0usize);
    let complete = read(&|| {
        checks.set(checks.get() + 1);
        true
    })
    .expect("complete Rust source-fact read");
    let total_checks = checks.get();
    assert!(
        total_checks > minimum_checkpoints,
        "Rust source-fact read had too few checkpoints: {total_checks}"
    );

    let cancelled_checks = std::cell::Cell::new(0usize);
    assert!(
        read(&|| {
            cancelled_checks.set(cancelled_checks.get() + 1);
            cancelled_checks.get() < total_checks
        })
        .is_none(),
        "cancelled Rust source-fact read returned partial rows"
    );
    assert!(
        cancelled_checks.get() >= total_checks,
        "cancelled Rust source-fact read skipped checkpoints"
    );

    let retried = read(&|| true).expect("retry Rust source-fact read");
    check_retry(&complete, &retried);
}

/// Exercise the internal ordinary Rust control observation with real read owners.
pub fn ordinary_rust_path_present(
    read: &selected_read::SelectedRead<'_>,
    path: &str,
) -> Result<bool> {
    read.ordinary_rust_path_present(path)
}

/// Keep the same pinned selection and memo while removing all receipt services.
pub fn selected_read_without_services<'a>(
    read: &selected_read::SelectedRead<'a>,
    refusal: Option<&'a dyn brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal>,
) -> selected_read::SelectedRead<'a> {
    read.without_services_for_test(refusal)
}

/// Number of registered query types with admitted memo entries.
pub fn selected_read_memo_query_count(read: &selected_read::SelectedRead<'_>) -> usize {
    read.memo_query_count_for_test()
}

/// Probe the actual operation-owned Rust receipt cache and attribution owner.
pub fn operation_rust_path_present(
    operation: &resolution_operation::SelectedResolutionOperation<'_, '_>,
    path: &str,
) -> Result<bool> {
    operation.mount_table().path_selected("rust", path)
}

/// Test-only resolution read audit. SQLite authorizes at preparation time, so
/// callers must prepare statements inside the relevant scope.
#[doc(hidden)]
#[derive(Clone)]
pub struct ResolutionReadAudit {
    strict: bool,
    active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    scoped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    violations: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl ResolutionReadAudit {
    /// Run a selected-mount operation, whose owner is responsible for selection.
    pub fn selected<T>(&self, action: impl FnOnce() -> T) -> T {
        assert!(!self.strict, "strict audits cannot admit selected reads");
        self.scope(action)
    }

    /// Admit a specifically reviewed, active-epoch complete-interior statement.
    pub fn prepare_gated<'conn>(
        &self,
        conn: &'conn Connection,
        sql: &str,
    ) -> rusqlite::Result<rusqlite::Statement<'conn>> {
        assert!(!self.strict, "strict audits cannot admit gated reads");
        assert!(
            [
                super::source_facts::REFERENCE_NAMES_IN_FILES_SQL,
                super::csharp_compilation::FILE_PROGRAM_EVIDENCE_SQL,
                super::csharp_compilation::extent::SOURCE_ENUMERATION_SQL,
                super::csharp_compilation::extent::BLOB_COVERING_GAP_SQL,
                super::csharp_compilation::extent::path_source_enumeration_sql(),
            ]
            .contains(&sql),
            "unregistered gated resolution SQL: {sql}"
        );
        self.scope(|| conn.prepare(sql))
    }

    fn scope<T>(&self, action: impl FnOnce() -> T) -> T {
        use std::sync::atomic::Ordering;
        assert!(!self.scoped.swap(true, Ordering::SeqCst));
        struct Reset<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _reset = Reset(&self.scoped);
        action()
    }

    #[doc(hidden)]
    pub fn set_enabled(&self, enabled: bool) {
        self.active
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn violations(&self) -> Vec<String> {
        self.violations.lock().unwrap().clone()
    }
}

/// Install an authorizer while preserving the store's existing writer guard.
#[doc(hidden)]
pub fn with_resolution_read_audit<T>(
    conn: &mut Connection,
    strict: bool,
    action: impl FnOnce(&mut Connection, &ResolutionReadAudit) -> T,
) -> T {
    let audit = ResolutionReadAudit::new(strict);
    super::connection_authorizer::with_test_authorizer(
        conn,
        resolution_audit_authorizer(&audit),
        |conn| action(conn, &audit),
    )
}

impl ResolutionReadAudit {
    fn new(strict: bool) -> Self {
        Self {
            strict,
            active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            scoped: Default::default(),
            violations: Default::default(),
        }
    }
}

fn resolution_audit_authorizer(
    audit: &ResolutionReadAudit,
) -> impl for<'a> Fn(rusqlite::hooks::AuthContext<'a>) -> rusqlite::hooks::Authorization
+ Send
+ Sync
+ 'static {
    use rusqlite::hooks::{AuthAction, Authorization};
    use std::sync::atomic::Ordering;
    let strict = audit.strict;
    let active = audit.active.clone();
    let scoped = audit.scoped.clone();
    let violations = audit.violations.clone();
    move |context| {
        if let AuthAction::Read { table_name, .. } = context.action {
            let protected = table_name.starts_with("resolution_")
                || table_name.starts_with("surface_")
                || table_name.starts_with("rust_resolution_")
                || table_name.starts_with("rust_placement_")
                || table_name.starts_with("python_unit_summary_")
                || table_name.starts_with("python_binding_")
                || table_name.starts_with("python_member_")
                || table_name.starts_with("python_import_operand")
                || table_name.starts_with("python_registry")
                || matches!(
                    table_name,
                    "csharp_using_publications"
                        | "csharp_global_using_extent"
                        | "csharp_compilation_using_coverage"
                        | "python_module_registry_writes"
                        | "python_import_module_operands"
                        | "python_package_path_extensions"
                        | "rust_macro_types"
                        | "rust_function_shapes"
                        | "rust_closure_literals"
                );
            if protected
                && active.load(Ordering::SeqCst)
                && (strict
                    || (table_name != "resolution_producer_epochs"
                        && !scoped.load(Ordering::SeqCst)))
            {
                violations
                    .lock()
                    .unwrap()
                    .push(format!("{table_name} (accessor {:?})", context.accessor));
                return Authorization::Deny;
            }
        }
        Authorization::Allow
    }
}

pub(super) fn install_resolution_read_audit(conn: &Connection, audit: &ResolutionReadAudit) {
    super::connection_authorizer::compose_guard(conn, resolution_audit_authorizer(audit))
        .expect("install resolution reader audit");
}

/// Audit each checked-out reader and the writer for the duration of an operation.
#[doc(hidden)]
pub fn with_store_resolution_read_audit<T>(
    store: &super::AnalyzerStore,
    strict: bool,
    action: impl FnOnce(&ResolutionReadAudit) -> T,
) -> T {
    use std::sync::atomic::Ordering;
    let audit = ResolutionReadAudit::new(strict);
    {
        let mut slot = store
            .resolution_read_audit
            .lock()
            .expect("resolution audit poisoned");
        assert!(
            slot.is_none(),
            "nested store resolution audits are unsupported"
        );
        *slot = Some(audit.clone());
    }
    struct Reset<'a> {
        store: &'a super::AnalyzerStore,
        audit: ResolutionReadAudit,
    }
    impl Drop for Reset<'_> {
        fn drop(&mut self) {
            self.audit.active.store(false, Ordering::SeqCst);
            *self
                .store
                .resolution_read_audit
                .lock()
                .expect("resolution audit poisoned") = None;
        }
    }
    let reset = Reset {
        store,
        audit: audit.clone(),
    };
    let writer_audit = audit.clone();
    store
        .conn
        .execute(move |conn| install_resolution_read_audit(conn, &writer_audit));
    let result = action(&audit);
    drop(reset);
    result
}

/// Count actual persisted Python summary row mutations during an operation.
#[doc(hidden)]
pub fn count_python_summary_writes<T>(
    store: &super::AnalyzerStore,
    action: impl FnOnce() -> T,
) -> (T, usize) {
    store.conn.execute(|conn| {
        conn.execute_batch("CREATE TEMP TABLE python_summary_write_counter(n INTEGER NOT NULL); INSERT INTO temp.python_summary_write_counter VALUES(0)").unwrap();
        let tables = conn.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name='resolution_unit_summaries' OR name GLOB 'resolution_unit_summary_*' OR name GLOB 'python_unit_summary_*') ORDER BY name").unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        for (index, table) in tables.iter().enumerate() {
            for (suffix, event) in [("i", "INSERT"), ("u", "UPDATE"), ("d", "DELETE")] {
                conn.execute_batch(&format!("CREATE TEMP TRIGGER py_summary_count_{index}_{suffix} AFTER {event} ON main.\"{table}\" BEGIN UPDATE python_summary_write_counter SET n=n+1; END")).unwrap();
            }
        }
    });
    let value = action();
    let count = store.conn.execute(|conn| {
        let count = conn.query_row("SELECT n FROM temp.python_summary_write_counter", [], |row| row.get::<_, usize>(0)).unwrap();
        let triggers = conn.prepare("SELECT name FROM sqlite_temp_schema WHERE type='trigger' AND name GLOB 'py_summary_count_*'").unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        for trigger in triggers { conn.execute_batch(&format!("DROP TRIGGER temp.\"{trigger}\"")).unwrap(); }
        conn.execute_batch("DROP TABLE temp.python_summary_write_counter").unwrap();
        count
    });
    (value, count)
}

#[cfg(test)]
mod resolution_read_audit_tests {
    use super::*;

    #[test]
    fn registered_gated_statements_prepare_under_audit() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut conn = store.conn.lock().unwrap();
        with_resolution_read_audit(&mut conn, false, |conn, audit| {
            for sql in [
                super::super::source_facts::REFERENCE_NAMES_IN_FILES_SQL,
                super::super::csharp_compilation::FILE_PROGRAM_EVIDENCE_SQL,
                super::super::csharp_compilation::extent::SOURCE_ENUMERATION_SQL,
                super::super::csharp_compilation::extent::BLOB_COVERING_GAP_SQL,
            ] {
                audit.prepare_gated(conn, sql).unwrap();
            }
            assert!(audit.violations().is_empty());
        });
    }

    #[test]
    fn audit_denies_unscoped_resolution_and_surface_reads() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_gap_reasons(blob_id INTEGER); CREATE TABLE surface_sets(blob_id INTEGER); CREATE TABLE blobs(id INTEGER); CREATE TABLE source_declarations(id INTEGER); CREATE TABLE resolution_producer_epochs(lang TEXT); CREATE TABLE csharp_using_publications(blob_id INTEGER); CREATE TABLE python_binding_source(blob_id INTEGER); CREATE TABLE rust_macro_types(blob_id INTEGER); CREATE TABLE rust_placement_root_route_seals(blob_id INTEGER); CREATE TABLE rust_placement_root_route_publications(blob_id INTEGER); CREATE TABLE python_unit_summary_versions(blob_id INTEGER); CREATE TABLE python_module_registry_writes(blob_id INTEGER); CREATE TABLE csharp_compilation_using_coverage(blob_id INTEGER);").unwrap();
        with_resolution_read_audit(&mut conn, true, |conn, audit| {
            assert!(conn.prepare("SELECT * FROM blobs").is_ok());
            assert!(conn.prepare("SELECT * FROM source_declarations").is_ok());
            assert!(
                conn.prepare("SELECT 1 FROM resolution_gap_reasons")
                    .is_err()
            );
            assert!(conn.prepare("SELECT 1 FROM surface_sets").is_err());
            assert!(
                conn.prepare("SELECT 1 FROM csharp_using_publications")
                    .is_err()
            );
            assert!(conn.prepare("SELECT 1 FROM python_binding_source").is_err());
            assert!(conn.prepare("SELECT 1 FROM rust_macro_types").is_err());
            for table in [
                "rust_placement_root_route_seals",
                "rust_placement_root_route_publications",
                "python_unit_summary_versions",
                "python_module_registry_writes",
                "csharp_compilation_using_coverage",
            ] {
                assert!(
                    conn.prepare(&format!("SELECT 1 FROM {table}")).is_err(),
                    "{table}"
                );
            }
            assert_eq!(audit.violations().len(), 10);
        });
        with_resolution_read_audit(&mut conn, false, |conn, audit| {
            assert!(
                conn.prepare("SELECT * FROM resolution_producer_epochs")
                    .is_ok()
            );
            assert!(
                conn.prepare("SELECT 1 FROM resolution_gap_reasons")
                    .is_err()
            );
            for table in [
                "rust_placement_root_route_seals",
                "rust_placement_root_route_publications",
            ] {
                assert!(
                    conn.prepare(&format!("SELECT 1 FROM {table}")).is_err(),
                    "{table}"
                );
            }
            assert_eq!(audit.violations().len(), 3);
        });
    }
}
