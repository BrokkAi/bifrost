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
    .with_result_type_identities(vec![
        Some(first_result_identity),
        None,
        Some(second_result_identity),
    ])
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
    allowed_maintenance_reads: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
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

    pub fn allowed_maintenance_reads(&self) -> Vec<(String, String)> {
        self.allowed_maintenance_reads.lock().unwrap().clone()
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

    let authorizer = resolution_audit_authorizer(conn, &audit, false);

    super::connection_authorizer::with_test_authorizer(conn, authorizer, |conn| {
        action(conn, &audit)
    })
}

impl ResolutionReadAudit {
    fn new(strict: bool) -> Self {
        Self {
            strict,
            active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            scoped: Default::default(),
            violations: Default::default(),
            allowed_maintenance_reads: Default::default(),
        }
    }
}

const EPOCH_AUDIT_TRIGGER_ACCESSORS: &[&str] = &[
    "workspace_selection_epochs_surface_sets_update",
    "workspace_selection_epochs_source_fact_manifests_insert",
    "workspace_selection_epochs_source_fact_manifests_delete",
    "workspace_selection_epochs_blobs_insert",
    "workspace_selection_epochs_blobs_update",
];

fn epoch_audit_triggers(conn: &Connection) -> std::collections::BTreeSet<String> {
    let _debug = brokk_bifrost_core::cache_db::sql_profile::DebugOnlySqlScope::enter();
    let mut triggers = std::collections::BTreeSet::new();
    let mut statement = conn
        .prepare("/* debug-only */ SELECT name FROM main.sqlite_schema WHERE type='trigger'")
        .unwrap();
    for name in statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
    {
        let name = name.unwrap();
        if EPOCH_AUDIT_TRIGGER_ACCESSORS.contains(&name.as_str()) {
            triggers.insert(name);
        }
    }
    let mut databases = conn
        .prepare("/* debug-only */ PRAGMA database_list")
        .unwrap();
    for name in databases
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
    {
        let raw_name = name.unwrap();
        let name = raw_name.replace('"', "\"\"");
        let kind = if raw_name.eq_ignore_ascii_case("main") {
            "type='view'"
        } else {
            "type IN ('view','trigger')"
        };
        let mut views = conn
            .prepare(&format!(
                "/* debug-only */ SELECT name FROM \"{name}\".sqlite_schema WHERE {kind}"
            ))
            .unwrap();
        for view in views.query_map([], |row| row.get::<_, String>(0)).unwrap() {
            let view = view.unwrap();
            triggers.retain(|trigger| !trigger.eq_ignore_ascii_case(&view));
        }
    }
    triggers
}

thread_local! {
    static RUST_HEAD_SEQ_BUMP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static RUST_HEAD_SEQ_UPDATE_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BLOB_INSERT_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BLOB_CASCADE_COST_CLEAR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BLOB_CASCADE_COST_UPDATE_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BLOB_INSERT_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SOURCE_ADMISSION_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static WORKSPACE_REVISION_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static WORKSPACE_FILE_VERSION_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EXISTING_BLOB_COST_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BLOB_SUMMARY_INVALIDATION_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EXISTING_BLOB_WITHDRAWAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BLOB_CASCADE_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn with_audit_scope<T>(
    key: &'static std::thread::LocalKey<std::cell::Cell<bool>>,
    action: impl FnOnce() -> T,
) -> T {
    key.with(|active| {
        assert!(!active.replace(true));
        struct Reset<'a>(&'a std::cell::Cell<bool>);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _reset = Reset(active);
        action()
    })
}

pub(super) fn with_blob_cascade_prepare_audit_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&BLOB_CASCADE_PREPARE, action)
}

pub(super) fn with_existing_blob_withdrawal_audit_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&EXISTING_BLOB_WITHDRAWAL, action)
}

pub(super) fn with_blob_summary_invalidation_prepare_audit_scope<T>(
    action: impl FnOnce() -> T,
) -> T {
    with_audit_scope(&BLOB_SUMMARY_INVALIDATION_PREPARE, action)
}

pub(super) fn with_workspace_file_version_prepare_audit_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&WORKSPACE_FILE_VERSION_PREPARE, action)
}

pub(super) fn with_workspace_revision_prepare_audit_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&WORKSPACE_REVISION_PREPARE, action)
}

pub(super) fn with_source_admission_prepare_audit_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&SOURCE_ADMISSION_PREPARE, action)
}

pub(super) struct SourceAdmissionStatement<'conn>(rusqlite::CachedStatement<'conn>);
impl SourceAdmissionStatement<'_> {
    pub(super) fn execute<P: rusqlite::Params>(mut self, params: P) -> rusqlite::Result<usize> {
        with_source_admission_prepare_audit_scope(|| self.0.execute(params))
    }
}
pub(super) fn prepare_source_admission_statement<'conn>(
    conn: &'conn Connection,
    sql: &str,
) -> rusqlite::Result<SourceAdmissionStatement<'conn>> {
    with_source_admission_prepare_audit_scope(|| conn.prepare_cached(sql))
        .map(SourceAdmissionStatement)
}

fn blob_insert_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&BLOB_INSERT_PREPARE, || {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                BLOB_INSERT_SEEN.with(|seen| seen.set(false));
            }
        }
        let _reset = Reset;
        action()
    })
}
fn blob_cost_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&BLOB_CASCADE_COST_CLEAR, || {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                BLOB_CASCADE_COST_UPDATE_SEEN.with(|seen| seen.set(false));
            }
        }
        let _reset = Reset;
        action()
    })
}
pub(super) fn execute_reinsert_blob_under_audit<P: rusqlite::Params>(
    conn: &Connection,
    params: P,
) -> rusqlite::Result<usize> {
    blob_insert_scope(|| {
        conn.prepare_cached(super::rust_crates::REINSERT_BLOB_SQL)?
            .execute(params)
    })
}
pub(super) fn execute_clear_blob_cascade_cost_under_audit(
    conn: &Connection,
    blob_id: i64,
) -> rusqlite::Result<usize> {
    blob_cost_scope(|| {
        conn.prepare("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1")?.execute([blob_id])
    })
}
#[cfg(test)]
fn with_blob_insert_prepare_audit_scope_raw<T>(action: impl FnOnce() -> T) -> T {
    blob_insert_scope(action)
}
#[cfg(test)]
fn with_blob_cascade_cost_clear_audit_scope_raw<T>(action: impl FnOnce() -> T) -> T {
    blob_cost_scope(action)
}

pub(super) fn with_rust_head_parsed_seq_bump_audit_scope<T>(action: impl FnOnce() -> T) -> T {
    with_audit_scope(&RUST_HEAD_SEQ_BUMP, || {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                RUST_HEAD_SEQ_UPDATE_SEEN.with(|seen| seen.set(false));
            }
        }
        let _reset = Reset;
        action()
    })
}

pub(super) struct ExistingBlobCostAuditGuard;
impl Drop for ExistingBlobCostAuditGuard {
    fn drop(&mut self) {
        EXISTING_BLOB_COST_PREPARE.with(|active| active.set(false));
    }
}
pub(super) fn enter_existing_blob_cost_audit_scope() -> ExistingBlobCostAuditGuard {
    EXISTING_BLOB_COST_PREPARE.with(|active| assert!(!active.replace(true)));
    ExistingBlobCostAuditGuard
}

fn resolution_audit_authorizer(
    conn: &Connection,
    audit: &ResolutionReadAudit,
    is_writer: bool,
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
    let allowed = audit.allowed_maintenance_reads.clone();
    let epoch_triggers = std::sync::Mutex::new(if is_writer {
        epoch_audit_triggers(conn)
    } else {
        Default::default()
    });
    move |context| {
        match context.action {
            AuthAction::CreateView { view_name } | AuthAction::CreateTempView { view_name } => {
                epoch_triggers
                    .lock()
                    .unwrap()
                    .retain(|name| !name.eq_ignore_ascii_case(view_name))
            }
            AuthAction::CreateTrigger { trigger_name, .. }
            | AuthAction::CreateTempTrigger { trigger_name, .. } => {
                epoch_triggers
                    .lock()
                    .unwrap()
                    .retain(|name| !name.eq_ignore_ascii_case(trigger_name));
            }
            AuthAction::Attach { .. } => epoch_triggers.lock().unwrap().clear(),
            _ => {}
        }
        if is_writer && !strict && active.load(Ordering::SeqCst) && context.accessor.is_none() {
            let reset = matches!(
                context.action,
                AuthAction::Select
                    | AuthAction::Delete { .. }
                    | AuthAction::Insert { .. }
                    | AuthAction::Update { .. }
                    | AuthAction::CreateView { .. }
                    | AuthAction::CreateTempView { .. }
                    | AuthAction::CreateTrigger { .. }
                    | AuthAction::CreateTempTrigger { .. }
                    | AuthAction::Attach { .. }
            );
            if BLOB_INSERT_PREPARE.with(std::cell::Cell::get) {
                if context.database_name == Some("main")
                    && matches!(
                        context.action,
                        AuthAction::Insert {
                            table_name: "blobs"
                        }
                    )
                {
                    BLOB_INSERT_SEEN.with(|seen| seen.set(true));
                } else if reset {
                    BLOB_INSERT_SEEN.with(|seen| seen.set(false));
                }
            }
            if BLOB_CASCADE_COST_CLEAR.with(std::cell::Cell::get) {
                if context.database_name == Some("main")
                    && matches!(
                        context.action,
                        AuthAction::Update {
                            table_name: "blobs",
                            column_name: "cascade_logical_rows" | "cascade_payload_bytes"
                        }
                    )
                {
                    BLOB_CASCADE_COST_UPDATE_SEEN.with(|seen| seen.set(true));
                } else if reset {
                    BLOB_CASCADE_COST_UPDATE_SEEN.with(|seen| seen.set(false));
                }
            }
        }
        if is_writer
            && !strict
            && RUST_HEAD_SEQ_BUMP.with(std::cell::Cell::get)
            && matches!(
                context.action,
                AuthAction::Update {
                    table_name: "rust_crate_reconciliations",
                    column_name: "head_parsed_seq"
                }
            )
        {
            RUST_HEAD_SEQ_UPDATE_SEEN.with(|seen| seen.set(true));
        }
        if let AuthAction::Read {
            table_name,
            column_name,
            ..
        } = context.action
        {
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && context.database_name == Some("main")
                && BLOB_INSERT_PREPARE.with(std::cell::Cell::get)
                && BLOB_INSERT_SEEN.with(std::cell::Cell::get)
            {
                if context.accessor == Some("workspace_selection_epochs_blobs_insert")
                    && epoch_triggers
                        .lock()
                        .unwrap()
                        .contains("workspace_selection_epochs_blobs_insert")
                    && matches!(
                        table_name,
                        "resolution_unit_summary_members" | "resolution_unit_summary_versions"
                    )
                {
                    allowed.lock().unwrap().push((
                        "workspace_selection_epochs_blobs_insert".to_owned(),
                        table_name.to_owned(),
                    ));
                    return Authorization::Allow;
                }
                if context.accessor.is_none()
                    && matches!(
                        (table_name, column_name),
                        (
                            "surface_sets"
                                | "rust_placement_root_route_seals"
                                | "resolution_unit_summary_members"
                                | "resolution_capsule_inputs"
                                | "resolution_binding_scopes"
                                | "python_package_path_extensions"
                                | "python_import_module_operands"
                                | "python_binding_source"
                                | "csharp_using_publications",
                            "blob_id"
                        ) | ("resolution_fragment_interiors", "blob_id" | "lang")
                    )
                {
                    allowed.lock().unwrap().push((
                        "blob_insert_fk".to_owned(),
                        format!("{table_name}.{column_name}"),
                    ));
                    return Authorization::Allow;
                }
            }

            if is_writer
                && !strict
                && table_name == "rust_crate_reconciliations"
                && matches!(
                    column_name,
                    "workspace_id" | "generation" | "head_parsed_seq"
                )
                && RUST_HEAD_SEQ_BUMP.with(std::cell::Cell::get)
                && RUST_HEAD_SEQ_UPDATE_SEEN.with(std::cell::Cell::get)
            {
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && EXISTING_BLOB_WITHDRAWAL.with(std::cell::Cell::get)
                && BLOB_CASCADE_PREPARE.with(std::cell::Cell::get)
            {
                allowed.lock().unwrap().push((
                    "blob_delete_cascade".to_owned(),
                    format!("{table_name}.{column_name} ({:?})", context.accessor),
                ));
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && EXISTING_BLOB_WITHDRAWAL.with(std::cell::Cell::get)
                && BLOB_SUMMARY_INVALIDATION_PREPARE.with(std::cell::Cell::get)
                && context.accessor.is_none()
                && matches!(
                    (table_name, column_name),
                    (
                        "rust_crate_reconciliations",
                        "head_parsed_seq" | "workspace_id" | "generation"
                    ) | ("resolution_unit_summary_members", "blob_id" | "summary_id")
                        | (
                            "resolution_unit_summary_versions",
                            "summary_id"
                                | "workspace_id"
                                | "generation"
                                | "lang"
                                | "valid_from"
                                | "valid_until"
                        )
                        | (
                            "rust_placement_root_route_publications"
                                | "rust_placement_root_route_seals"
                                | "rust_placement_root_route_selections"
                                | "rust_placement_root_route_witnesses",
                            _
                        )
                )
            {
                allowed.lock().unwrap().push((
                    "blob_summary_invalidation".to_owned(),
                    format!("{table_name}.{column_name}"),
                ));
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && EXISTING_BLOB_COST_PREPARE.with(std::cell::Cell::get)
                && context.accessor.is_none()
                && matches!(
                    table_name,
                    "resolution_fragment_interiors"
                        | "resolution_semantic_sites"
                        | "surface_sets"
                        | "rust_placement_root_route_publications"
                        | "rust_placement_root_route_seals"
                        | "rust_placement_root_route_selections"
                        | "rust_placement_root_route_witnesses"
                )
            {
                allowed.lock().unwrap().push((
                    "existing_blob_cascade_cost".to_owned(),
                    format!("{table_name}.{column_name}"),
                ));
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && WORKSPACE_FILE_VERSION_PREPARE.with(std::cell::Cell::get)
                && context.accessor.is_none()
                && column_name == "manifest_file_version_id"
                && matches!(
                    table_name,
                    "rust_package_route_input_versions"
                        | "rust_package_route_versions"
                        | "rust_resolution_unit_summary_versions"
                        | "rust_unit_manifest_bindings"
                )
            {
                allowed.lock().unwrap().push((
                    "workspace_file_version_fk".to_owned(),
                    format!("{table_name}.{column_name}"),
                ));
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && WORKSPACE_REVISION_PREPARE.with(std::cell::Cell::get)
                && context.accessor.is_none()
                && matches!(
                    (table_name, column_name),
                    (
                        "rust_package_route_active_attempts"
                            | "rust_package_route_publications"
                            | "rust_placement_root_route_publications"
                            | "rust_unit_manifest_binding_receipts",
                        "workspace_id" | "lang" | "generation" | "revision"
                    ) | (
                        "rust_unit_manifest_bindings"
                            | "csharp_compilation_using_coverage"
                            | "csharp_global_using_extent",
                        "workspace_id" | "lang" | "generation" | "valid_from"
                    )
                )
            {
                allowed.lock().unwrap().push((
                    "workspace_revision_fk".to_owned(),
                    format!("{table_name}.{column_name}"),
                ));
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && context.database_name == Some("main")
                && BLOB_CASCADE_COST_CLEAR.with(std::cell::Cell::get)
                && BLOB_CASCADE_COST_UPDATE_SEEN.with(std::cell::Cell::get)
                && context.accessor == Some("workspace_selection_epochs_blobs_update")
                && epoch_triggers
                    .lock()
                    .unwrap()
                    .contains("workspace_selection_epochs_blobs_update")
                && matches!(
                    table_name,
                    "resolution_unit_summary_members" | "resolution_unit_summary_versions"
                )
            {
                allowed.lock().unwrap().push((
                    "workspace_selection_epochs_blobs_update".to_owned(),
                    table_name.to_owned(),
                ));
                return Authorization::Allow;
            }
            if is_writer
                && !strict
                && active.load(Ordering::SeqCst)
                && SOURCE_ADMISSION_PREPARE.with(std::cell::Cell::get)
                && context.accessor.is_none_or(|accessor| {
                    !EPOCH_AUDIT_TRIGGER_ACCESSORS.contains(&accessor)
                        || (context.database_name == Some("main")
                            && epoch_triggers.lock().unwrap().contains(accessor))
                })
                && matches!(
                    (context.accessor, table_name),
                    (
                        Some("surface_admitted_sources"),
                        "surface_sets" | "resolution_fragment_interiors"
                    ) | (
                        Some(
                            "blob_meta_admission_after_insert" | "blob_meta_admission_after_update"
                        ),
                        "surface_admitted_sources"
                    ) | (
                        Some(
                            "source_fact_manifests_admission_after_insert"
                                | "source_fact_manifests_admission_after_update"
                        ),
                        "surface_admitted_sources" | "surface_sets"
                    ) | (
                        Some("source_rust_manifests_admission_after_insert"),
                        "surface_admitted_sources" | "surface_sets"
                    ) | (
                        Some(
                            "analysis_epochs_admission_after_insert"
                                | "analysis_epochs_admission_after_update"
                                | "resolution_producer_epochs_admission_after_insert"
                                | "resolution_producer_epochs_admission_after_update"
                        ),
                        "surface_admitted_sources" | "surface_sets"
                    ) | (
                        Some("source_declaration_visibility_manifests_admission_after_insert"),
                        "surface_admitted_sources" | "surface_sets"
                    ) | (
                        Some("workspace_selection_epochs_surface_sets_update"),
                        "surface_sets"
                            | "resolution_unit_summary_members"
                            | "resolution_unit_summary_versions"
                    ) | (
                        Some(
                            "workspace_selection_epochs_source_fact_manifests_insert"
                                | "workspace_selection_epochs_source_fact_manifests_delete"
                        ),
                        "resolution_unit_summary_members" | "resolution_unit_summary_versions"
                    ) | (
                        Some(
                            "workspace_selection_epochs_resolution_producer_epochs_insert"
                                | "workspace_selection_epochs_resolution_producer_epochs_update"
                        ),
                        "resolution_unit_summaries" | "resolution_unit_summary_versions"
                    ) | (
                        Some(
                            "blob_meta_admission_after_insert" | "blob_meta_admission_after_update"
                        ),
                        "surface_sets"
                    )
                )
            {
                allowed
                    .lock()
                    .unwrap()
                    .push((context.accessor.unwrap().to_owned(), table_name.to_owned()));
                return Authorization::Allow;
            }
            let protected = table_name.starts_with("resolution_")
                || table_name.starts_with("surface_")
                || table_name.starts_with("rust_resolution_")
                || table_name.starts_with("rust_placement_")
                || table_name.starts_with("rust_package_route_")
                || table_name.starts_with("rust_unit_manifest_binding")
                || table_name.starts_with("rust_summary_")
                || table_name.starts_with("rust_feature_")
                || table_name.starts_with("rust_frontier_")
                || table_name.starts_with("python_unit_summary_")
                || table_name.starts_with("python_binding_")
                || table_name.starts_with("python_member_")
                || table_name.starts_with("python_import_operand")
                || table_name.starts_with("python_registry")
                || matches!(
                    table_name,
                    "rust_crate_reconciliations"
                        | "rust_content_frontiers"
                        | "csharp_using_publications"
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
                violations.lock().unwrap().push(format!(
                    "{table_name}.{column_name} (accessor {:?}, writer {is_writer})",
                    context.accessor
                ));
                return Authorization::Deny;
            }
        }
        Authorization::Allow
    }
}

pub(super) fn install_resolution_read_audit(conn: &Connection, audit: &ResolutionReadAudit) {
    super::connection_authorizer::compose_guard(
        conn,
        resolution_audit_authorizer(conn, audit, false),
    )
    .expect("install resolution reader audit");
}

#[test]
fn rust_head_sequence_audit_scope_allows_only_update_inputs() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE rust_crate_reconciliations(workspace_id TEXT, generation INTEGER, head_parsed_seq INTEGER, revision INTEGER, summary_attempted_seq INTEGER);
         CREATE TABLE workspace_file_versions(blob_oid TEXT, lang TEXT, input_kind TEXT, workspace_id TEXT, generation INTEGER, valid_from INTEGER, valid_until INTEGER);
         CREATE INDEX idx_workspace_file_versions_blob_root ON workspace_file_versions(blob_oid);
         CREATE TABLE workspace_heads(workspace_id TEXT, lang TEXT, generation INTEGER, revision INTEGER);",
    ).unwrap();
    let audit = ResolutionReadAudit::new(false);
    let authorizer = resolution_audit_authorizer(&conn, &audit, true);
    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        let tx = conn.transaction().unwrap();
        super::source_publication::invalidate_rust_head_attempts(&tx, &["fixture".into()]).unwrap();
        tx.rollback().unwrap();
        assert!(audit.violations().is_empty(), "{:?}", audit.violations());
        assert!(
            conn.prepare("SELECT head_parsed_seq FROM rust_crate_reconciliations")
                .is_err()
        );
        assert!(
            with_rust_head_parsed_seq_bump_audit_scope(
                || conn.prepare("SELECT head_parsed_seq FROM rust_crate_reconciliations")
            )
            .is_err()
        );
        assert!(
            with_rust_head_parsed_seq_bump_audit_scope(
                || conn.prepare("SELECT revision FROM rust_crate_reconciliations")
            )
            .is_err()
        );
        assert!(
            with_rust_head_parsed_seq_bump_audit_scope(
                || conn.prepare("SELECT summary_attempted_seq FROM rust_crate_reconciliations")
            )
            .is_err()
        );
        assert_eq!(audit.violations().len(), 4);
    });
}

#[test]
fn direct_surface_admission_view_reads_are_denied_on_writer_and_reader() {
    for is_writer in [false, true] {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE surface_sets(set_id INTEGER); CREATE VIEW surface_admitted_sources AS SELECT set_id FROM surface_sets;").unwrap();
        let audit = ResolutionReadAudit::new(false);

        let authorizer = resolution_audit_authorizer(&conn, &audit, is_writer);

        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            assert!(
                conn.prepare("SELECT * FROM surface_admitted_sources")
                    .is_err()
            );
        });
        assert!(!audit.violations().is_empty());
    }
}

#[test]
fn direct_fk_child_reads_remain_denied_on_writer_and_reader() {
    for is_writer in [false, true] {
        for strict in [false, true] {
            let mut conn = Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE rust_unit_manifest_bindings(workspace_id TEXT, lang TEXT, generation INTEGER, valid_from INTEGER)").unwrap();
            let audit = ResolutionReadAudit::new(strict);
            let authorizer = resolution_audit_authorizer(&conn, &audit, is_writer);
            super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
                assert!(
                    conn.prepare("SELECT workspace_id FROM rust_unit_manifest_bindings")
                        .is_err()
                );
            });
            assert!(!audit.violations().is_empty());
        }
    }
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
    store.conn.execute(move |conn| {
        super::connection_authorizer::compose_guard(
            conn,
            resolution_audit_authorizer(conn, &writer_audit, true),
        )
        .expect("install resolution writer audit")
    });
    let result = action(&audit);
    drop(reset);
    result
}

thread_local! {
    static FAIL_DATA_VERSION_WITNESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn data_version_witness_failure_enabled() -> bool {
    FAIL_DATA_VERSION_WITNESS.with(std::cell::Cell::get)
}

/// Force persistent publication witness reads on this thread to fail.
pub fn with_failing_data_version_witness<T>(action: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAIL_DATA_VERSION_WITNESS.with(|flag| flag.set(false));
        }
    }
    FAIL_DATA_VERSION_WITNESS.with(|flag| assert!(!flag.replace(true)));
    let _reset = Reset;
    action()
}

/// Count the persistent store's cross-connection publication witness probes.
pub fn with_data_version_probe_count<T>(
    store: &super::AnalyzerStore,
    action: impl FnOnce() -> T,
) -> (T, usize) {
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_statement_listener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert!(store.db_path().is_some());
    store.publication_stamp().expect("open publication witness");
    let count = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&count);
    let guard = attach_statement_listener(
        store
            .data_version_witness
            .lock()
            .unwrap()
            .as_ref()
            .expect("persistent witness"),
        Arc::new(move |event| {
            if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                && sql
                    .trim()
                    .trim_end_matches(';')
                    .eq_ignore_ascii_case("PRAGMA main.data_version")
            {
                observed.fetch_add(1, Ordering::SeqCst);
            }
        }),
    );
    let result = action();
    drop(guard);
    (result, count.load(Ordering::SeqCst))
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
    fn audit_denies_unscoped_rust_summary_and_route_reads() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tables = [
            "rust_crate_reconciliations",
            "rust_package_route_example",
            "rust_unit_manifest_binding_example",
            "rust_summary_example",
            "rust_feature_example",
            "rust_frontier_example",
            "rust_content_frontiers",
        ];
        for table in tables {
            conn.execute_batch(&format!("CREATE TABLE {table}(id INTEGER)"))
                .unwrap();
        }
        with_resolution_read_audit(&mut conn, true, |conn, audit| {
            for table in tables {
                assert!(
                    conn.prepare(&format!("SELECT id FROM {table}")).is_err(),
                    "{table}"
                );
            }
            assert_eq!(audit.violations().len(), tables.len());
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

#[test]
fn source_admission_epoch_trigger_audit_scope_is_narrow() {
    let tables = [
        "surface_sets",
        "resolution_unit_summary_members",
        "resolution_unit_summary_versions",
    ];
    for table in tables {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(&format!("CREATE TABLE {table}(value INTEGER)"))
            .unwrap();
        let audit = ResolutionReadAudit::new(false);

        let authorizer = resolution_audit_authorizer(&conn, &audit, true);

        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            assert!(
                with_source_admission_prepare_audit_scope(
                    || conn.prepare(&format!("SELECT value FROM {table}"))
                )
                .is_err(),
                "direct read of {table}"
            );
        });
    }
    for trigger in [
        "workspace_selection_epochs_surface_sets_update",
        "workspace_selection_epochs_source_fact_manifests_insert",
        "workspace_selection_epochs_source_fact_manifests_delete",
    ] {
        for table in tables {
            let should_allow = table != "surface_sets"
                || trigger == "workspace_selection_epochs_surface_sets_update";
            for strict in [false, true] {
                let mut conn = Connection::open_in_memory().unwrap();
                conn.execute_batch(&format!("CREATE TABLE driver(value INTEGER); CREATE TABLE {table}(value INTEGER); CREATE TRIGGER {trigger} AFTER UPDATE ON driver BEGIN SELECT value FROM {table}; END;")).unwrap();
                let audit = ResolutionReadAudit::new(strict);

                let authorizer = resolution_audit_authorizer(&conn, &audit, true);

                super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
                    let result = with_source_admission_prepare_audit_scope(|| {
                        conn.prepare("UPDATE driver SET value=1")
                    });
                    assert_eq!(
                        result.is_ok(),
                        should_allow && !strict,
                        "{trigger} reading {table}, strict={strict}"
                    );
                });
            }
        }
    }
    for trigger in [
        "workspace_selection_epochs_surface_sets_insert",
        "workspace_selection_epochs_surface_sets_delete",
        "workspace_selection_epochs_blobs_insert",
        "workspace_selection_epochs_blobs_delete",
    ] {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(&format!("CREATE TABLE driver(value INTEGER); CREATE TABLE surface_sets(value INTEGER); CREATE TRIGGER {trigger} AFTER UPDATE ON driver BEGIN SELECT value FROM surface_sets; END;")).unwrap();
        let audit = ResolutionReadAudit::new(false);

        let authorizer = resolution_audit_authorizer(&conn, &audit, true);

        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            assert!(
                with_source_admission_prepare_audit_scope(
                    || conn.prepare("UPDATE driver SET value=1")
                )
                .is_err(),
                "{trigger}"
            );
        });
    }
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE surface_sets(value INTEGER); CREATE TEMP VIEW workspace_selection_epochs_surface_sets_update AS SELECT value FROM main.surface_sets;").unwrap();
    let audit = ResolutionReadAudit::new(false);
    let authorizer = resolution_audit_authorizer(&conn, &audit, true);
    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        assert!(
            conn.prepare("SELECT * FROM temp.workspace_selection_epochs_surface_sets_update")
                .is_err()
        );
    });
}

#[test]
fn blob_insert_prepare_audit_scope_is_narrow() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let mut conn = store.conn.lock().unwrap();
    assert_eq!(
        conn.pragma_query_value(None, "foreign_keys", |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    for (table, column) in [
        ("surface_sets", "blob_id"),
        ("resolution_unit_summary_members", "blob_id"),
        ("resolution_unit_summary_versions", "workspace_id"),
        ("surface_sets", "set_id"),
    ] {
        let audit = ResolutionReadAudit::new(false);

        let authorizer = resolution_audit_authorizer(&conn, &audit, true);

        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            assert!(
                with_blob_insert_prepare_audit_scope_raw(|| conn
                    .prepare(&format!("SELECT {column} FROM {table}"))
                    .is_err()),
                "{table}.{column}"
            );
        });
    }
    for (writer, strict, scoped, expected) in [
        (true, false, true, true),
        (true, true, true, false),
        (false, false, true, false),
        (true, false, false, false),
    ] {
        let audit = ResolutionReadAudit::new(strict);

        let authorizer = resolution_audit_authorizer(&conn, &audit, writer);

        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            let result = if scoped {
                conn.flush_prepared_statement_cache();
                execute_reinsert_blob_under_audit(
                    conn,
                    rusqlite::params![
                        Option::<i64>::None,
                        "a".repeat(40),
                        "rust",
                        1,
                        Vec::<u8>::new()
                    ],
                )
                .is_ok()
            } else {
                conn.prepare(super::rust_crates::REINSERT_BLOB_SQL).is_ok()
            };
            assert_eq!(
                result, expected,
                "writer={writer}, strict={strict}, scoped={scoped}"
            );
        });
        if expected {
            assert!(audit.violations().is_empty(), "{:?}", audit.violations());
            let reads = audit.allowed_maintenance_reads();
            assert!(
                reads.iter().any(|(source, _)| source == "blob_insert_fk"),
                "{reads:?}"
            );
            assert!(
                reads
                    .iter()
                    .any(|(source, _)| source == "workspace_selection_epochs_blobs_insert"),
                "{reads:?}"
            );
            assert!(
                reads.iter().all(|(source, _)| !matches!(
                    source.as_str(),
                    "blob_delete_cascade"
                        | "blob_summary_invalidation"
                        | "existing_blob_cascade_cost"
                )),
                "{reads:?}"
            );
        }
    }
}

#[test]
fn blob_cost_and_insert_audit_scope_are_narrow() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let mut conn = store.conn.lock().unwrap();
    conn.execute("INSERT INTO blobs(id, blob_oid, lang, generation, parse_variant) VALUES(1, ?1, 'rust', 1, x'')", ["c".repeat(40)]).unwrap();
    for (writer, strict, scoped, expected) in [
        (true, false, true, true),
        (true, true, true, false),
        (false, false, true, false),
        (true, false, false, false),
    ] {
        conn.flush_prepared_statement_cache();
        let audit = ResolutionReadAudit::new(strict);

        let authorizer = resolution_audit_authorizer(&conn, &audit, writer);

        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            let result = if scoped {
                execute_clear_blob_cascade_cost_under_audit(conn, 1).is_ok()
            } else {
                conn.execute("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1", [1]).is_ok()
            };
            assert_eq!(
                result, expected,
                "writer={writer}, strict={strict}, scoped={scoped}"
            );
        });
        if expected {
            assert!(audit.violations().is_empty());
            let reads = audit.allowed_maintenance_reads();
            assert!(
                reads
                    .iter()
                    .any(|(name, _)| name == "workspace_selection_epochs_blobs_update"),
                "{reads:?}"
            );
            assert!(reads.iter().all(|(name, _)| !matches!(
                name.as_str(),
                "blob_delete_cascade" | "blob_summary_invalidation" | "existing_blob_cascade_cost"
            )));
        }
    }
    let audit = ResolutionReadAudit::new(false);

    let authorizer = resolution_audit_authorizer(&conn, &audit, true);

    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        with_blob_insert_prepare_audit_scope_raw(|| {
            conn.prepare(super::rust_crates::REINSERT_BLOB_SQL).unwrap();
            assert!(conn.prepare("SELECT blob_id FROM surface_sets").is_err());
            assert!(
                conn.prepare("SELECT blob_id FROM resolution_unit_summary_members")
                    .is_err()
            );
        });
        with_blob_cascade_cost_clear_audit_scope_raw(|| {
            conn.prepare("UPDATE blobs SET cascade_logical_rows = NULL, cascade_payload_bytes = NULL WHERE id = ?1").unwrap();
            assert!(
                conn.prepare("SELECT blob_id FROM resolution_unit_summary_members")
                    .is_err()
            );
            assert!(
                conn.prepare("UPDATE blobs SET generation = 1 WHERE id = 1")
                    .is_err()
            );
        });
    });
}

#[test]
fn epoch_trigger_audit_scope_rejects_colliding_views() {
    for name in [
        "workspace_selection_epochs_surface_sets_update",
        "workspace_selection_epochs_blobs_update",
    ] {
        for preexisting in [true, false] {
            let store = super::AnalyzerStore::open_ephemeral().unwrap();
            let mut conn = store.conn.lock().unwrap();
            conn.execute_batch("CREATE TABLE driver(value INTEGER)")
                .unwrap();
            let sql = if name.ends_with("surface_sets_update") {
                format!("CREATE TEMP VIEW {name} AS SELECT set_id FROM main.surface_sets")
            } else {
                format!(
                    "CREATE TEMP VIEW {name} AS SELECT blob_id FROM main.resolution_unit_summary_members"
                )
            };
            if preexisting {
                conn.execute_batch(&sql).unwrap();
            }
            let audit = ResolutionReadAudit::new(false);

            let authorizer = resolution_audit_authorizer(&conn, &audit, true);

            super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
                if !preexisting {
                    conn.execute_batch(&sql).unwrap();
                }
                with_source_admission_prepare_audit_scope(|| {
                    assert!(conn.prepare(&format!("SELECT * FROM temp.{name}")).is_err());
                    assert!(
                        conn.prepare(&format!(
                            "UPDATE driver SET value=1 WHERE EXISTS(SELECT 1 FROM temp.{name})"
                        ))
                        .is_err()
                    );
                });
            });
        }
    }
}

#[test]
fn epoch_audit_scope_attached_database_is_not_main() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let mut conn = store.conn.lock().unwrap();
    conn.execute_batch("ATTACH ':memory:' AS other; CREATE TABLE other.blobs(id INTEGER, generation INTEGER); CREATE TABLE other.surface_sets(blob_id INTEGER)").unwrap();
    let audit = ResolutionReadAudit::new(false);

    let authorizer = resolution_audit_authorizer(&conn, &audit, true);

    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        with_blob_insert_prepare_audit_scope_raw(|| {
            conn.prepare("INSERT INTO other.blobs(id) VALUES(1)")
                .unwrap();
            assert!(!BLOB_INSERT_SEEN.with(std::cell::Cell::get));
            assert!(
                conn.prepare("SELECT blob_id FROM other.surface_sets")
                    .is_err()
            );
        });
        with_blob_cascade_cost_clear_audit_scope_raw(|| {
            conn.prepare("UPDATE other.blobs SET generation=1").unwrap();
            assert!(!BLOB_CASCADE_COST_UPDATE_SEEN.with(std::cell::Cell::get));
        });
        conn.execute_batch("ATTACH ':memory:' AS later").unwrap();
        assert!(
            with_source_admission_prepare_audit_scope(
                || conn.prepare("UPDATE surface_sets SET admitted=admitted")
            )
            .is_err()
        );
    });
}

#[test]
fn epoch_audit_scope_connection_isolation() {
    for writer_collision in [false, true] {
        let mut writer = Connection::open_in_memory().unwrap();
        writer.execute_batch("CREATE TABLE driver(value INTEGER); CREATE TABLE resolution_unit_summary_members(blob_id INTEGER); CREATE TRIGGER workspace_selection_epochs_surface_sets_update AFTER UPDATE ON driver BEGIN SELECT blob_id FROM resolution_unit_summary_members; END;").unwrap();
        let mut reader = Connection::open_in_memory().unwrap();
        reader
            .execute_batch("CREATE TABLE resolution_unit_summary_members(blob_id INTEGER)")
            .unwrap();
        if !writer_collision {
            reader.execute_batch("CREATE TEMP VIEW workspace_selection_epochs_surface_sets_update AS SELECT blob_id FROM main.resolution_unit_summary_members").unwrap();
        }
        let audit = ResolutionReadAudit::new(false);
        let authorizer = resolution_audit_authorizer(&writer, &audit, true);
        super::connection_authorizer::with_test_authorizer(&mut writer, authorizer, |writer| {
            if writer_collision {
                writer.execute_batch("CREATE TEMP VIEW workspace_selection_epochs_surface_sets_update AS SELECT blob_id FROM main.resolution_unit_summary_members").unwrap();
            }
            let reader_authorizer = resolution_audit_authorizer(&reader, &audit, false);
            super::connection_authorizer::with_test_authorizer(
                &mut reader,
                reader_authorizer,
                |_| {},
            );
            let result = with_source_admission_prepare_audit_scope(|| {
                writer.prepare("UPDATE driver SET value=1").is_ok()
            });
            assert_eq!(result, !writer_collision);
        });
    }
}

#[test]
fn epoch_audit_scope_rejects_colliding_temp_triggers() {
    for (name, preexisting) in [
        ("workspace_selection_epochs_surface_sets_update", true),
        ("workspace_selection_epochs_blobs_update", false),
    ] {
        let store = super::AnalyzerStore::open_ephemeral().unwrap();
        let mut conn = store.conn.lock().unwrap();
        conn.execute_batch("CREATE TABLE driver(value INTEGER)")
            .unwrap();
        let sql = format!(
            "CREATE TEMP TRIGGER {name} BEFORE UPDATE ON main.driver BEGIN SELECT blob_id FROM resolution_unit_summary_members; END;"
        );
        if preexisting {
            conn.execute_batch(&sql).unwrap();
        }
        let audit = ResolutionReadAudit::new(false);
        let authorizer = resolution_audit_authorizer(&conn, &audit, true);
        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            if !preexisting {
                conn.execute_batch(&sql).unwrap();
            }
            with_source_admission_prepare_audit_scope(|| {
                assert!(conn.prepare("UPDATE driver SET value=1").is_err())
            });
            if !preexisting {
                assert!(execute_clear_blob_cascade_cost_under_audit(conn, 1).is_err());
            }
        });
    }
}

#[test]
fn blob_insert_audit_scope_covers_expired_cached_statement_execution() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let mut conn = store.conn.lock().unwrap();
    conn.prepare_cached(super::rust_crates::REINSERT_BLOB_SQL)
        .unwrap()
        .execute(rusqlite::params![
            Option::<i64>::None,
            "a".repeat(40),
            "rust",
            1,
            Vec::<u8>::new()
        ])
        .unwrap();
    let audit = ResolutionReadAudit::new(false);
    let authorizer = resolution_audit_authorizer(&conn, &audit, true);
    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        assert_eq!(
            execute_reinsert_blob_under_audit(
                conn,
                rusqlite::params![
                    Option::<i64>::None,
                    "b".repeat(40),
                    "rust",
                    1,
                    Vec::<u8>::new()
                ]
            )
            .unwrap(),
            1
        );
        let blob_id = conn.last_insert_rowid();
        assert_eq!(
            execute_clear_blob_cascade_cost_under_audit(conn, blob_id).unwrap(),
            1
        );
        assert!(audit.violations().is_empty(), "{:?}", audit.violations());
        let reads = audit.allowed_maintenance_reads();
        for name in [
            "blob_insert_fk",
            "workspace_selection_epochs_blobs_insert",
            "workspace_selection_epochs_blobs_update",
        ] {
            assert!(reads.iter().any(|(source, _)| source == name), "{reads:?}");
        }
        assert!(
            reads.iter().all(|(source, _)| !matches!(
                source.as_str(),
                "blob_delete_cascade" | "blob_summary_invalidation" | "existing_blob_cascade_cost"
            )),
            "{reads:?}"
        );
    });
}

#[test]
fn source_admission_warm_cache_and_schema_expiry_audit_regression() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let mut conn = store.conn.lock().unwrap();
    for id in 1..=3 {
        conn.execute("INSERT INTO blobs(id,blob_oid,lang,generation,parse_variant) VALUES(?1,?2,'rust',1,x'')", rusqlite::params![id, format!("{id:040x}")]).unwrap();
        conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,0)", [id]).unwrap();
    }
    let sql = "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,0,0,0,0,0,0,0,1,0,'building')";
    conn.prepare_cached(sql).unwrap().execute([1]).unwrap();
    let audit = ResolutionReadAudit::new(false);
    let authorizer = resolution_audit_authorizer(&conn, &audit, true);
    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        super::source_facts::prepare_source_admission(conn, sql)
            .unwrap()
            .execute([2])
            .unwrap();
        let statement = super::source_facts::prepare_source_admission(conn, sql).unwrap();
        assert!(!SOURCE_ADMISSION_PREPARE.with(std::cell::Cell::get));
        conn.execute_batch("CREATE TEMP TABLE mid_audit_schema_bump(x INTEGER); DROP TABLE temp.mid_audit_schema_bump;").unwrap();
        statement.execute([3]).unwrap();
        assert!(!SOURCE_ADMISSION_PREPARE.with(std::cell::Cell::get));
        assert!(
            audit
                .allowed_maintenance_reads()
                .iter()
                .all(|(source, _)| !matches!(
                    source.as_str(),
                    "blob_delete_cascade"
                        | "blob_summary_invalidation"
                        | "existing_blob_cascade_cost"
                ))
        );
        assert!(audit.violations().is_empty(), "{:?}", audit.violations());
        assert!(
            conn.prepare("SELECT blob_id FROM resolution_unit_summary_members")
                .is_err()
        );
    });
}

#[test]
fn source_admission_seal_warm_cache_audit_regression() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let mut conn = store.conn.lock().unwrap();
    conn.execute(
        "INSERT INTO blobs(id,blob_oid,lang,generation,parse_variant) VALUES(1,?1,'rust',1,x'')",
        ["a".repeat(40)],
    )
    .unwrap();
    conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1)", []).unwrap();
    conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(1,1,0,0,0,0,0,0,0,1,0,'building')", []).unwrap();
    let sql = "UPDATE source_fact_manifests SET publication_state = 'complete'\n         WHERE blob_id = ?1 AND publication_state = 'building'";
    conn.prepare_cached(sql).unwrap().execute([999]).unwrap();
    let audit = ResolutionReadAudit::new(false);
    let authorizer = resolution_audit_authorizer(&conn, &audit, true);
    super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
        let _scope =
            super::sealed_families::Scope::new(conn, super::sealed_families::Owner::SourceFacts);
        super::publication::seal(conn, "source_fact_manifests", "blob_id", 1, &[]).unwrap();
        assert!(audit.violations().is_empty(), "{:?}", audit.violations());
        let reads = audit.allowed_maintenance_reads();
        assert!(reads.iter().all(|(source, _)| !matches!(
            source.as_str(),
            "blob_delete_cascade" | "blob_summary_invalidation" | "existing_blob_cascade_cost"
        )));
    });
    for (writer, strict) in [(true, true), (false, false)] {
        conn.flush_prepared_statement_cache();
        let audit = ResolutionReadAudit::new(strict);
        let authorizer = resolution_audit_authorizer(&conn, &audit, writer);
        super::connection_authorizer::with_test_authorizer(&mut conn, authorizer, |conn| {
            let _scope = super::sealed_families::Scope::new(
                conn,
                super::sealed_families::Owner::SourceFacts,
            );
            assert!(
                super::publication::seal(conn, "source_fact_manifests", "blob_id", 1, &[]).is_err()
            );
            assert!(conn.prepare("SELECT set_id FROM surface_sets").is_err());
        });
    }
}
