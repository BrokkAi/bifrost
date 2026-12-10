use super::Result;
use crate::analyzer::Language;
pub(super) fn native_resolution_rows_current(
    language: Language,
    conn: &rusqlite::Connection,
    blob: i64,
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
) -> Result<bool> {
    match language {
        Language::Python if !facts.scopes.is_empty() => {
            super::python_binding_rows::source_is_current(conn, blob)
        }
        _ => Ok(true),
    }
}
pub(super) fn retire_native_resolution_rows(
    language: Language,
    tx: &rusqlite::Transaction<'_>,
    blob: i64,
) -> Result<()> {
    match language {
        Language::Python => super::python_binding_rows::retire(tx, blob),
        _ => Ok(()),
    }
}
pub(super) fn publish_native_resolution_rows(
    language: Language,
    tx: &rusqlite::Transaction<'_>,
    blob: i64,
    facts: &brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    if super::store_language_support(language)
        .is_some_and(|support| support.publishes_closure_literals())
    {
        super::resolution_operation::rust_closure_literals::publish(tx, blob, facts, cancellation)?;
    }
    match language {
        Language::Python => {
            use super::{python_binding_rows, python_member_rows};
            python_binding_rows::publish(tx, blob, facts, cancellation)?;
            python_member_rows::publish(tx, blob, facts, cancellation)?;
            python_binding_rows::publish_import_module_operands(tx, blob, facts, cancellation)?;
            python_binding_rows::publish_module_registry_writes(tx, blob, facts, cancellation)
        }
        Language::Rust => {
            super::resolution_operation::rust_macro_types::publish(tx, blob, facts, cancellation)?;
            super::resolution_operation::rust_function_shapes::publish(
                tx,
                blob,
                facts,
                cancellation,
            )?;
            Ok(())
        }
        _ => Ok(()),
    }?;
    if matches!(language, Language::Python | Language::Rust) {
        super::resolution_intra_blob_check::assert_native_blob(tx, blob, language, cancellation)?;
    }
    Ok(())
}
