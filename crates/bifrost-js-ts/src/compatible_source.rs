//! Selected-view source acquisition for consumers that pair source text with
//! the indexed byte ranges, declarations or facts of the same file.
//!
//! The text a consumer parses must be the bytes the analyzer generation
//! indexed, or its byte ranges point into a different file. The selected
//! project view supplies the text; the raw blob identity of that snapshot must
//! equal the generation's `indexed_blob_oid`. A failed read, a missing indexed
//! identity and a mismatch are all acquisition failures: none of them may be
//! read as "this file says nothing".

use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure;
use brokk_bifrost_core::analyzer::{CodeUnitIndex, ProjectFile};
use std::sync::Arc;

/// The selected view's text of `file`, when it is the source `index` indexed.
pub fn read_compatible_source(
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
) -> Result<Arc<str>, SourceAcquisitionFailure> {
    let failure = |detail: String| SourceAcquisitionFailure {
        file: file.clone(),
        detail,
    };
    let snapshot = index
        .project()
        .read_source_snapshot(file)
        .map_err(|error| failure(format!("selected source read failed: {error}")))?;
    match index.indexed_blob_oid(file) {
        Some(indexed) if indexed == snapshot.oid() => Ok(snapshot.into_source()),
        Some(indexed) => Err(failure(format!(
            "selected source blob {} differs from indexed blob {indexed}",
            snapshot.oid()
        ))),
        None => Err(failure(
            "no indexed blob identity for the selected source".to_string(),
        )),
    }
}

/// The selected view's text of an explicit scan candidate.
///
/// A file the generation indexed is held to [`read_compatible_source`]: the
/// text must be the indexed blob. A file the generation never indexed has no
/// indexed identity, byte ranges or facts to disagree with the selected text,
/// so a usage scan may read it (an unsaved editor buffer is the ordinary case),
/// but only when the analyzer holds nothing at all for it. A file with
/// analyzer-side state yet no indexed identity is still an acquisition failure.
pub fn read_scan_candidate_source(
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
) -> Result<Arc<str>, SourceAcquisitionFailure> {
    if index.indexed_blob_oid(file).is_some() || index.is_analyzed(file) {
        return read_compatible_source(index, file);
    }
    let snapshot = index
        .project()
        .read_source_snapshot(file)
        .map_err(|error| SourceAcquisitionFailure {
            file: file.clone(),
            detail: format!("selected source read failed: {error}"),
        })?;
    if index.get_declarations(file).is_empty() {
        Ok(snapshot.into_source())
    } else {
        Err(SourceAcquisitionFailure {
            file: file.clone(),
            detail: "no indexed blob identity for the selected source".to_string(),
        })
    }
}

/// [`read_compatible_source`] for a caller whose result is a typed query gap.
pub fn read_compatible_source_or_incomplete(
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
) -> Result<Arc<str>, QueryReadIncomplete> {
    read_compatible_source(index, file)
        .map_err(|failure| QueryReadIncomplete::StructureUnavailable(failure.file))
}
