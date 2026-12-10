//! Persisted facts of workspace RBS signature files (#12967), one head per
//! signature file blob and producer identity. Written when the Ruby analyzer
//! builds or updates, never on the query path. The SQL lives in
//! `brokk-bifrost-store`; this module names the producer identity, which stays
//! with the lever file that owns it.

use brokk_bifrost_analysis::analyzer::store::{AnalyzerStore, Result};
use git2::Oid;

use super::workspace_signatures::{RubySignatureFile, RubySignatureMethod};

/// The identity of the producer that wrote a head. A head another producer
/// wrote is invisible to readers; garbage collection removes it with its
/// blob.
fn producer_identity() -> [u8; 32] {
    static IDENTITY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity(
            "ruby-workspace-signatures",
            brokk_bifrost_core::lever_file!("ruby-workspace-signatures.tokens"),
        )
    });
    *IDENTITY
}

pub(super) fn publish_ruby_signature_file(
    store: &AnalyzerStore,
    oid: Oid,
    file: RubySignatureFile,
) -> Result<()> {
    store.publish_ruby_signature_file(producer_identity(), oid, file)
}

pub(super) fn ruby_signature_heads_present(
    store: &AnalyzerStore,
    blobs: &[Oid],
) -> Result<Option<i64>> {
    store.ruby_signature_heads_present(producer_identity(), blobs)
}

pub(super) fn ruby_signature_methods_named(
    store: &AnalyzerStore,
    owner: &str,
    member: &str,
    blobs: &[Oid],
    epoch: i64,
) -> Result<Option<Vec<Vec<RubySignatureMethod>>>> {
    store.ruby_signature_methods_named(producer_identity(), owner, member, blobs, epoch)
}

pub(super) fn ruby_signature_types_declared(
    store: &AnalyzerStore,
    names: &[String],
    blobs: &[Oid],
    epoch: i64,
) -> Result<Option<Vec<String>>> {
    store.ruby_signature_types_declared(producer_identity(), names, blobs, epoch)
}
