use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationAuthority, NotReusableCause,
};
use brokk_bifrost_store_api::reader_binding::ReaderBinding;

/// A proved main selection retains. Unsaved buffers and stages are request-owned.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AnalyzerAuthority {
    Main,
    ConfigurationOnly,
    PublishedRustTopology,
    PublishedRustSummary,
    Overlay,
    UnprovedStage,
}

impl AnalyzerAuthority {
    pub(super) fn is_rust_topology_coverage(
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
    ) -> bool {
        kind.0 == "derivation:rust_file_topology_coverage:v1"
    }

    pub fn for_kind(
        binding: &ReaderBinding,
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
    ) -> Self {
        if Self::is_rust_topology_coverage(kind)
            && binding.proves_published_rust_topology_coverage()
        {
            Self::PublishedRustTopology
        } else if kind.0 == "derivation:rust_unit_configuration:v1"
            && binding.proves_configuration_selection()
        {
            Self::ConfigurationOnly
        } else {
            Self::for_binding(binding)
        }
    }

    /// Selected-read recording inside a scoped or capsule-staged operation can
    /// still certify derivations that read only published main Rust summary
    /// tables, `selected_workspace_revisions`, and selected Rust unit summaries
    /// when the binding proves an overlay-free and untampered TEMP selection
    /// and a current Rust placement epoch.
    pub(super) fn for_selected_question(
        binding: &ReaderBinding,
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
    ) -> Self {
        match Self::for_kind(binding, kind) {
            Self::UnprovedStage
                if matches!(
                    kind.0,
                    "derivation:rust_file_units:v1"
                        | "derivation:unit_summary:v1"
                        | "derivation:rust_selected_file_unit_set:v1"
                ) && binding.proves_published_rust_summary() =>
            {
                Self::PublishedRustSummary
            }
            authority => authority,
        }
    }

    pub fn for_binding(binding: &ReaderBinding) -> Self {
        if binding.proves_main_selection() {
            Self::Main
        } else {
            Self::UnprovedStage
        }
    }
}

impl DerivationAuthority for AnalyzerAuthority {
    fn retention_refusal(&self) -> Option<NotReusableCause> {
        match self {
            Self::Main
            | Self::ConfigurationOnly
            | Self::PublishedRustTopology
            | Self::PublishedRustSummary => None,
            Self::Overlay => Some(NotReusableCause::OverlayAuthority),
            Self::UnprovedStage => Some(NotReusableCause::UnprovedStage),
        }
    }
}

impl RetainedBytes for AnalyzerAuthority {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21206: rust_selected_file_unit_set requires PublishedRustSummary promotion only when overlay-free and untampered"
    )]
    fn selected_file_unit_set_requires_published_summary_authority() {
        use crate::analyzer::store_support::selection_test_support::SelectionFixture;
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId;

        let fixture = SelectionFixture::with_blob_writer(
            brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap(),
            0,
            "rust",
            Language::Rust,
            false,
            false,
            |_, _, _, _, _| {},
        );
        let inventory = fixture.open_ready(&[]);
        inventory.note_stage_content_commit();
        let _lease = inventory.derivation_read().unwrap();
        let kind = DerivationKindId("derivation:rust_selected_file_unit_set:v1");
        let binding = inventory.reader_binding().unwrap();
        assert!(!binding.proves_main_selection());
        assert!(binding.proves_published_rust_summary());
        assert_eq!(
            AnalyzerAuthority::for_selected_question(&binding, kind),
            AnalyzerAuthority::PublishedRustSummary
        );
        inventory
            .with_owned_temp_write(|conn| {
                conn.execute_batch(
                    "CREATE TEMP TABLE selected_unit_authority_tamper(value INTEGER)",
                )?;
                Ok(())
            })
            .unwrap();
        let binding = inventory.reader_binding().unwrap();
        assert!(!binding.proves_published_rust_summary());
        let authority = AnalyzerAuthority::for_selected_question(&binding, kind);
        assert_eq!(authority, AnalyzerAuthority::UnprovedStage);
        assert_eq!(
            authority.retention_refusal(),
            Some(NotReusableCause::UnprovedStage)
        );
        drop(_lease);
        drop(inventory);
        let mask = brokk_bifrost_store_api::selection::SelectedResolutionOverlayMask::removal(
            "rust",
            "src/missing.rs",
        );
        let overlay = fixture.open_ready(&[mask]);
        let _lease = overlay.derivation_read().unwrap();
        let binding = overlay.reader_binding().unwrap();
        assert!(!binding.proves_published_rust_summary());
        assert_eq!(
            AnalyzerAuthority::for_selected_question(&binding, kind),
            AnalyzerAuthority::UnprovedStage
        );
    }

    #[test]
    fn unsaved_overlay_and_unproved_stage_refuse_retention() {
        assert_eq!(
            AnalyzerAuthority::Overlay.retention_refusal(),
            Some(NotReusableCause::OverlayAuthority)
        );
        assert_eq!(
            AnalyzerAuthority::UnprovedStage.retention_refusal(),
            Some(NotReusableCause::UnprovedStage)
        );
    }
}
