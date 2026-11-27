use brokk_bifrost_core::retention_budget::RetainedBytes;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationAuthority, NotReusableCause,
};
use brokk_bifrost_store::analyzer::store::reader_binding::ReaderBinding;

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
    /// tables and `selected_workspace_revisions`, as long as the binding proves
    /// no overlays, no arbitrary direct temp writes, and a current Rust
    /// placement epoch.
    pub(super) fn for_selected_question(
        binding: &ReaderBinding,
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
    ) -> Self {
        match Self::for_kind(binding, kind) {
            Self::UnprovedStage
                if matches!(
                    kind.0,
                    "derivation:rust_file_units:v1" | "derivation:unit_summary:v1"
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
