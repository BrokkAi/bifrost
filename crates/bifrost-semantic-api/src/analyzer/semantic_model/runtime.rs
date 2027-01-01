use crate::analyzer::semantic_model::CatalogCoordinate;
use crate::analyzer::semantic_model::artifact::CompiledProcedureSummary;

/// One verified raw input slot; a source set contributes its aggregate digest.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct VerifiedRawArtifact {
    pub role: crate::analyzer::semantic_model::dependency::DependencyArtifactRole,
    pub kind: crate::analyzer::semantic_model::ArtifactExtractionKind,
    pub module: Option<String>,
    pub sha256: [u8; 32],
}

impl VerifiedRawArtifact {
    pub fn from_sha256(
        role: crate::analyzer::semantic_model::dependency::DependencyArtifactRole,
        kind: crate::analyzer::semantic_model::ArtifactExtractionKind,
        sha256: &str,
    ) -> Self {
        Self {
            role,
            kind,
            module: None,
            sha256: brokk_bifrost_core::analyzer::canonical_hash::parse_lower_sha256(sha256)
                .expect("verified raw artifact digest must be lowercase SHA-256"),
        }
    }
}

/// An activation-only reason to refuse authored package models.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthoredActivationBlock {
    AmbiguousLockedVersions { versions: Vec<String> },
}

impl AuthoredActivationBlock {
    pub fn ambiguous_locked_versions(versions: Vec<String>) -> Self {
        assert!(
            versions.len() >= 2
                && versions.iter().all(|v| !v.is_empty())
                && versions.windows(2).all(|pair| pair[0] < pair[1])
        );
        Self::AmbiguousLockedVersions { versions }
    }
}

pub fn lockfile_diagnostic_prefix<'a>(language: &str, ecosystem: &'a str) -> &'a str {
    match (language, ecosystem) {
        ("rust", "cargo") => "rust",
        ("ruby", "rubygems") => "ruby",
        ("go", "go-module") => "go",
        _ => ecosystem,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemanticModelActivationEvidence {
    pub language: String,
    pub ecosystem: String,
    pub package: Option<CatalogCoordinate>,
    pub module: Option<CatalogCoordinate>,
    pub toolchain: Option<CatalogCoordinate>,
    pub target: Option<String>,
    pub configuration: Option<String>,
    /// Sorted and deduplicated by role, kind, module and digest before publication.
    pub verified_raw_artifacts: Vec<VerifiedRawArtifact>,
    pub production_input_digest: Option<String>,
    pub authored_block: Option<AuthoredActivationBlock>,
}

impl SemanticModelActivationEvidence {
    /// Feed every selected activation input into a query-local applicability
    /// key. Exhaustive destructuring makes additions require an identity audit.
    #[doc(hidden)]
    pub fn push_call_applicability_identity(
        &self,
        digest: &mut crate::analyzer::semantic::ids::LengthDelimitedDigest,
    ) {
        fn optional(
            digest: &mut crate::analyzer::semantic::ids::LengthDelimitedDigest,
            value: Option<&str>,
        ) {
            digest.push(&[u8::from(value.is_some())]);
            if let Some(value) = value {
                digest.push(value.as_bytes());
            }
        }
        fn coordinate(
            digest: &mut crate::analyzer::semantic::ids::LengthDelimitedDigest,
            value: Option<&CatalogCoordinate>,
        ) {
            digest.push(&[u8::from(value.is_some())]);
            if let Some(CatalogCoordinate { name, version }) = value {
                digest.push(name.as_bytes());
                digest.push(&[u8::from(version.is_some())]);
                if let Some(version) = version {
                    digest.push(&version.major.to_le_bytes());
                    digest.push(&version.minor.to_le_bytes());
                    digest.push(&version.patch.to_le_bytes());
                    digest.push(version.pre.as_str().as_bytes());
                    digest.push(version.build.as_str().as_bytes());
                }
            }
        }
        let Self {
            authored_block,
            language,
            ecosystem,
            package,
            module,
            toolchain,
            target,
            configuration,
            verified_raw_artifacts,
            production_input_digest,
        } = self;
        digest.push(&[u8::from(authored_block.is_some())]);
        if let Some(AuthoredActivationBlock::AmbiguousLockedVersions { versions }) = authored_block
        {
            digest.push(&[0]);
            digest.push(&(versions.len() as u64).to_le_bytes());
            for version in versions {
                digest.push(version.as_bytes());
            }
        }
        digest.push(language.as_bytes());
        digest.push(ecosystem.as_bytes());
        coordinate(digest, package.as_ref());
        coordinate(digest, module.as_ref());
        coordinate(digest, toolchain.as_ref());
        optional(digest, target.as_deref());
        optional(digest, configuration.as_deref());
        optional(digest, production_input_digest.as_deref());
        digest.push(&(verified_raw_artifacts.len() as u64).to_le_bytes());
        for VerifiedRawArtifact {
            role,
            kind,
            module,
            sha256,
        } in verified_raw_artifacts
        {
            digest.push(role.as_str().as_bytes());
            digest.push(&[*kind as u8]);
            optional(digest, module.as_deref());
            digest.push(sha256);
        }
    }

    /// A scalar projection for consumers whose contract requires one raw slot.
    pub fn single_raw_sha256(&self) -> Option<String> {
        let [input] = self.verified_raw_artifacts.as_slice() else {
            return None;
        };
        Some(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&input.sha256))
    }

    pub fn contains_raw_sha256(&self, expected: &str) -> bool {
        brokk_bifrost_core::analyzer::canonical_hash::parse_lower_sha256(expected).is_some_and(
            |digest| {
                self.verified_raw_artifacts
                    .iter()
                    .any(|input| input.sha256 == digest)
            },
        )
    }
}

/// Query-time evidence for one admitted implicit receiver call. Deliberately
/// not serializable: parse-time facts never depend on the active model set.
/// The compact selected-summary identity is rechecked when the ordinary
/// procedure-summary binder consumes the record in the same active model set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiverAdjustment {
    member_id: Box<str>,
    path: Box<str>,
    symbol: Box<str>,
    model_id: Box<str>,
    content: Box<str>,
    contract_version: u32,
}

impl ReceiverAdjustment {
    /// The id of the selected `Deref` member record.
    pub fn member_id(&self) -> &str {
        &self.member_id
    }

    /// The artifact path and symbol of the selected `Deref` member record.
    pub fn declaration_path_and_symbol(&self) -> (&str, &str) {
        (&self.path, &self.symbol)
    }

    /// Construct only after checking the selected summary against the member.
    #[doc(hidden)]
    pub fn from_validated_selection(
        member_id: &str,
        path: &str,
        symbol: &str,
        callable_family_complete: bool,
        summary: &crate::analyzer::semantic_model::artifact::CompiledProcedureSummary,
    ) -> Option<Self> {
        (callable_family_complete
            && is_complete_receiver_identity_summary(summary)
            && summary.target.path == path
            && summary.target.symbol == symbol)
            .then(|| Self {
                member_id: member_id.into(),
                path: path.into(),
                symbol: symbol.into(),
                model_id: summary.model_id.clone().into(),
                content: summary.content_sha256.clone().into(),
                contract_version: summary.contract_version,
            })
    }
    #[doc(hidden)]
    pub fn parts(&self) -> (&str, &str, &str, &str, &str, u32) {
        (
            &self.member_id,
            &self.path,
            &self.symbol,
            &self.model_id,
            &self.content,
            self.contract_version,
        )
    }
    pub fn matches_origin(&self, model: &str, content: &str, contract_version: u32) -> bool {
        self.model_id.as_ref() == model
            && self.content.as_ref() == content
            && self.contract_version == contract_version
    }

    /// A summary procedure identity, not a synthetic IR call site. The exact
    /// selected declaration id is opaque and never parsed as a source spelling.
    pub fn summary_locator(&self) -> crate::analyzer::semantic::SemanticLocator {
        use crate::analyzer::semantic::dispatch_identity::{
            modeled_external_zero_source_anchor, unmaterialized_external_mount,
        };
        use crate::analyzer::semantic::*;
        let anchor = modeled_external_zero_source_anchor();
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(
                DeclarationSegmentKind::Method,
                self.member_id.clone(),
                anchor,
                0,
            )
            .expect("validated member identity"),
        ])
        .expect("one exact member");
        SemanticLocator::new(
            unmaterialized_external_mount(),
            WorkspaceRelativePath::new(&self.path).expect("validated artifact path"),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::Language::Rust),
            declaration,
            SemanticRole::Procedure,
            anchor,
        )
    }

    pub fn fingerprint(&self) -> crate::analyzer::semantic::StableDigest {
        let mut digest = crate::analyzer::semantic::LengthDelimitedDigest::new(
            b"bifrost-receiver-adjustment:v1",
        );
        for value in [
            &self.member_id,
            &self.path,
            &self.symbol,
            &self.model_id,
            &self.content,
        ] {
            digest.push(value.as_bytes());
        }
        digest.push(&self.contract_version.to_le_bytes());
        digest.finish()
    }

    pub fn retained_heap_bytes(&self) -> usize {
        let Self {
            member_id,
            path,
            symbol,
            model_id,
            content,
            contract_version: _,
        } = self;
        member_id.len() + path.len() + symbol.len() + model_id.len() + content.len()
    }
}

/// Whether an already selected exact member summary can describe an implicit
/// receiver adjustment without introducing an unmodeled effect or a new value.
///
/// This is only the summary contract. The caller must independently prove the
/// selected trait implementation, exact member identity, activation, and
/// callable-family completeness. In particular a companion summary cannot
/// certify a declaration's callable family. `Preserving` does not establish
/// object identity; only the documented receiver-to-return `Identity` does.
pub fn is_complete_receiver_identity_summary(summary: &CompiledProcedureSummary) -> bool {
    use crate::analyzer::semantic_model::artifact::{
        CompiledSummaryExitKind, CompiledSummaryInput, CompiledSummaryOutput,
    };
    use crate::analyzer::semantic_model::model::{
        Completeness, SummaryValuePreservation, SummaryValueTransferKind,
    };
    summary.completeness == Completeness::Complete
        && summary.target.has_receiver
        && summary.target.parameter_count == 0
        && !summary.target.variadic
        && !summary.normal_continuation_absent
        && summary.normal_result_count.is_none_or(|count| count == 1)
        // An omitted implicit call must not hide another summary vocabulary's
        // effects, callbacks, preconditions, or result-use obligations.
        && summary.locations.is_empty()
        && summary.transfer_partitions.is_empty()
        && summary.returned_callables.is_empty()
        && summary.declared_effects.is_empty()
        && summary.subject_effects.is_empty()
        && summary.lifecycle_coverage.is_empty()
        && summary.preconditions.as_ref().is_none_or(|conditions| conditions.is_empty())
        && summary.result_contracts.is_empty()
        && summary.result_use_obligations.is_empty()
        && summary.conditional_result_refinements.is_empty()
        && summary.conditional_indirect_writes.is_empty()
        && summary.normal_return_refinements.is_empty()
        && summary.normal_return_type_refinements.is_empty()
        && summary.class_decorator_identity.is_none()
        && summary.effects.is_empty()
        && summary.ordinary_heap_unchanged
        && summary.no_concurrency_effects
        && summary.concurrency_effects.is_empty()
        && matches!(summary.transfers.as_slice(), [transfer]
        if matches!(transfer.input, CompiledSummaryInput::Receiver { path: None })
            && transfer.exit_kind == CompiledSummaryExitKind::Normal
            && matches!(transfer.output, CompiledSummaryOutput::NormalReturn { path: None })
            && transfer.value_transfer.as_ref().is_some_and(|value|
                matches!(value.kind, SummaryValueTransferKind::Conversion {
                    preservation: SummaryValuePreservation::Identity
                })))
}
