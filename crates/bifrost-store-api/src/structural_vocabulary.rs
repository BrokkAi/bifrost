use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
use brokk_bifrost_core::analyzer::structural::facts::AssignmentShape;
use brokk_bifrost_core::analyzer::structural::facts::IntegerLiteralValue;
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_core::hash::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedSpan {
    #[doc(hidden)]
    pub start: u32,
    #[doc(hidden)]
    pub end: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedStructuralNode {
    pub node_id: u32,
    /// `NormalizedKind::code()`, decoded in `from_persisted_rows`.
    pub kind: u8,
    /// Optional orthogonal `NormalizedKind::code()`, decoded in `from_persisted_rows`.
    pub secondary_kind: Option<u8>,
    pub boolean_value: Option<bool>,
    pub parenthesized: Option<bool>,
    pub assignment_shape: Option<AssignmentShape>,
    pub integer_literal_value: Option<IntegerLiteralValue>,
    pub duplicate_key: Option<bool>,
    pub is_async: Option<bool>,
    /// Rust call-site unsafe context; absent on other kinds and languages.
    pub unsafe_context: Option<bool>,
    pub declaration_attributes:
        Option<brokk_bifrost_core::analyzer::structural::facts::DeclarationAttributes>,
    pub string_value: Option<String>,
    pub construct: Option<String>,
    pub span: PersistedSpan,
    pub parent: Option<u32>,
    pub name: Option<PersistedSpan>,
    pub extra_names: Vec<PersistedSpan>,
    pub subtree_end: u32,
    pub call_site: Option<PersistedCallSite>,
}

impl PersistedStructuralNode {
    pub fn decoded_kinds(&self) -> Option<(NormalizedKind, Option<NormalizedKind>)> {
        let primary = NormalizedKind::from_code(self.kind)?;
        let secondary = match self.secondary_kind {
            Some(code) => Some(NormalizedKind::from_code(code)?),
            None => None,
        };
        Some((primary, secondary))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedCallSite {
    pub callee_name_fixed_by_method_syntax: bool,
    pub callee_provenance:
        Option<brokk_bifrost_core::analyzer::structural::callable::CalleeProvenanceFact>,
    pub call_kind: Option<u8>,
    pub coverage: u8,
    pub continues_callee_groups: bool,
    /// `CalleeSpelling::code()`, decoded in `from_persisted_rows`.
    pub callee_spelling: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedStructuralRole {
    pub canonical_operator: Option<String>,
    pub source_node_id: u32,
    pub ordinal: u32,
    /// `Role::code()`, decoded in `from_persisted_rows`.
    pub role: u8,
    pub mode: brokk_bifrost_core::analyzer::structural::facts::ArgumentMode,
    pub keyword: Option<PersistedSpan>,
    pub node: Option<u32>,
    pub span: PersistedSpan,
    pub name: Option<PersistedSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedOccurrenceRole {
    pub node_id: u32,
    pub ordinal: u32,
    /// `OccurrenceRole::code()`, decoded in `from_persisted_rows`.
    pub role: u8,
}

/// One `source_structural_recovered_regions` row with the store's answer to
/// whether a callable fact contains it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedRecoveredRegion {
    #[doc(hidden)]
    pub span: PersistedSpan,
    pub inside_callable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PersistedStructuralFacts {
    pub source_bytes: u32,
    pub nodes: Vec<PersistedStructuralNode>,
    pub roles: Vec<PersistedStructuralRole>,
    pub occurrence_roles: Vec<PersistedOccurrenceRole>,
    pub role_coverage: Vec<(u32, u8, u8, Option<Vec<u8>>)>,
    #[doc(hidden)]
    pub recovered_regions: Vec<PersistedRecoveredRegion>,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum StructuralFactRowsRead {
    Ready(PersistedStructuralFacts),
    Exceeded { minimum_work_items: usize },
    Unavailable,
    Cancelled,
}

pub const STRUCTURAL_FACTS_VERSION: i64 = 61;

/// The global format already in use when language-specific witnesses were
/// introduced. Do not advance this checkpoint with STRUCTURAL_FACTS_VERSION:
/// legacy dependency fingerprints are valid only at this exact baseline.
pub const STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION: i64 = 61;

/// The complete format accepted by a structural-facts reader. The marker
/// keeps older readers from admitting tokenized formats; the witness separates
/// independently developed formats with the same marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StructuralFormatIdentity {
    pub facts_version: i64,
    pub witness: Option<[u8; 32]>,
}

impl StructuralFormatIdentity {
    pub const TOKENIZED_MARKER: i64 = 1_i64 << 62;

    /// Construct an identity from a global version and optional full witness.
    /// Also useful to exercise global-version changes and synthetic witnesses.
    pub fn new(global: i64, witness: Option<[u8; 32]>) -> Self {
        assert!((1..Self::TOKENIZED_MARKER).contains(&global));
        Self {
            facts_version: if witness.is_some() {
                Self::TOKENIZED_MARKER + global
            } else {
                global
            },
            witness,
        }
    }

    /// Dependency encoding retains the old numeric-only hash at baseline.
    pub fn dependency_fingerprint(
        self,
        domain: &[u8],
    ) -> brokk_bifrost_semantic_api::analyzer::semantic::DependencyFingerprint {
        use brokk_bifrost_semantic_api::analyzer::semantic::{
            DependencyFingerprint, LengthDelimitedDigest,
        };
        let mut digest = LengthDelimitedDigest::new(domain);
        digest.push(&self.facts_version.to_le_bytes());
        if let Some(witness) = self.witness {
            digest.push(&witness);
        }
        DependencyFingerprint::from_digest(digest.finish())
    }

    /// Preserve a lowerer's complete prior dependency at the rollout baseline,
    /// and compose that dependency with the complete format after any change.
    /// The prior fingerprint can include model or configuration dependencies;
    /// those remain inputs to every later format's fingerprint.
    pub fn dependency_fingerprint_with_legacy(
        self,
        domain: &[u8],
        legacy: brokk_bifrost_semantic_api::analyzer::semantic::DependencyFingerprint,
    ) -> brokk_bifrost_semantic_api::analyzer::semantic::DependencyFingerprint {
        use brokk_bifrost_semantic_api::analyzer::semantic::{
            DependencyFingerprint, LengthDelimitedDigest,
        };
        if self.facts_version == STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION && self.witness.is_none()
        {
            return legacy;
        }
        let mut digest = LengthDelimitedDigest::new(domain);
        digest.push(legacy.as_bytes());
        digest.push(&self.facts_version.to_le_bytes());
        if let Some(witness) = self.witness {
            digest.push(&witness);
        }
        DependencyFingerprint::from_digest(digest.finish())
    }

    /// Decimal marker followed, for tokenized identities, by the full hex witness.
    /// The baseline frame remains byte-for-byte identical to the old version.
    pub fn epoch_frame(self) -> String {
        let mut frame = self.facts_version.to_string();
        if let Some(witness) = self.witness {
            use std::fmt::Write;
            frame.push(':');
            for byte in witness {
                write!(&mut frame, "{byte:02x}").expect("writing to a String cannot fail");
            }
        }
        frame
    }
}

/// Map an exact persisted storage key to its semantic owner. Unknown keys
/// fail closed; configured parse variants are carried separately from the key.
pub fn structural_format_language_for_storage(
    storage: &str,
) -> Option<brokk_bifrost_core::analyzer::model::Language> {
    use brokk_bifrost_core::analyzer::model::Language;
    match storage {
        "cpp:c" => Some(Language::Cpp),
        "javascript:jsx" => Some(Language::JavaScript),
        "typescript:ts" | "typescript:tsx" => Some(Language::TypeScript),
        _ => Language::ANALYZABLE
            .into_iter()
            .find(|language| language.config_label() == storage),
    }
}

/// Resolve a semantic language to the full persisted structural format.
pub fn structural_format_identity(
    language: brokk_bifrost_core::analyzer::model::Language,
) -> StructuralFormatIdentity {
    use brokk_bifrost_core::analyzer::model::Language;
    macro_rules! identity {
        ($name:literal, $path:literal) => {{
            static IDENTITY: std::sync::OnceLock<StructuralFormatIdentity> =
                std::sync::OnceLock::new();
            *IDENTITY.get_or_init(|| {
                structural_format_identity_from_tokens(
                    STRUCTURAL_FACTS_VERSION,
                    $name,
                    include_str!($path),
                )
                .expect("embedded structural facts lever must be valid")
            })
        }};
    }
    match language {
        Language::Java => identity!("java", "../levers/structural-facts-java.tokens"),
        Language::Go => identity!("go", "../levers/structural-facts-go.tokens"),
        Language::Cpp => identity!("cpp", "../levers/structural-facts-cpp.tokens"),
        Language::JavaScript => {
            identity!("javascript", "../levers/structural-facts-javascript.tokens")
        }
        Language::TypeScript => {
            identity!("typescript", "../levers/structural-facts-typescript.tokens")
        }
        Language::Python => identity!("python", "../levers/structural-facts-python.tokens"),
        Language::Rust => identity!("rust", "../levers/structural-facts-rust.tokens"),
        Language::Php => identity!("php", "../levers/structural-facts-php.tokens"),
        Language::Scala => identity!("scala", "../levers/structural-facts-scala.tokens"),
        Language::CSharp => identity!("csharp", "../levers/structural-facts-csharp.tokens"),
        Language::Ruby => identity!("ruby", "../levers/structural-facts-ruby.tokens"),
        Language::Kotlin => identity!("kotlin", "../levers/structural-facts-kotlin.tokens"),
        Language::None => StructuralFormatIdentity::new(STRUCTURAL_FACTS_VERSION, None),
    }
}

/// Resolve a token file, including a compacted checkpoint. Exposed so tests
/// can exercise independent token histories without changing production files.
pub fn structural_format_identity_from_tokens(
    global: i64,
    language_name: &str,
    tokens: &str,
) -> Result<StructuralFormatIdentity, brokk_bifrost_core::lever_tokens::LeverTokensError> {
    use brokk_bifrost_core::lever_tokens::{LeverState, LeverTokens};
    let state = LeverTokens::parse(tokens)?.state();
    let witness = if state == LeverState::initial() {
        None
    } else {
        Some(
            state
                .identity(&format!("structural-facts-{language_name}"))
                .into_bytes(),
        )
    };
    Ok(StructuralFormatIdentity::new(global, witness))
}

/// The store's answer to one provider's recovered-file inventory (#15246).
///
/// `published` is every requested key whose blob has a current, complete
/// structural publication at the caller's facts version; `recovered` is the
/// subset of the requested keys whose blob has at least one
/// `source_structural_recovered_regions` row. A requested key missing from
/// `published` is a live blob without usable structural facts, which callers
/// must treat as an incomplete inventory, never as a file without recovery.
#[derive(Debug, Default)]
pub struct StructuralRecoveredBlobInventory {
    pub published: HashSet<BlobKey>,
    pub recovered: HashSet<BlobKey>,
}

#[cfg(test)]
mod structural_format_identity_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::lever_tokens::LeverState;
    use brokk_bifrost_semantic_api::analyzer::semantic::versioned_dependency_fingerprint;

    #[test]
    fn baseline_and_physical_variants() {
        for language in Language::ANALYZABLE {
            assert_eq!(
                structural_format_language_for_storage(language.config_label()),
                Some(language)
            );
        }
        for (key, owner) in [
            ("cpp:c", Language::Cpp),
            ("javascript:jsx", Language::JavaScript),
            ("typescript:ts", Language::TypeScript),
            ("typescript:tsx", Language::TypeScript),
        ] {
            assert_eq!(structural_format_language_for_storage(key), Some(owner));
        }
        assert_eq!(
            structural_format_language_for_storage("typescript:unknown"),
            None
        );
        assert_eq!(structural_format_language_for_storage("none"), None);
    }

    #[test]
    fn token_histories_checkpoints_and_global_changes() {
        fn make(global: i64, tokens: &str) -> StructuralFormatIdentity {
            structural_format_identity_from_tokens(global, "rust", tokens).unwrap()
        }
        let empty = make(61, "# empty\n");
        let checkpoint = format!("checkpoint {}\n", LeverState::initial());
        assert_eq!(empty, make(61, &checkpoint));
        let a = make(61, "123-one\n");
        let b = make(61, "124-two\n");
        assert_eq!(a.facts_version, b.facts_version);
        assert_ne!(a.witness, b.witness);
        assert_ne!(a.epoch_frame(), b.epoch_frame());
        let state = LeverState::initial().after("123-one");
        assert_eq!(a, make(61, &format!("checkpoint {state}\n")));
        assert_ne!(a, make(62, "123-one\n"));
        assert_ne!(empty, make(62, ""));
        assert_ne!(
            a,
            structural_format_identity_from_tokens(61, "java", "123-one\n").unwrap()
        );
        assert!(structural_format_identity_from_tokens(61, "rust", "invalid\n").is_err());
    }

    #[test]
    fn dependency_hash_preserves_old_numeric_encoding_and_uses_full_witness() {
        let domain = b"bifrost.test.structural-dependency";
        let baseline = StructuralFormatIdentity::new(61, None);
        assert_eq!(
            baseline.dependency_fingerprint(domain),
            versioned_dependency_fingerprint(domain, 61)
        );
        let a = StructuralFormatIdentity::new(61, Some([1; 32]));
        let mut witness = [1; 32];
        witness[31] = 2;
        let b = StructuralFormatIdentity::new(61, Some(witness));
        assert_ne!(
            a.dependency_fingerprint(domain),
            b.dependency_fingerprint(domain)
        );
        assert_ne!(
            a.dependency_fingerprint(domain),
            StructuralFormatIdentity::new(62, Some([1; 32])).dependency_fingerprint(domain)
        );
    }

    #[test]
    fn legacy_dependency_retains_existing_inputs_across_format_changes() {
        use brokk_bifrost_semantic_api::analyzer::semantic::DependencyFingerprint;
        let domain = b"bifrost.test.legacy-structural-dependency.v1";
        let legacy = DependencyFingerprint::hash_bytes(b"existing-model-and-configuration");
        let other = DependencyFingerprint::hash_bytes(b"different-model-and-configuration");
        let baseline =
            StructuralFormatIdentity::new(STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION, None);
        assert_eq!(
            baseline.dependency_fingerprint_with_legacy(domain, legacy),
            legacy
        );
        let a = StructuralFormatIdentity::new(61, Some([1; 32]));
        let mut witness = [1; 32];
        witness[31] = 2;
        let b = StructuralFormatIdentity::new(61, Some(witness));
        let changed = a.dependency_fingerprint_with_legacy(domain, legacy);
        assert_ne!(changed, legacy);
        assert_ne!(
            changed,
            b.dependency_fingerprint_with_legacy(domain, legacy)
        );
        assert_ne!(changed, a.dependency_fingerprint_with_legacy(domain, other));
        assert_ne!(
            changed,
            StructuralFormatIdentity::new(62, Some([1; 32]))
                .dependency_fingerprint_with_legacy(domain, legacy)
        );
        assert_ne!(
            legacy,
            StructuralFormatIdentity::new(62, None)
                .dependency_fingerprint_with_legacy(domain, legacy)
        );
    }

    #[test]
    fn independent_language_tokens_leave_sibling_dependencies_unchanged() {
        use brokk_bifrost_semantic_api::analyzer::semantic::DependencyFingerprint;
        let legacy = DependencyFingerprint::hash_bytes(b"existing-models");
        let domain = b"bifrost.test.language-isolation.v1";
        let fingerprint = |global, language, tokens| {
            structural_format_identity_from_tokens(global, language, tokens)
                .unwrap()
                .dependency_fingerprint_with_legacy(domain, legacy)
        };
        let base = [
            fingerprint(61, "python", "1-python-original\n"),
            fingerprint(61, "rust", "2-rust-original\n"),
            fingerprint(61, "csharp", ""),
        ];
        let python_changed = [
            fingerprint(61, "python", "3-python-new\n"),
            fingerprint(61, "rust", "2-rust-original\n"),
            fingerprint(61, "csharp", ""),
        ];
        assert_ne!(base[0], python_changed[0]);
        assert_eq!(&base[1..], &python_changed[1..]);
        let global_changed = [
            fingerprint(62, "python", "1-python-original\n"),
            fingerprint(62, "rust", "2-rust-original\n"),
            fingerprint(62, "csharp", ""),
        ];
        for (before, after) in base.into_iter().zip(global_changed) {
            assert_ne!(before, after);
        }
    }

    #[test]
    #[should_panic]
    fn rejects_marker_overflow() {
        StructuralFormatIdentity::new(StructuralFormatIdentity::TOKENIZED_MARKER, None);
    }
}
