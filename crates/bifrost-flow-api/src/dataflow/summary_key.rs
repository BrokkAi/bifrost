//! Stable reusable procedure-summary identity keys, digests, and validation errors.
//!
//! The summary store and solver stay in `brokk-bifrost-flow`; this module holds
//! the data-only keys that witnesses and summary results carry.

use std::fmt;
use std::mem::size_of;

use brokk_bifrost_analysis::analyzer::semantic::ids::for_each_declaration_lineage_part;
use brokk_bifrost_analysis::analyzer::semantic::{
    DeclarationLocator, DeclarationSegment, DependencyFingerprint, LengthDelimitedDigest,
    SemanticArtifactKey, SemanticLocator, SemanticRole, StableDigest,
};

use super::call_model::UnmodeledCallBehavior;

/// Schema revision for Bifrost's internal reusable summary carrier.
///
/// This is deliberately independent from the authored model-pack wire
/// contract. Embedded procedure summaries remain
/// `PROCEDURE_SUMMARY_CONTRACT_VERSION` 1; this revision invalidates only
/// carriers whose keys embed this module's internal summary schema.
pub const SUMMARY_SCHEMA_VERSION: u32 = 11;
pub const MAX_SUMMARY_TRANSFERS: usize =
    brokk_bifrost_analysis::analyzer::semantic_model::MAX_PROCEDURE_SUMMARY_TRANSFERS;
pub const MAX_SUMMARY_EFFECTS: usize =
    brokk_bifrost_analysis::analyzer::semantic_model::MAX_PROCEDURE_SUMMARY_EFFECTS;
pub const MAX_SUMMARY_RECURSIVE_MEMBERS: usize = 4_096;
pub const MAX_SUMMARY_BOUNDARY_BINDINGS: usize =
    brokk_bifrost_analysis::analyzer::semantic_model::MAX_PROCEDURE_SUMMARY_LOCATIONS;
pub const MAX_SUMMARY_EVIDENCE_REASONS: usize = 64;
pub const MAX_SUMMARY_REASON_BYTES: usize = 1_024;
pub const MAX_EXTERNAL_SUMMARY_MODEL_ID_BYTES: usize =
    brokk_bifrost_analysis::analyzer::semantic_model::MAX_PROCEDURE_SUMMARY_MODEL_ID_BYTES;
pub const MAX_AMBIGUOUS_SUMMARY_CALLEES: usize =
    brokk_bifrost_analysis::analyzer::semantic_model::MAX_PROCEDURE_SUMMARY_AMBIGUOUS_CALLEES;
pub const MAX_SUMMARY_DEPENDENCIES: usize = 65_536;
pub const MAX_SUMMARY_EFFECT_REFERENCES: usize =
    brokk_bifrost_analysis::analyzer::semantic_model::MAX_PROCEDURE_SUMMARY_EFFECT_REFERENCES;
pub const MAX_SUMMARY_COMPOSITION_STEPS: usize = 1_000_000;
pub const DEFAULT_SUMMARY_REPOSITORY_ENTRIES: usize = 16_384;
pub const DEFAULT_SUMMARY_REPOSITORY_BYTES: usize = 64 * 1024 * 1024;

macro_rules! define_summary_digest {
    ($(#[$attribute:meta])* $name:ident) => {
        $(#[$attribute])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(StableDigest);

        impl $name {
            pub const fn from_digest(digest: StableDigest) -> Self {
                Self(digest)
            }

            pub fn hash_bytes(bytes: impl AsRef<[u8]>) -> Self {
                Self(StableDigest::sha256(bytes))
            }

            pub const fn digest(self) -> StableDigest {
                self.0
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                self.0.as_bytes()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

define_summary_digest!(
    /// Versioned execution semantics used to project one reusable summary.
    SummarySemanticsVersion
);
define_summary_digest!(
    /// Context and access-path abstraction selected for one summary family.
    SummaryContextKey
);
define_summary_digest!(
    /// Exact structured semantics of one procedure for one summary family.
    ///
    /// This key excludes source-revision and checkout coordinates. The
    /// summary producer must derive it from every procedure-local input that
    /// can change the projected relation.
    SummaryProcedureSemanticsKey
);
/// Exceptional, escape, external-call, and unresolved-call behavior.
///
/// Two digests over the same inputs. The first is the cache identity: a
/// summary derived under one behavior must never be served to a request under
/// another, so it folds everything, including the whole workspace's content
/// identity through the ICFG provider's dispatch universe. The second leaves
/// that content identity out, for a read ledger's summary key: a recorded read
/// has to be verifiable against a workspace whose files moved, and a key that
/// rotated on every edit anywhere could never be verified against a head
/// workspace.
///
/// Hand-written rather than one of the macro's single-digest keys for exactly
/// that second field. Every constructor but [`Self::from_parts`] sets the two
/// halves equal, because a behavior that folds no workspace content has
/// nothing to leave out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryBehaviorKey {
    digest: StableDigest,
    read: StableDigest,
}

impl SummaryBehaviorKey {
    pub const fn from_digest(digest: StableDigest) -> Self {
        Self {
            digest,
            read: digest,
        }
    }

    pub fn hash_bytes(bytes: impl AsRef<[u8]>) -> Self {
        Self::from_digest(StableDigest::sha256(bytes))
    }

    /// One behavior whose read half names less than its cache half.
    pub const fn from_parts(digest: StableDigest, read: StableDigest) -> Self {
        Self { digest, read }
    }

    pub const fn digest(self) -> StableDigest {
        self.digest
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.digest.as_bytes()
    }

    /// This behavior without the workspace's content identity.
    pub const fn read_bytes(&self) -> &[u8; 32] {
        self.read.as_bytes()
    }

    /// Derive a behavior identity that includes the configured fallback for
    /// call arms without an executable body or applicable model.
    pub fn with_unmodeled_call_behavior(self, behavior: UnmodeledCallBehavior) -> Self {
        let derive = |digest: &StableDigest| {
            let mut bytes = Vec::with_capacity(80);
            bytes.extend_from_slice(b"bifrost-summary-behavior/unmodeled-call/v1\0");
            bytes.extend_from_slice(digest.as_bytes());
            bytes.extend_from_slice(behavior.label().as_bytes());
            StableDigest::sha256(bytes)
        };
        Self {
            digest: derive(&self.digest),
            read: derive(&self.read),
        }
    }
}

impl fmt::Display for SummaryBehaviorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.digest.fmt(formatter)
    }
}

define_summary_digest!(
    /// Stable identity of one summary-visible semantic event.
    SummaryEventKey
);

define_summary_digest!(
    /// Checkout-independent source identity of the procedure that owns a
    /// witnessed concurrency event.
    SummaryProcedureSourceKey
);

impl SummaryProcedureSourceKey {
    pub fn from_locator(locator: &SemanticLocator) -> Self {
        assert_eq!(
            locator.role(),
            SemanticRole::Procedure,
            "summary concurrency source owner is a procedure"
        );
        let mut digest =
            LengthDelimitedDigest::new(b"bifrost-production-concurrency-source-procedure-v1");
        locator.push_stable_identity(&mut digest);
        Self::from_digest(digest.finish())
    }
}

impl SummaryEventKey {
    /// Derive the stable key for one source call occurrence. The ordinal
    /// distinguishes nested or synthetic calls that share a source mapping.
    pub fn from_call_source(locator: &SemanticLocator, ordinal: usize) -> Self {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-production-call-effect-v2");
        locator.push_stable_identity(&mut digest);
        digest.push(&ordinal.to_le_bytes());
        Self::from_digest(digest.finish())
    }
}
define_summary_digest!(
    /// Stable identity of a capture or supported heap/access-path boundary.
    SummaryLocationKey
);

define_summary_digest!(
    /// Content identity of one externally supplied semantic model.
    ExternalSummaryContentHash
);
define_summary_digest!(
    /// Canonical identity of the exact external summaries available to a query.
    ExternalSummarySetFingerprint
);
define_summary_digest!(
    /// Content-addressed identity of one curated call-site model.
    CuratedCallModelFingerprint
);

/// Summary-family contract that must agree with the active analysis before an
/// external summary may replace configured fallback behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSummaryCompatibilityKey {
    schema: SummarySchemaVersion,
    semantics: SummarySemanticsVersion,
    context: SummaryContextKey,
    behavior: SummaryBehaviorKey,
    dependencies: DependencyFingerprint,
    unmodeled_call_behavior: UnmodeledCallBehavior,
}

impl ExternalSummaryCompatibilityKey {
    pub const fn new(
        schema: SummarySchemaVersion,
        semantics: SummarySemanticsVersion,
        context: SummaryContextKey,
        behavior: SummaryBehaviorKey,
        dependencies: DependencyFingerprint,
        unmodeled_call_behavior: UnmodeledCallBehavior,
    ) -> Self {
        Self {
            schema,
            semantics,
            context,
            behavior,
            dependencies,
            unmodeled_call_behavior,
        }
    }

    pub fn matches_key(self, key: &ProcedureSummaryKey) -> bool {
        self.schema == key.schema()
            && self.semantics == key.semantics()
            && self.context == key.context()
            && self.behavior == key.behavior()
            && self.dependencies == key.artifact().dependencies()
    }

    pub const fn schema(self) -> SummarySchemaVersion {
        self.schema
    }

    pub const fn semantics(self) -> SummarySemanticsVersion {
        self.semantics
    }

    pub const fn context(self) -> SummaryContextKey {
        self.context
    }

    pub const fn behavior(self) -> SummaryBehaviorKey {
        self.behavior
    }

    pub const fn unmodeled_call_behavior(self) -> UnmodeledCallBehavior {
        self.unmodeled_call_behavior
    }

    pub const fn dependencies(self) -> DependencyFingerprint {
        self.dependencies
    }
}
define_summary_digest!(
    /// Canonical identity of one recursive publication group.
    SummaryRecursiveGroupFingerprint
);
define_summary_digest!(
    /// Exact leftmost procedure key retained by an associative composition.
    SummaryCompositionRootFingerprint
);

/// Non-zero format revision for one reusable summary artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummarySchemaVersion(u32);

impl SummarySchemaVersion {
    pub const CURRENT: Self = Self(SUMMARY_SCHEMA_VERSION);

    pub fn new(version: u32) -> Result<Self, SummaryValidationError> {
        if version == 0 {
            return Err(SummaryValidationError::ZeroSchemaVersion);
        }
        Ok(Self(version))
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Opaque stable identifier supplied by an external model-pack owner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSummaryModelId(Box<str>);

impl ExternalSummaryModelId {
    pub fn new(value: impl Into<String>) -> Result<Self, SummaryValidationError> {
        let value = value.into();
        if value.is_empty() {
            return Err(SummaryValidationError::EmptyExternalModelId);
        }
        if value.len() > MAX_EXTERNAL_SUMMARY_MODEL_ID_BYTES {
            return Err(SummaryValidationError::ExternalModelIdTooLarge {
                actual: value.len(),
                limit: MAX_EXTERNAL_SUMMARY_MODEL_ID_BYTES,
            });
        }
        if value.trim() != value || value.chars().any(char::is_control) {
            return Err(SummaryValidationError::InvalidExternalModelId);
        }
        Ok(Self(value.into_boxed_str()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated provenance for one externally authored or generated summary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSummaryOrigin {
    model: ExternalSummaryModelId,
    content: ExternalSummaryContentHash,
    contract_version: u32,
    /// The author's explicit claim that every implementation of this member
    /// outside the workspace conforms to this summary (#2371). Carried on the
    /// origin, not a side table: the origin is already the authored identity a
    /// consumer reports and it participates in the identity fingerprint, so a
    /// pack that changes its claim invalidates the summaries keyed by it.
    covers_overrides: bool,
}

impl ExternalSummaryOrigin {
    pub fn new(
        model: ExternalSummaryModelId,
        content: ExternalSummaryContentHash,
        contract_version: u32,
        covers_overrides: bool,
    ) -> Result<Self, SummaryValidationError> {
        if contract_version == 0 {
            return Err(SummaryValidationError::ZeroExternalContractVersion);
        }
        Ok(Self {
            model,
            content,
            contract_version,
            covers_overrides,
        })
    }

    pub fn model(&self) -> &ExternalSummaryModelId {
        &self.model
    }

    pub const fn content(&self) -> ExternalSummaryContentHash {
        self.content
    }

    pub const fn contract_version(&self) -> u32 {
        self.contract_version
    }

    /// Whether the author explicitly claimed this summary covers every
    /// implementation of the member outside the workspace (#2371). This is
    /// deliberately not derived from any completeness field on the summary:
    /// see `crate::value_flow::plan::ValueFlowPlan::authored_arm_closure`
    /// for the one place it is read to discharge a residual dispatch arm.
    pub const fn covers_overrides(&self) -> bool {
        self.covers_overrides
    }
}

/// Whether a summary came from the exact workspace source or a validated model.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryOrigin {
    Inferred,
    External(ExternalSummaryOrigin),
}

/// Stable procedure validity before its retained dependency closure is applied.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcedureSummaryIdentity {
    artifact: SemanticArtifactKey,
    declaration: DeclarationLocator,
    schema: SummarySchemaVersion,
    semantics: SummarySemanticsVersion,
    context: SummaryContextKey,
    behavior: SummaryBehaviorKey,
    origin: SummaryOrigin,
}

impl ProcedureSummaryIdentity {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifact: SemanticArtifactKey,
        declaration: DeclarationLocator,
        schema: SummarySchemaVersion,
        semantics: SummarySemanticsVersion,
        context: SummaryContextKey,
        behavior: SummaryBehaviorKey,
        origin: SummaryOrigin,
    ) -> Self {
        Self {
            artifact,
            declaration,
            schema,
            semantics,
            context,
            behavior,
            origin,
        }
    }

    pub fn artifact(&self) -> &SemanticArtifactKey {
        &self.artifact
    }

    pub fn declaration(&self) -> &DeclarationLocator {
        &self.declaration
    }

    pub const fn schema(&self) -> SummarySchemaVersion {
        self.schema
    }

    pub const fn semantics(&self) -> SummarySemanticsVersion {
        self.semantics
    }

    pub const fn context(&self) -> SummaryContextKey {
        self.context
    }

    pub const fn behavior(&self) -> SummaryBehaviorKey {
        self.behavior
    }

    pub const fn origin(&self) -> &SummaryOrigin {
        &self.origin
    }

    pub fn fingerprint(&self) -> StableDigest {
        fingerprint_procedure_identity(self)
    }

    /// The identity a read ledger names this summary by.
    ///
    /// [`Self::fingerprint`] folds the behavior key, and the behavior
    /// key folds the whole workspace's content identity, so a summary named by
    /// it rotates on any edit anywhere -- and a root unit whose read set named
    /// summaries that way could never survive an unrelated edit. This folds the
    /// behavior's read half instead: the same engine (the active model set, the
    /// overlay, the dispatch expansion, the external dispatch surface) without
    /// the workspace's file set, which is what a read set's own `File` and
    /// `Artifact` keys verify precisely against the head workspace.
    ///
    /// Two summaries of one procedure derived under two workspaces therefore
    /// share this identity. That is the intent, and it is sound in both
    /// directions: the reader that asks with it is answered `None` when more
    /// than one summary is retained under it with different content, and the
    /// artifacts of the summary's dependency closure, recorded beside it, are
    /// what state the content the solve actually read.
    pub fn read_fingerprint(&self) -> StableDigest {
        self.checkout_independent_fingerprint(
            b"bifrost-procedure-summary-read-identity-v1",
            self.behavior.read_bytes(),
        )
    }

    /// Stable lineage of this procedure, excluding its source revision and
    /// procedure-local semantics.
    ///
    /// Dependency indexes use this address to pair an old procedure summary
    /// with the same declaration after an edit. It is not sufficient for
    /// replay by itself; [`Self::procedure_read_fingerprint`] adds the exact
    /// procedure-local structured semantics.
    pub fn read_lineage_fingerprint(&self) -> StableDigest {
        self.artifact
            .procedure_lineage_fingerprint(&self.declaration)
    }

    fn push_declaration_lineage(&self, bytes: &mut Vec<u8>) {
        for_each_declaration_lineage_part(&self.declaration, |part| {
            push_digest_part(bytes, part);
        });
    }

    fn push_summary_contract(&self, bytes: &mut Vec<u8>, behavior: &[u8; 32]) {
        push_digest_part(bytes, &self.schema.get().to_le_bytes());
        push_digest_part(bytes, self.semantics.as_bytes());
        push_digest_part(bytes, self.context.as_bytes());
        push_digest_part(bytes, behavior);
        match &self.origin {
            SummaryOrigin::Inferred => push_digest_part(bytes, b"inferred"),
            SummaryOrigin::External(origin) => {
                push_digest_part(bytes, b"external");
                push_digest_part(bytes, origin.model.as_str().as_bytes());
                push_digest_part(bytes, origin.content.as_bytes());
                push_digest_part(bytes, &origin.contract_version.to_le_bytes());
                push_digest_part(bytes, &[u8::from(origin.covers_overrides)]);
            }
        }
    }

    /// Checkout-independent replay identity for exact procedure semantics.
    pub fn procedure_read_fingerprint(
        &self,
        procedure: SummaryProcedureSemanticsKey,
    ) -> StableDigest {
        let mut bytes = Vec::new();
        push_digest_part(
            &mut bytes,
            b"bifrost-procedure-summary-local-read-identity-v1",
        );
        push_digest_part(&mut bytes, self.read_lineage_fingerprint().as_bytes());
        self.push_summary_contract(&mut bytes, self.behavior.read_bytes());
        push_digest_part(&mut bytes, procedure.as_bytes());
        StableDigest::sha256(bytes)
    }

    /// The two checkout-independent fingerprints above, which differ only in
    /// their domain and in which half of the behavior key they fold.
    fn checkout_independent_fingerprint(&self, domain: &[u8], behavior: &[u8; 32]) -> StableDigest {
        let mut bytes = Vec::new();
        push_digest_part(&mut bytes, domain);
        push_digest_part(&mut bytes, self.artifact.public_fingerprint().as_bytes());
        self.push_checkout_independent_contract(&mut bytes, behavior);
        StableDigest::sha256(bytes)
    }

    fn push_checkout_independent_contract(&self, bytes: &mut Vec<u8>, behavior: &[u8; 32]) {
        self.push_declaration_lineage(bytes);
        self.push_summary_contract(bytes, behavior);
    }

    /// Conservative retained size of this owned identity and its heap fields.
    pub fn retained_bytes(&self) -> usize {
        size_of::<Self>().saturating_add(identity_heap_bytes(self))
    }
}

/// Announced on every procedure-summary lookup a repository answers.
///
/// The summary repository lives in this crate, which has no analyzer and no
/// request boundary, so it cannot record a read itself. A consumer that does
/// hold one -- the policy crate's ICFG provider -- implements this and turns
/// each announcement into a `Lookup { kind: ProcedureSummary }` read key
/// (issue: impact-sliced `--diff-base`, Milestone 5).
///
/// Both halves of an answer are announced. A miss is an answer about absence
/// and is keyed the same way a hit is: a solve that read "nothing is retained
/// under this identity" depends on the head still holding nothing there.
///
/// The method has a no-op body so a consumer that only wants some of the
/// announcements, and every test fake, can implement this with an empty block.
pub trait SummaryReadObserver {
    /// One lookup answered: `identity` names the procedure summary that was
    /// asked for, `content` is
    /// [`SemanticProcedureSummary::public_content_digest`] of what was
    /// retained, or the caller's absent digest when nothing was, and
    /// `dependencies` is the retained summary's own dependency closure, empty
    /// when nothing was retained.
    ///
    /// The closure is part of the same announcement rather than a second one
    /// because it is part of the same read: the answer this lookup returned is
    /// a summary composed through every one of those callees, so a recorder
    /// that named the summary alone would have named an answer without naming
    /// what it was derived from.
    fn summary_read(
        &self,
        _identity: &ProcedureSummaryIdentity,
        _content: StableDigest,
        _dependencies: &[SummaryDependencyKey],
    ) {
    }
}

/// The observer for a lookup nobody is recording.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSummaryReadObserver;

impl SummaryReadObserver for NoSummaryReadObserver {}

/// Records every announced summary read on one analyzer's open read ledgers.
///
/// This lives here rather than in each consumer because the recipe is one
/// recipe: the question is the summary identity's public fingerprint, and the
/// answer is the retained summary's public content digest. Two consumers
/// spelling it separately could disagree, and a recording that disagrees with
/// the verification that replays it is worse than no recording at all.
pub struct SummaryReadRecorder<'a> {
    analyzer: &'a dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
}

impl<'a> SummaryReadRecorder<'a> {
    pub const fn new(analyzer: &'a dyn brokk_bifrost_analysis::analyzer::IAnalyzer) -> Self {
        Self { analyzer }
    }
}

impl SummaryReadObserver for SummaryReadRecorder<'_> {
    fn summary_read(
        &self,
        identity: &ProcedureSummaryIdentity,
        content: StableDigest,
        dependencies: &[SummaryDependencyKey],
    ) {
        if !brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
            self.analyzer.read_ledger_attached()
        }) {
            return;
        }
        self.analyzer.record_read(
            brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::lookup(
                brokk_bifrost_analysis::analyzer::read_ledger::LookupKind::ProcedureSummary,
                brokk_bifrost_analysis::analyzer::read_ledger::LookupQuestion::summary(
                    identity.read_fingerprint(),
                ),
                content,
            ),
        );
        // The summary key alone cannot carry the dependency, because a head
        // that has solved nothing retains no summary to compare against and
        // answers absence for every one of them. What the head can always
        // answer is what it would derive from a file, so the closure is
        // recorded as artifacts: one per member, by public fingerprint and
        // workspace-relative path, exactly the shape `materialize_with_lowerer`
        // records. Verification re-derives and compares those artifacts.
        self.record_artifact(identity.artifact());
        for dependency in dependencies {
            self.record_artifact(dependency.identity().artifact());
        }
    }
}

impl SummaryReadRecorder<'_> {
    /// One artifact of a summary's dependency closure, as a read key.
    fn record_artifact(&self, artifact: &SemanticArtifactKey) {
        self.analyzer.record_read(
            brokk_bifrost_analysis::analyzer::read_ledger::ReadKey::semantic_artifact(artifact),
        );
    }
}

/// A retained dependency either names an exact completed summary or an identity
/// that must be supplied by the same recursive publication batch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryDependencyKey {
    Complete(Box<ProcedureSummaryKey>),
    Recursive(Box<ProcedureSummaryIdentity>),
}

impl SummaryDependencyKey {
    pub fn complete(key: ProcedureSummaryKey) -> Self {
        Self::Complete(Box::new(key))
    }

    pub fn recursive(identity: ProcedureSummaryIdentity) -> Self {
        Self::Recursive(Box::new(identity))
    }

    pub fn identity(&self) -> &ProcedureSummaryIdentity {
        match self {
            Self::Complete(key) => key.identity(),
            Self::Recursive(identity) => identity,
        }
    }
}

/// Canonical fingerprint of the exact retained dependency closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryDependencyFingerprint(StableDigest);

impl SummaryDependencyFingerprint {
    pub fn from_dependencies(dependencies: &[SummaryDependencyKey]) -> Self {
        Self(fingerprint_dependencies(dependencies))
    }

    pub const fn digest(self) -> StableDigest {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Display for SummaryDependencyFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Exact cache lookup identity for one procedure and dependency closure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcedureSummaryKey {
    identity: ProcedureSummaryIdentity,
    dependencies: SummaryDependencyFingerprint,
    recursive_group: Option<SummaryRecursiveGroupKey>,
    composition_root: Option<SummaryCompositionRootFingerprint>,
}

impl ProcedureSummaryKey {
    /// Owned identity below the inline key, with no temporary identity copy.
    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl brokk_bifrost_analysis::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.artifact_key(self.identity.artifact());
        census.declaration(self.identity.declaration());
        if let SummaryOrigin::External(origin) = self.identity.origin() {
            census.owned_slice(origin.model().as_str().as_bytes());
        }
    }

    pub fn try_new(
        identity: ProcedureSummaryIdentity,
        dependencies: &[SummaryDependencyKey],
        recursive_group: Option<SummaryRecursiveGroupKey>,
    ) -> Result<Self, SummaryValidationError> {
        if dependencies.len() > MAX_SUMMARY_DEPENDENCIES {
            return Err(SummaryValidationError::TooManyDependencies {
                actual: dependencies.len(),
                limit: MAX_SUMMARY_DEPENDENCIES,
            });
        }
        Ok(Self {
            identity,
            dependencies: SummaryDependencyFingerprint::from_dependencies(dependencies),
            recursive_group,
            composition_root: None,
        })
    }

    pub fn try_new_composed(
        identity: ProcedureSummaryIdentity,
        dependencies: &[SummaryDependencyKey],
        recursive_group: Option<SummaryRecursiveGroupKey>,
        composition_root: &ProcedureSummaryKey,
    ) -> Result<Self, SummaryValidationError> {
        let mut key = Self::try_new(identity, dependencies, recursive_group)?;
        key.composition_root = Some(SummaryCompositionRootFingerprint::from_digest(
            composition_root.fingerprint(),
        ));
        Ok(key)
    }

    pub const fn identity(&self) -> &ProcedureSummaryIdentity {
        &self.identity
    }

    pub fn artifact(&self) -> &SemanticArtifactKey {
        self.identity.artifact()
    }

    pub fn matches_procedure(
        &self,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ) -> bool {
        procedure.artifact().key() == self.artifact()
            && procedure.semantics().locator().declaration() == self.declaration()
    }

    pub fn declaration(&self) -> &DeclarationLocator {
        self.identity.declaration()
    }

    pub const fn schema(&self) -> SummarySchemaVersion {
        self.identity.schema()
    }

    pub const fn semantics(&self) -> SummarySemanticsVersion {
        self.identity.semantics()
    }

    pub const fn context(&self) -> SummaryContextKey {
        self.identity.context()
    }

    pub const fn behavior(&self) -> SummaryBehaviorKey {
        self.identity.behavior()
    }

    pub const fn origin(&self) -> &SummaryOrigin {
        self.identity.origin()
    }

    pub const fn dependencies(&self) -> SummaryDependencyFingerprint {
        self.dependencies
    }

    pub const fn recursive_group(&self) -> Option<SummaryRecursiveGroupKey> {
        self.recursive_group
    }

    pub const fn is_recursive(&self) -> bool {
        self.recursive_group.is_some()
    }

    /// Whether replaying this procedure's summary could skip a call back into
    /// `root`, in the form the solver's reusable-summary contract asks for
    /// (#2285).
    ///
    /// A recursive group is exactly a call-graph strongly connected component
    /// with more than one member or with a self-call, and every member of one
    /// group carries the same group key. Two procedures therefore sit in one
    /// call cycle exactly when both name a recursive group and the two groups
    /// are equal. When they do, the solver must not replay this summary: the
    /// summarized body is skipped on replay, and with it the call back into the
    /// procedure the query is rooted at.
    ///
    /// `root` is the summary key of the solve root. A caller that cannot
    /// produce one must report [`SummaryCallCycle::IncludesRoot`] itself rather
    /// than guess.
    pub fn call_cycle_with_root(&self, root: &Self) -> SummaryCallCycle {
        match (self.recursive_group, root.recursive_group()) {
            (Some(callee), Some(root)) if callee == root => SummaryCallCycle::IncludesRoot,
            _ => SummaryCallCycle::ExcludesRoot,
        }
    }

    pub const fn composition_root(&self) -> Option<SummaryCompositionRootFingerprint> {
        self.composition_root
    }

    pub fn fingerprint(&self) -> StableDigest {
        let mut bytes = Vec::new();
        push_digest_part(&mut bytes, b"bifrost-procedure-summary-key-v1");
        push_digest_part(&mut bytes, self.identity.fingerprint().as_bytes());
        push_digest_part(&mut bytes, self.dependencies.as_bytes());
        match self.recursive_group {
            Some(group) => {
                push_digest_part(&mut bytes, b"recursive");
                push_digest_part(&mut bytes, group.fingerprint.as_bytes());
                push_digest_part(&mut bytes, &group.member_count.to_le_bytes());
            }
            None => push_digest_part(&mut bytes, b"nonrecursive"),
        }
        match self.composition_root {
            Some(root) => {
                push_digest_part(&mut bytes, b"composed");
                push_digest_part(&mut bytes, root.as_bytes());
            }
            None => push_digest_part(&mut bytes, b"base"),
        }
        StableDigest::sha256(bytes)
    }

    /// Conservative retained size of this owned key, including heap-backed identity fields.
    pub fn retained_bytes(&self) -> usize {
        size_of::<Self>().saturating_add(procedure_key_heap_bytes(self))
    }
}

/// Compact recursive group identity shared by every member summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryRecursiveGroupKey {
    fingerprint: SummaryRecursiveGroupFingerprint,
    member_count: u32,
}

/// One directed dependency edge within a recursive publication group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryRecursiveEdge {
    caller: ProcedureSummaryIdentity,
    callee: ProcedureSummaryIdentity,
}

impl SummaryRecursiveEdge {
    pub fn new(caller: ProcedureSummaryIdentity, callee: ProcedureSummaryIdentity) -> Self {
        Self { caller, callee }
    }

    pub const fn caller(&self) -> &ProcedureSummaryIdentity {
        &self.caller
    }

    pub const fn callee(&self) -> &ProcedureSummaryIdentity {
        &self.callee
    }
}

impl SummaryRecursiveGroupKey {
    pub fn from_closure(
        members: &[ProcedureSummaryIdentity],
        recursive_edges: &[SummaryRecursiveEdge],
        external_dependencies: &[ProcedureSummaryKey],
    ) -> Result<Self, SummaryValidationError> {
        if members.is_empty() {
            return Err(SummaryValidationError::EmptyRecursiveGroup);
        }
        if members.len() > MAX_SUMMARY_RECURSIVE_MEMBERS {
            return Err(SummaryValidationError::TooManyRecursiveMembers {
                actual: members.len(),
                limit: MAX_SUMMARY_RECURSIVE_MEMBERS,
            });
        }
        let mut members = members.to_vec();
        members.sort_unstable();
        members.dedup();
        if recursive_edges.len() > MAX_SUMMARY_DEPENDENCIES {
            return Err(SummaryValidationError::TooManyDependencies {
                actual: recursive_edges.len(),
                limit: MAX_SUMMARY_DEPENDENCIES,
            });
        }
        let mut recursive_edges = recursive_edges.to_vec();
        recursive_edges.sort_unstable();
        recursive_edges.dedup();
        if recursive_edges.iter().any(|edge| {
            members.binary_search(edge.caller()).is_err()
                || members.binary_search(edge.callee()).is_err()
        }) {
            return Err(SummaryValidationError::RecursiveEdgeOutsideGroup);
        }
        if external_dependencies.len() > MAX_SUMMARY_DEPENDENCIES {
            return Err(SummaryValidationError::TooManyDependencies {
                actual: external_dependencies.len(),
                limit: MAX_SUMMARY_DEPENDENCIES,
            });
        }
        let mut external_dependencies = external_dependencies.to_vec();
        external_dependencies.sort_unstable();
        external_dependencies.dedup();
        if members.len() > u32::MAX as usize {
            return Err(SummaryValidationError::TooManyRecursiveMembers {
                actual: members.len(),
                limit: u32::MAX as usize,
            });
        }
        let mut bytes = Vec::new();
        push_digest_part(&mut bytes, b"bifrost-summary-recursive-group-v1");
        for member in &members {
            push_digest_part(&mut bytes, b"member");
            push_digest_part(&mut bytes, member.fingerprint().as_bytes());
        }
        for edge in &recursive_edges {
            push_digest_part(&mut bytes, b"edge");
            push_digest_part(&mut bytes, edge.caller().fingerprint().as_bytes());
            push_digest_part(&mut bytes, edge.callee().fingerprint().as_bytes());
        }
        for dependency in &external_dependencies {
            push_digest_part(&mut bytes, b"external");
            push_digest_part(&mut bytes, dependency.fingerprint().as_bytes());
        }
        Ok(Self {
            fingerprint: SummaryRecursiveGroupFingerprint::from_digest(StableDigest::sha256(bytes)),
            member_count: members.len() as u32,
        })
    }

    pub const fn fingerprint(self) -> SummaryRecursiveGroupFingerprint {
        self.fingerprint
    }

    pub const fn member_count(self) -> u32 {
        self.member_count
    }
}

/// An independently produced family of procedure behavior covered by one
/// reusable summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryDimension {
    ValueTransfer,
    Effect,
    AccessPath,
    Protocol,
    Callback,
}

impl SummaryDimension {
    /// Canonical enumeration order used for storage and stable digests.
    pub const ALL: [Self; 5] = [
        Self::ValueTransfer,
        Self::Effect,
        Self::AccessPath,
        Self::Protocol,
        Self::Callback,
    ];

    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::ValueTransfer => "value_transfer",
            Self::Effect => "effect",
            Self::AccessPath => "access_path",
            Self::Protocol => "protocol",
            Self::Callback => "callback",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryValidationError {
    ZeroSchemaVersion,
    EmptyExternalModelId,
    InvalidExternalModelId,
    ExternalModelIdTooLarge { actual: usize, limit: usize },
    ZeroExternalContractVersion,
    EmptyEvidenceReason,
    EvidenceReasonTooLarge { actual: usize, limit: usize },
    TooManyEvidenceReasons { actual: usize, limit: usize },
    IncompatibleExitPort,
    InvalidTransferInputPort,
    InvalidBoundaryOutputPort,
    InvalidBoundaryInputPort,
    EmptyIncompleteReasons,
    NonCanonicalIncompleteReasons,
    DuplicateSummaryDimension { dimension: SummaryDimension },
    MissingValueTransferCoverage,
    ValueTransferCoverageMismatch,
    TooManyTransfers { actual: usize, limit: usize },
    TooManyEffects { actual: usize, limit: usize },
    CompleteSummaryHasIncompleteTransfer,
    CompleteSummaryHasIncompleteEffect,
    EmptyRecursiveGroup,
    TooManyRecursiveMembers { actual: usize, limit: usize },
    RecursiveEdgeOutsideGroup,
    TooManyDependencies { actual: usize, limit: usize },
    DependencyFingerprintMismatch,
    CompositionRootIdentityMismatch,
    CompositionRootFingerprintMismatch,
    EffectDependenciesMismatch,
    RecursiveDependencyWithoutGroup,
    RecursiveTopologyDependencyMismatch,
    TooManyEffectReferences { actual: usize, limit: usize },
    EmptyBoundaryMap,
    TooManyBoundaryBindings { actual: usize, limit: usize },
    EmptyAmbiguousCallees,
    TooManyAmbiguousCallees { actual: usize, limit: usize },
}

impl fmt::Display for SummaryValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSchemaVersion => formatter.write_str("summary schema version must be non-zero"),
            Self::EmptyExternalModelId => formatter.write_str("external summary model ID must not be empty"),
            Self::InvalidExternalModelId => formatter.write_str("external summary model ID must not contain surrounding whitespace or control characters"),
            Self::ExternalModelIdTooLarge { actual, limit } => write!(formatter, "external summary model ID uses {actual} bytes, limit is {limit}"),
            Self::ZeroExternalContractVersion => formatter.write_str("external summary contract version must be non-zero"),
            Self::EmptyEvidenceReason => formatter.write_str("summary evidence reason must not be empty"),
            Self::EvidenceReasonTooLarge { actual, limit } => write!(formatter, "summary evidence reason uses {actual} bytes, limit is {limit}"),
            Self::TooManyEvidenceReasons { actual, limit } => write!(formatter, "summary has {actual} evidence reasons, limit is {limit}"),
            Self::IncompatibleExitPort => formatter.write_str("summary exit kind is incompatible with its return port"),
            Self::InvalidTransferInputPort => formatter.write_str("summary transfer inputs cannot be return ports"),
            Self::InvalidBoundaryOutputPort => formatter.write_str("exceptional returns cannot continue through a normal summary boundary"),
            Self::InvalidBoundaryInputPort => formatter.write_str("summary boundary inputs cannot be return ports"),
            Self::EmptyIncompleteReasons => formatter.write_str("a partial summary requires at least one incomplete reason"),
            Self::NonCanonicalIncompleteReasons => formatter.write_str("partial summary reasons must be sorted and unique"),
            Self::DuplicateSummaryDimension { dimension } => {
                write!(formatter, "summary coverage repeats the {dimension:?} dimension")
            }
            Self::MissingValueTransferCoverage => {
                formatter.write_str("summary coverage must include the value-transfer dimension")
            }
            Self::ValueTransferCoverageMismatch => formatter.write_str(
                "summary value-transfer coverage must match the legacy completeness claim",
            ),
            Self::TooManyTransfers { actual, limit } => write!(formatter, "summary has {actual} transfers, limit is {limit}"),
            Self::TooManyEffects { actual, limit } => write!(formatter, "summary has {actual} effects, limit is {limit}"),
            Self::CompleteSummaryHasIncompleteTransfer => formatter.write_str("a complete summary cannot contain an incomplete transfer"),
            Self::CompleteSummaryHasIncompleteEffect => formatter.write_str("a complete summary cannot contain an incomplete effect"),
            Self::EmptyRecursiveGroup => formatter.write_str("a recursive summary group must not be empty"),
            Self::TooManyRecursiveMembers { actual, limit } => write!(formatter, "summary recursive group has {actual} members, limit is {limit}"),
            Self::RecursiveEdgeOutsideGroup => formatter.write_str("summary recursive edges must connect members of the declared group"),
            Self::TooManyDependencies { actual, limit } => write!(formatter, "summary has {actual} retained dependencies, limit is {limit}"),
            Self::DependencyFingerprintMismatch => formatter.write_str("summary dependency keys do not match the cache-key fingerprint"),
            Self::CompositionRootIdentityMismatch => formatter.write_str("a composed summary must retain the leftmost procedure identity"),
            Self::CompositionRootFingerprintMismatch => formatter.write_str("a composed summary key must include its exact leftmost procedure key"),
            Self::EffectDependenciesMismatch => formatter.write_str("summary call effects do not exactly match its retained dependency closure"),
            Self::RecursiveDependencyWithoutGroup => formatter.write_str("recursive dependencies require an atomic recursive group"),
            Self::RecursiveTopologyDependencyMismatch => formatter.write_str("recursive topology edges must originate at the summary owner and name retained recursive dependencies"),
            Self::TooManyEffectReferences { actual, limit } => write!(formatter, "summary effects retain {actual} dependency references, limit is {limit}"),
            Self::EmptyBoundaryMap => formatter.write_str("summary composition requires at least one explicit boundary binding"),
            Self::TooManyBoundaryBindings { actual, limit } => write!(formatter, "summary boundary map has {actual} bindings, limit is {limit}"),
            Self::EmptyAmbiguousCallees => formatter.write_str("an ambiguous-call effect requires at least one candidate"),
            Self::TooManyAmbiguousCallees { actual, limit } => write!(formatter, "ambiguous-call effect has {actual} candidates, limit is {limit}"),
        }
    }
}

impl std::error::Error for SummaryValidationError {}

pub fn procedure_key_heap_bytes(key: &ProcedureSummaryKey) -> usize {
    identity_heap_bytes(key.identity())
}

pub fn declaration_locator_heap_bytes(declaration: &DeclarationLocator) -> usize {
    declaration.retained_heap_bytes()
}

pub fn identity_heap_bytes(identity: &ProcedureSummaryIdentity) -> usize {
    let external_model = match identity.origin() {
        SummaryOrigin::Inferred => 0,
        SummaryOrigin::External(origin) => origin.model().as_str().len(),
    };
    identity
        .artifact()
        .path()
        .as_str()
        .len()
        .saturating_add(identity.declaration().retained_heap_bytes())
        .saturating_add(external_model)
}

pub fn fingerprint_dependencies(dependencies: &[SummaryDependencyKey]) -> StableDigest {
    let mut dependencies = dependencies.to_vec();
    dependencies.sort_unstable();
    dependencies.dedup();
    let mut bytes = Vec::new();
    push_digest_part(&mut bytes, b"bifrost-summary-dependencies-v1");
    for dependency in dependencies {
        match dependency {
            SummaryDependencyKey::Complete(key) => {
                push_digest_part(&mut bytes, b"complete");
                push_digest_part(&mut bytes, key.fingerprint().as_bytes());
            }
            SummaryDependencyKey::Recursive(identity) => {
                push_digest_part(&mut bytes, b"recursive");
                push_digest_part(&mut bytes, identity.fingerprint().as_bytes());
            }
        }
    }
    StableDigest::sha256(bytes)
}

pub fn push_declaration_segment_header(bytes: &mut Vec<u8>, segment: &DeclarationSegment) {
    push_digest_part(bytes, segment.kind().stable_label().as_bytes());
    match segment.name() {
        Some(name) => {
            push_digest_part(bytes, b"named");
            push_digest_part(bytes, name.as_bytes());
        }
        None => push_digest_part(bytes, b"anonymous"),
    }
}

pub fn push_portable_declaration_segment(bytes: &mut Vec<u8>, segment: &DeclarationSegment) {
    push_declaration_segment_header(bytes, segment);
    push_digest_part(bytes, &segment.sibling_ordinal().to_le_bytes());
}

pub fn fingerprint_procedure_identity(identity: &ProcedureSummaryIdentity) -> StableDigest {
    let mut bytes = Vec::new();
    push_digest_part(&mut bytes, b"bifrost-procedure-summary-identity-v1");
    if matches!(identity.origin, SummaryOrigin::External(_)) {
        // External model identity is portable across mounts and source-coordinate remapping.
        // Exact mounted data remains on the key for lookup and validity checks; only the stable
        // content identity deliberately excludes workspace-root-derived mount IDs, overlay
        // handles, and declaration anchors.
        push_digest_part(&mut bytes, b"portable-external-artifact-v1");
        push_digest_part(&mut bytes, identity.artifact.path().as_str().as_bytes());
        push_digest_part(
            &mut bytes,
            identity.artifact.language().stable_label().as_bytes(),
        );
        push_digest_part(
            &mut bytes,
            identity.artifact.revision().content().as_bytes(),
        );
        push_digest_part(&mut bytes, identity.artifact.adapter().name().as_bytes());
        push_digest_part(
            &mut bytes,
            identity.artifact.adapter().fingerprint().as_bytes(),
        );
        push_digest_part(&mut bytes, identity.artifact.ir_version().as_bytes());
        push_digest_part(&mut bytes, identity.artifact.configuration().as_bytes());
        push_digest_part(&mut bytes, identity.artifact.dependencies().as_bytes());
    } else {
        let artifact = identity.artifact.fingerprint();
        push_digest_part(&mut bytes, artifact.as_bytes());
    }
    for segment in identity.declaration.segments() {
        if matches!(identity.origin, SummaryOrigin::External(_)) {
            push_portable_declaration_segment(&mut bytes, segment);
        } else {
            push_declaration_segment_header(&mut bytes, segment);
            let anchor = segment.anchor();
            let span = anchor.span();
            let start = span.start();
            let end = span.end();
            for value in [
                start.byte_offset(),
                start.line(),
                start.byte_column(),
                end.byte_offset(),
                end.line(),
                end.byte_column(),
                anchor.occurrence(),
                segment.sibling_ordinal(),
            ] {
                push_digest_part(&mut bytes, &value.to_le_bytes());
            }
        }
    }
    push_digest_part(&mut bytes, &identity.schema.get().to_le_bytes());
    push_digest_part(&mut bytes, identity.semantics.as_bytes());
    push_digest_part(&mut bytes, identity.context.as_bytes());
    push_digest_part(&mut bytes, identity.behavior.as_bytes());
    match &identity.origin {
        SummaryOrigin::Inferred => push_digest_part(&mut bytes, b"inferred"),
        SummaryOrigin::External(origin) => {
            push_digest_part(&mut bytes, b"external");
            push_digest_part(&mut bytes, origin.model.as_str().as_bytes());
            push_digest_part(&mut bytes, origin.content.as_bytes());
            push_digest_part(&mut bytes, &origin.contract_version.to_le_bytes());
            push_digest_part(&mut bytes, &[u8::from(origin.covers_overrides)]);
        }
    }
    StableDigest::sha256(bytes)
}

pub fn push_digest_part(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u64).to_le_bytes());
    bytes.extend_from_slice(value);
}

/// Whether a summarized callee sits in a call cycle that contains the procedure
/// the current solve is rooted at (#2285).
///
/// A call cycle is a group of procedures that can call one another around, so
/// that entering any of them can lead back to the same procedure. In call-graph
/// terms it is a strongly connected component with more than one member, or one
/// procedure that calls itself.
///
/// This matters because a reusable summary is *relative*: it carries only rows
/// whose entry is its own procedure, and the solver skips the summarized body
/// when it replays one. A summary therefore cannot express "this procedure
/// calls back into the procedure you are currently solving". When the
/// summarized callee and the solve root sit in one call cycle, replaying the
/// summary would skip the call back into the root, so the root would silently
/// lose its own recursive entry and every row reached through it. That is a
/// missing fact reported as a clean result. The solver refuses such a summary
/// and solves the callee body instead, so the answer is always the fresh one.
///
/// A callee in a call cycle that does *not* contain the root stays reusable:
/// its cycle is published and replayed as one unit and cannot re-enter the
/// root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryCallCycle {
    /// No call cycle through this procedure reaches the solve root.
    ExcludesRoot,
    /// This procedure and the solve root sit in one call cycle, or the provider
    /// cannot rule that out. Its summary is not replayable for this solve.
    IncludesRoot,
}
