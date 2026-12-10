//! The analyzer-resident products Scala's language logic resolves through.
//!
//! `ScalaAnalyzer` owns four moka caches, six `Arc<OnceLock<..>>` cells and two
//! `PoolSafeMemo`s; every one of them stays in `brokk-bifrost-analysis` because
//! `IAnalyzer::update`/`update_all` rebuild the analyzer wholesale through
//! `Self::from_inner`. What crosses the crate line is [`ScalaSource`], which is
//! how a free function reaches back for a memoized product without naming the
//! analyzer type -- the same idiom `RubySource` and `CppSource` landed.
//!
//! [`ScalaSource::simple_type_proof`] and [`ScalaSource::simple_term_proof`]
//! are load-bearing beyond their signature. Both answer "what does every
//! retained surface prove about this bare Scala name", and both consult
//! `JvmExternalDeclarationIndex` -- the
//! classpath-artifact index built out of `analyzer/jvm/`, which is parked in
//! `brokk-bifrost-analysis` with the rest of the `semantic_model` band. That
//! index is why they are trait members rather than moved bodies: the decision
//! they make is Scala's, but one of the facts it reads is not reachable from
//! this crate.
//!
//! The types beneath the trait are the same story told about query-shaped
//! data rather than about the analyzer. [`ScalaDefinitionIndex`] and
//! [`ScalaCallableFactsIndex`] expose only the request-local relational answers
//! the graph reads. [`ScalaFileFacts`] is the same cut through the analyzer's
//! per-file `FileState`: thirteen fields of the twenty-five it
//! carries, decoded shim-side and handed across, the way Ruby's owner-relation
//! facts cross. [`ScalaFileFactsRef`] and [`ScalaFileFactsProvider`] are how a
//! targeted query reads those facts one file at a time instead of holding the
//! whole-workspace map (#3142).

use std::sync::Arc;

use brokk_bifrost_core::analyzer::capabilities::{
    ImportAnalysisProvider, TypeAliasProvider, TypeHierarchyProvider,
};
use brokk_bifrost_core::analyzer::fq_name::FqName;
use brokk_bifrost_core::analyzer::model::{ImportInfo, ScalaExportInfo, SignatureMetadata};
use brokk_bifrost_core::analyzer::{
    CodeUnit, CodeUnitIndex, ProjectFile, Range, RelationalCallableFact,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};

use crate::proof::JvmActiveSemanticModel;

use crate::scala::graph::inverted::ProjectTypes;
use crate::scala::supertypes::ScalaSupertypeLookupPath;

/// Every surface a Scala name lookup consults, and what each proved.
///
/// This is [`crate::proof::JvmNameProof`], the vocabulary Java and Kotlin
/// answer in too. It replaces an earlier `Known | Absent | Uncertain`
/// tri-state: `Uncertain` collapsed two different facts -- "an import points
/// somewhere I cannot follow" and "nothing past the workspace is readable" --
/// into one silent suppression, and #1619 requires each to carry its own
/// reason.
pub use crate::proof::JvmNameProof as ScalaNameProof;

/// The supertype, signature and trait facts a Scala owner's own file state
/// carries, decoded once by the analyzer that holds the state.
#[derive(Debug, Clone)]
pub struct ScalaForwardOwnerFacts {
    pub supertype_lookup_paths: Vec<ScalaSupertypeLookupPath>,
    pub signatures: Vec<String>,
    pub is_trait: bool,
}

pub trait ScalaSource:
    CodeUnitIndex + ImportAnalysisProvider + TypeAliasProvider + TypeHierarchyProvider
{
    fn canonical_source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<crate::scala::source_facts::ScalaFileSourceFacts>>;

    /// What every retained surface proves about the bare type name `name` as
    /// written in `file`. See this module's note on why this is not a moved
    /// body: Scala's ladder needs the jar index, the resolved-import set and
    /// the package projection, all of which are analyzer-resident.
    ///
    /// `model` is the dispatching analyzer's active dependency model, passed in
    /// because a language analyzer only knows its own generation. Every tier
    /// reads retained state; see [`crate::proof`] on why a diagnostic may not
    /// build the jar index.
    fn simple_type_proof(
        &self,
        file: &ProjectFile,
        name: &str,
        model: &dyn JvmActiveSemanticModel,
    ) -> ScalaNameProof;

    /// [`Self::simple_type_proof`] for a bare term: a value or `object` name
    /// rather than a type name.
    fn simple_term_proof(
        &self,
        file: &ProjectFile,
        name: &str,
        model: &dyn JvmActiveSemanticModel,
    ) -> ScalaNameProof;

    /// The owner the parser recorded for `code_unit`, without the fq-name
    /// segment-pop fallback [`CodeUnitIndex::parent_of`] layers on top.
    fn structural_parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit>;

    /// The `export` clauses `owner` declares.
    fn export_infos_for_owner(&self, owner: &CodeUnit) -> Vec<ScalaExportInfo>;

    /// `code_unit`'s own declaration facts, or `None` when its file state does
    /// not declare it or its raw supertypes and structured lookup paths
    /// disagree in length.
    fn forward_owner_facts(&self, code_unit: &CodeUnit) -> Option<ScalaForwardOwnerFacts>;

    /// Whether `code_unit` is a `trait` rather than a `class`/`object`.
    fn is_scala_trait_declaration(&self, code_unit: &CodeUnit) -> bool;

    /// The workspace-wide definition index, in the two shapes the graph asks it
    /// for.
    ///
    /// Not a `&dyn` like [`ScalaDefinitionIndex`] below: the analyzer's handle
    /// is built per call and merges every language's shards, so it can never be
    /// lent out for this crate to hold. Same reason `CppWorkspaceSource` names
    /// its two lookups one at a time.
    fn definitions_by_normalized_fqn(&self, normalized: &str) -> Vec<CodeUnit>;

    /// Types declared in `package` whose simple type name is `simple`. See
    /// [`Self::definitions_by_normalized_fqn`].
    fn types_in_package(&self, package: &str, simple: &str) -> Vec<CodeUnit>;

    /// The analyzer-cached [`ProjectTypes`], built once per analyzer generation.
    ///
    /// The `OnceLock` that caches it stays on the analyzer, because
    /// `IAnalyzer::update`/`update_all` rebuild the analyzer wholesale and the
    /// cell has to be reset with it.
    fn project_types(&self) -> Arc<ProjectTypes>;

    /// Count a targeted query parse against the analyzer's counter.
    ///
    /// Called from production code in [`crate::scala::graph::inverted`], which
    /// is why it is on the trait at all; the counter itself stays on the
    /// analyzer. The default is a no-op because the two gates are not the same
    /// gate: Cargo turns this crate's `test-support` on for the whole build
    /// graph whenever `brokk-bifrost-analysis`'s dev-dependencies are in play,
    /// while the analyzer-side counter is read through `AnalyzerTestHooks` on
    /// *that* crate.
    #[cfg(any(test, feature = "test-support"))]
    fn record_query_parse(&self) {}

    /// Count a targeted query walk. See [`Self::record_query_parse`].
    #[cfg(any(test, feature = "test-support"))]
    fn record_query_walk(&self) {}
}

/// The *dispatching* analyzer's view a targeted find-references scan needs.
///
/// Not [`ScalaSource`]: the query is issued against whatever analyzer the
/// caller holds, which in a mixed workspace is a `MultiAnalyzer` whose
/// definition index merges every language's shards and whose enclosing-unit and
/// range answers cross language boundaries. A Scala class is equally nameable
/// from Java and Kotlin, so collapsing these three onto the Scala analyzer
/// would silently narrow the scan -- the trap the Python pass recorded.
///
/// Three free-standing methods rather than a `CodeUnitIndex` supertrait,
/// because `dyn IAnalyzer` cannot be unsized to another trait object and the
/// shim therefore has to wrap it; wrapping should cost three forwards, not
/// forty.
pub trait ScalaWorkspaceSource {
    fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit>;
    fn ranges(&self, code_unit: &CodeUnit) -> Vec<Range>;

    /// See [`ScalaSource::definitions_by_normalized_fqn`]; this one answers
    /// from the dispatching workspace.
    fn definitions_by_normalized_fqn(&self, normalized: &str) -> Vec<CodeUnit>;
}

/// The request-local relational definition surface [`ProjectTypes`] reads.
pub trait ScalaDefinitionIndex: Send + Sync {
    fn by_fqn(&self, fqn: &str) -> Vec<CodeUnit>;
    fn by_normalized_fqn(&self, normalized: &str) -> Vec<CodeUnit>;
    fn types_in_package(&self, package: &str, simple: &str) -> Vec<CodeUnit>;
    fn identifier(&self, ident: &str) -> Vec<CodeUnit>;
    fn fqn_direct_children(&self, fqn: &str) -> Vec<CodeUnit>;
    fn fqn_exists(&self, fqn: &str) -> bool;
    fn package_exists(&self, package: &str) -> bool;
    fn package_container_exists(&self, package: &str) -> bool;
    fn child_packages(&self, package: &str) -> Vec<String>;

    /// Direct children of one already-resolved structured owner named `name`.
    /// Callers that hold a `CodeUnit` must use this form so the lookup retains
    /// the declaration's authoritative segment kinds instead of rendering and
    /// reparsing them as an unresolved user path.
    fn members_for_structured_owner(&self, owner: &FqName, name: &str) -> Vec<CodeUnit>;

    /// Direct children of `owner_fqn` named `name`, falling back to the
    /// normalized spelling when the exact fq misses. Both spellings are the
    /// caller's because normalization is Scala's `$`-companion rule, which the
    /// index does not know.
    fn members_for_owner_name(
        &self,
        owner_fqn: &str,
        normalized_owner_fqn: &str,
        name: &str,
    ) -> Vec<CodeUnit>;

    /// Every simple type-name bucket in one exact package.
    fn package_types_in(&self, package: &str) -> Vec<(String, Vec<CodeUnit>)>;
}

/// The one question [`ProjectTypes`] asks the workspace usage-facts index.
pub trait ScalaCallableFactsIndex: Send + Sync {
    fn facts_for_declaration(&self, declaration: &CodeUnit) -> Vec<RelationalCallableFact>;
}

/// The thirteen per-file declaration facts the Scala graph reads out of the
/// analyzer's persisted file state, decoded shim-side.
///
/// The analyzer's `FileState` carries twenty-five, and most of the rest are
/// other languages' columns or store bookkeeping. Handing the decoded record
/// across rather than the state itself is what keeps `tree_sitter_analyzer` out
/// of this crate.
#[derive(Debug, Clone)]
pub struct ScalaFileFacts {
    pub source: String,
    pub package_name: String,
    pub declarations: HashSet<CodeUnit>,
    pub definition_lookup_units: HashSet<CodeUnit>,
    pub imports: Vec<ImportInfo>,
    pub scala_exports: HashMap<CodeUnit, Vec<ScalaExportInfo>>,
    pub supertype_lookup_paths: HashMap<CodeUnit, Vec<String>>,
    pub signatures: HashMap<CodeUnit, Vec<String>>,
    pub signature_metadata: HashMap<CodeUnit, Vec<SignatureMetadata>>,
    pub ranges: HashMap<CodeUnit, Vec<Range>>,
    pub children: HashMap<CodeUnit, Vec<CodeUnit>>,
    pub scala_traits: HashSet<CodeUnit>,
    pub type_aliases: HashSet<CodeUnit>,
    #[doc(hidden)]
    pub retention_charge: brokk_bifrost_core::retention_budget::LazyRetentionCharge,
}

impl brokk_bifrost_core::retention_budget::SelfCharged for ScalaFileFacts {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        self.retention_charge.allocation_charge()
    }
}

impl ScalaFileFacts {
    pub fn estimated_retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::analyzer::model::ScalaExportSelector;
        use brokk_bifrost_core::retention_budget::RetainedBytes;

        let map_table = |cap: usize, entry_size: usize| {
            if cap == 0 {
                0
            } else {
                allocation_size(cap.saturating_mul(entry_size.saturating_add(1)))
            }
        };
        let export_extra = |export: &ScalaExportInfo| {
            export
                .owner_path
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<Vec<String>>())
                .saturating_add(allocation_size(
                    export
                        .selectors
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ScalaExportSelector>()),
                ))
                .saturating_add(
                    export
                        .selectors
                        .iter()
                        .map(|selector| match selector {
                            ScalaExportSelector::Wildcard | ScalaExportSelector::GivenWildcard => 0,
                            ScalaExportSelector::Named {
                                source_name,
                                visible_name,
                            } => allocation_size(source_name.capacity()).saturating_add(
                                visible_name
                                    .as_ref()
                                    .map_or(0, |name| allocation_size(name.capacity())),
                            ),
                        })
                        .fold(0usize, usize::saturating_add),
                )
        };
        let exports_bytes = map_table(
            self.scala_exports.capacity(),
            std::mem::size_of::<(CodeUnit, Vec<ScalaExportInfo>)>(),
        )
        .saturating_add(
            self.scala_exports
                .iter()
                .map(|(unit, exports)| {
                    unit.retained_bytes()
                        .saturating_sub(std::mem::size_of::<CodeUnit>())
                        .saturating_add(allocation_size(
                            exports
                                .capacity()
                                .saturating_mul(std::mem::size_of::<ScalaExportInfo>()),
                        ))
                        .saturating_add(
                            exports
                                .iter()
                                .map(export_extra)
                                .fold(0usize, usize::saturating_add),
                        )
                })
                .fold(0usize, usize::saturating_add),
        );
        let ranges_bytes = map_table(
            self.ranges.capacity(),
            std::mem::size_of::<(CodeUnit, Vec<Range>)>(),
        )
        .saturating_add(
            self.ranges
                .iter()
                .map(|(unit, ranges)| {
                    unit.retained_bytes()
                        .saturating_sub(std::mem::size_of::<CodeUnit>())
                        .saturating_add(allocation_size(
                            ranges
                                .capacity()
                                .saturating_mul(std::mem::size_of::<Range>()),
                        ))
                })
                .fold(0usize, usize::saturating_add),
        );

        allocation_size(std::mem::size_of::<Self>() + 2 * std::mem::size_of::<usize>())
            .saturating_add(allocation_size(self.source.capacity()))
            .saturating_add(allocation_size(self.package_name.capacity()))
            .saturating_add(
                self.declarations
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashSet<CodeUnit>>()),
            )
            .saturating_add(
                self.definition_lookup_units
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashSet<CodeUnit>>()),
            )
            .saturating_add(
                self.imports
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<Vec<ImportInfo>>()),
            )
            .saturating_add(exports_bytes)
            .saturating_add(
                self.supertype_lookup_paths
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashMap<CodeUnit, Vec<String>>>()),
            )
            .saturating_add(
                self.signatures
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashMap<CodeUnit, Vec<String>>>()),
            )
            .saturating_add(
                self.signature_metadata
                    .retained_bytes()
                    .saturating_sub(
                        std::mem::size_of::<HashMap<CodeUnit, Vec<SignatureMetadata>>>(),
                    ),
            )
            .saturating_add(ranges_bytes)
            .saturating_add(
                self.children
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashMap<CodeUnit, Vec<CodeUnit>>>()),
            )
            .saturating_add(
                self.scala_traits
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashSet<CodeUnit>>()),
            )
            .saturating_add(
                self.type_aliases
                    .retained_bytes()
                    .saturating_sub(std::mem::size_of::<HashSet<CodeUnit>>()),
            )
    }

    pub fn charge_to_budget(
        &self,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> bool {
        self.retention_charge.ensure_charged(budget.owner_id(), || {
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
                budget,
                self.estimated_retained_bytes(),
            )
        })
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for ScalaFileFacts {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes()
    }
}

/// One file's [`ScalaFileFacts`], either borrowed from a whole-workspace read
/// or rehydrated on demand. The borrowed arm keeps the eager whole-workspace
/// consumer (the inverted edge build) allocation-free; the owned arm is what a
/// targeted query pays per file it actually touches (#3142).
pub enum ScalaFileFactsRef<'a> {
    Borrowed(&'a ScalaFileFacts),
    Owned(Arc<ScalaFileFacts>),
}

impl std::ops::Deref for ScalaFileFactsRef<'_> {
    type Target = ScalaFileFacts;

    fn deref(&self) -> &ScalaFileFacts {
        match self {
            Self::Borrowed(facts) => facts,
            Self::Owned(facts) => facts,
        }
    }
}

/// The per-file facts source behind a targeted usage query's
/// [`crate::scala::graph::inverted::ProjectTypes`].
///
/// The query's workspace-wide sweep derives the type-namespace structures it
/// needs and drops the rest, so the facts a later lookup reads are rehydrated
/// one file at a time through the analyzer's ordinary store path. The
/// implementation owns the caching policy; a file's facts are immutable for
/// the query's generation, so one hydration per file per query is the
/// contract, exactly as the eager read hydrated once.
pub trait ScalaFileFactsProvider: Send + Sync {
    /// The persisted facts for `file`, or `None` when the analyzer holds no
    /// state for it -- the same answer the eager whole-workspace map gives by
    /// omission, so callers must not fall back to another source on `None`.
    fn file_facts(&self, file: &ProjectFile) -> Option<Arc<ScalaFileFacts>>;

    /// Warm the cells for `files` ahead of the parallel scan, batching what
    /// would otherwise be one hydration per file per first touch.
    fn prefetch_file_facts(&self, files: &[ProjectFile]);
}
