//! Selected Go external-package authority: the prepared-context key and the
//! witnesses that record which import binder authorized a pack type owner.

use super::{BindingNodeId, SeedReadAuthority, SelectedResolutionMountOrdinal, SemanticId};

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum GoExternalPackageProvenance {
    GoTool {
        provider_kind: String,
        module_path: Option<String>,
        module_version: Option<String>,
    },
    SemanticModel {
        symbol_id: String,
        pack_id: String,
        pack_digest: String,
        record_id: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct GoSelectedExternalImport {
    #[doc(hidden)]
    pub source_spelling: String,
    #[doc(hidden)]
    pub import_path: String,
    #[doc(hidden)]
    pub package_name: String,
    #[doc(hidden)]
    pub provenance: GoExternalPackageProvenance,
}

/// Completeness of an immutable prepared context; never persisted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum GoPreparationStage {
    ImportBase,
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum GoPreparedContextKind {
    File,
}

/// A selected Go compilation world within one published context.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GoBuildWorld {
    Production,
    Test { tested_ordinary_package_id: i64 },
}

/// Availability of one declaration's package in the active Go world.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GoDeclaringPackage {
    /// This source does not implement world-aware package selection.
    Unsupported,
    /// The selected world cannot prove a unique package for this declaration.
    Indeterminate,
    /// A test-world authority is missing or incomplete.
    UnattestedTestWorld,
    /// The declaration is not part of this complete world.
    Excluded,
    /// Exact package instance in the selected world.
    Selected(i64),
}

/// One selected source's exact placement in a build world.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct GoWorldPlacement {
    pub world: GoBuildWorld,
    pub context_id: i64,
    pub package_id: i64,
    pub mount: SelectedResolutionMountOrdinal,
    pub file_version_id: Option<i64>,
    pub source_role: String,
}

/// Exact preparation authority. Scope and staged content can change while an
/// operation prepares more than one file; published context paths are not
/// staged source content and do not change this identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GoPreparedContextKey {
    pub kind: GoPreparedContextKind,
    pub stage: GoPreparationStage,
    pub context_id: i64,
    pub world: Option<GoBuildWorld>,
    pub caller_package_id: Option<i64>,
    pub caller_mount: SelectedResolutionMountOrdinal,
    pub caller_path: String,
    pub source_role: String,
    pub scope: [u8; 32],
    pub stage_epoch: (u64, u64),
}

impl GoPreparedContextKey {
    /// Heap bytes owned by this key, for request-local census accounting.
    pub fn heap_bytes(&self) -> usize {
        self.caller_path.capacity() + self.source_role.capacity()
    }
}

/// The demand that authorized one Go terminal's provider rows. A root frame
/// with a selected source context reads that prepared context; every other
/// root reads the operation's own caller demand. `GoRules::terminal_demand`
/// is the only selector, so provider rows and closure policy agree on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoTerminalDemand {
    Prepared(GoPreparedContextKey),
    Caller {
        context_id: i64,
        caller: SelectedResolutionMountOrdinal,
        preparation: Option<GoPreparedContextKey>,
    },
}

/// The current authority of one Go terminal's import binder: the selected
/// demand, the binder's modeled import in that demand, the active model set,
/// and the read authority. A recorded owner selection is usable only under an
/// equal authority that the consumer obtained itself; the witness never
/// supplies it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoTerminalAuthority {
    pub demand: GoTerminalDemand,
    pub binder_import: GoSelectedExternalImport,
    pub active_model_set_hash: String,
    pub seed_authority: super::SeedReadAuthority,
}

/// One selected Go type owner, recorded only when a Complete single-binder
/// import selected a unique pack declaration and its typed slot projection was
/// read exhaustively. Its validity is `authority`, kept apart from the owner's
/// semantic identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoExternalTypeWitness {
    pub source_node: BindingNodeId,
    pub owner_semantic: SemanticId,
    pub owner_provider:
        brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelProvider,
    pub qualified_name: String,
    pub kind:
        brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::SemanticModelSymbolKind,
    pub authority: GoTerminalAuthority,
}

impl GoSelectedExternalImport {
    #[doc(hidden)]
    pub fn has_authoritative_provenance(&self) -> bool {
        match &self.provenance {
            GoExternalPackageProvenance::GoTool { provider_kind, .. } => {
                matches!(provider_kind.as_str(), "standard" | "module")
            }
            GoExternalPackageProvenance::SemanticModel {
                symbol_id,
                pack_id,
                pack_digest,
                record_id,
            } => {
                !symbol_id.is_empty()
                    && !pack_id.is_empty()
                    && !pack_digest.is_empty()
                    && !record_id.is_empty()
            }
        }
    }
}
