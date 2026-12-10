//! Conservative lookup for authored macro-effect claims.
//!
//! Cargo source identity and lock checksums are not yet retained by the
//! selected graph. A candidate therefore cannot be admitted by this reader.

use super::{
    ActiveSemanticModelSnapshot, CargoPackageId, ResolvedActiveSemanticModels,
    RustSelectedCargoGraph, SCHEMA_FEATURE_MACRO_EFFECTS,
};

/// `Unavailable` is not a negative result and must not be cached as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroEffectLookup {
    /// No matching path in the decoded active view for a proven package ID.
    /// This is not an installation or review-status verdict.
    Missing,
    /// Source identity or a potentially relevant active shard is unavailable.
    Unavailable,
}

impl ActiveSemanticModelSnapshot {
    /// Find a claim for the exact defining package and exported macro path.
    /// This returns `Unavailable` for a potential claim until typed Cargo
    /// source and lockfile checksum evidence is retained and verified.
    pub fn macro_effect_lookup(
        &self,
        package_id: &CargoPackageId,
        exported_path: &[String],
    ) -> MacroEffectLookup {
        lookup(
            self.active_models(),
            self.rust_cargo_graph(),
            package_id,
            exported_path,
        )
    }
}

pub(super) fn lookup(
    active: &ResolvedActiveSemanticModels,
    graph: Option<&RustSelectedCargoGraph>,
    package_id: &CargoPackageId,
    exported_path: &[String],
) -> MacroEffectLookup {
    let Some(graph) = graph else {
        return MacroEffectLookup::Unavailable;
    };
    let mut selected_package_proven = false;
    for shard in &active.shards {
        if shard.manifest.language != "rust"
            || shard.manifest.ecosystem != "cargo"
            || shard.manifest.schema_version < SCHEMA_FEATURE_MACRO_EFFECTS
        {
            continue;
        }
        let mut selected = false;
        for evidence in &shard.matching_evidence {
            let Some(package) = graph.package_for_evidence(evidence) else {
                return MacroEffectLookup::Unavailable;
            };
            selected |= &package.package_id == package_id;
        }
        if shard.matching_evidence.is_empty() {
            return MacroEffectLookup::Unavailable;
        }
        if !selected {
            continue;
        }
        selected_package_proven = true;
        let Some(decoded) = &shard.decoded else {
            return MacroEffectLookup::Unavailable;
        };
        if decoded.macro_effects().is_some_and(|claims| {
            claims
                .iter()
                .any(|claim| claim.exported_path == exported_path)
        }) {
            return MacroEffectLookup::Unavailable;
        }
    }
    if selected_package_proven {
        MacroEffectLookup::Missing
    } else {
        MacroEffectLookup::Unavailable
    }
}
