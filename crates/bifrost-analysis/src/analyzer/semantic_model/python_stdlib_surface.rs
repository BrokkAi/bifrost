//! Whether an active snapshot publishes the whole Python standard library.
//!
//! A consumer that proves a member absent (a policy gate, RQL's Python
//! absent-member relation) needs the declarations of the resolved CPython
//! toolchain, not just some declarations of the language. A reviewed pack that
//! models a handful of members, even one that calls itself `Complete`, answers
//! only for those members. This assessment therefore asks which active pack is
//! the whole-library provider for the toolchain subject the workspace
//! resolved, and says why every other active Python declaration pack is not.

use crate::analyzer::semantic_model::model::PYTHON_STUB_PRODUCER_NAME;
use crate::analyzer::semantic_model::{
    ActiveSemanticModelSnapshot, ArtifactExtractionKind, Completeness, PayloadKind,
};
use std::collections::BTreeMap;

const PYTHON_TOOLCHAIN: &str = "cpython";

/// One active Python declaration pack that does not provide the whole
/// standard library, and every reason it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonStdlibDisqualifiedPack {
    pub pack_id: String,
    pub causes: Vec<String>,
}

/// The assessment of one snapshot: the packs that provide the whole
/// standard-library declaration surface for the resolved toolchain subject,
/// and the active Python declaration packs that do not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonStdlibDeclarationSurface {
    /// Pack ids, sorted. Any one of them suffices.
    pub qualifying_packs: Vec<String>,
    /// Sorted by pack id. A pack that does not qualify neither proves nor
    /// vetoes the surface: it contributes facts and no coverage claim.
    pub disqualified_packs: Vec<PythonStdlibDisqualifiedPack>,
}

impl PythonStdlibDeclarationSurface {
    pub fn is_qualified(&self) -> bool {
        !self.qualifying_packs.is_empty()
    }

    /// Why the surface is not qualified, deterministic and free of host paths.
    /// `subject` names the resolved standard-library dependency when the
    /// caller holds the activation transaction that resolved it.
    pub fn unavailable_reason(&self, subject: Option<&str>) -> String {
        let surface = subject.map_or_else(
            || "the Python standard library".to_owned(),
            |subject| format!("the Python standard library subject {subject}"),
        );
        if self.disqualified_packs.is_empty() {
            return format!(
                "no active semantic pack publishes Python declaration facts, so there is no \
                 declaration surface for {surface}"
            );
        }
        let packs = self
            .disqualified_packs
            .iter()
            .map(|pack| format!("{} ({})", pack.pack_id, pack.causes.join("; ")))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "only packs that do not qualify as a whole-library declaration surface for \
             {surface} are active: {packs}"
        )
    }
}

impl ActiveSemanticModelSnapshot {
    /// Whether some active pack provides the whole Python standard library
    /// (see [`Self::python_stdlib_declaration_surface`]). The verdict is a
    /// `bool` memoized on the snapshot, so asking per procedure is free and
    /// the memo holds no strings outside the snapshot's retention charge.
    pub fn python_stdlib_declaration_surface_qualifies(&self) -> bool {
        *self
            .python_stdlib_qualified
            .get_or_init(|| self.python_stdlib_declaration_surface().is_qualified())
    }

    /// Assess which active pack publishes the whole Python standard library
    /// for the toolchain subject this snapshot was activated against.
    ///
    /// A pack qualifies when all of the following hold, whatever its id or name:
    ///
    /// - its manifest claims `Complete`, was extracted from Python stubs
    ///   (`PythonStub` extraction) by the Python stub producer, and its
    ///   activation selectors name only a CPython toolchain (no package,
    ///   module, artifact, target or configuration);
    /// - every shard still carries that extraction as its effective
    ///   `extraction()`: activation withdraws a coordinate-selected
    ///   extraction's authority when an exact artifact extraction matches all
    ///   of the shard's evidence rows, and a shard without authority is
    ///   curated facts, not the stub-produced whole library;
    /// - it activated exactly, against evidence naming an exact CPython
    ///   version and no package or module, and dependency preparation did not
    ///   fail for that subject;
    /// - every one of its declaration shards is active.
    ///
    /// An engine-generated pack from a configured interpreter's
    /// standard-library root (`PythonSource` extraction by the Python
    /// dependency adapter) never qualifies, whatever its production digest. A
    /// CPython installation's source root has no declarations for built-in
    /// and extension modules (`builtins`, `sys`, `_io`), and a digest proves
    /// which files were processed, not that they cover the library. A
    /// workspace with a configured environment gets the surface from the
    /// stub-produced release pack, which its exact CPython evidence selects.
    ///
    /// Trust model. The wire format carries no typed claim that a stub pack
    /// covers the whole standard library, so this does not prove the stub set
    /// is exhaustive. It relies on (a) the first-party release convention that
    /// a toolchain-only, stub-produced pack carries the full typeshed standard
    /// library, and (b) a third-party pack activating only through an explicit
    /// workspace review or install, which is the user's trust decision. A
    /// third party can build such a pack with the same producer, so structure
    /// alone does not stop a subset pack from qualifying. #15805 tracks the
    /// real fix, a typed whole-dependency coverage claim in the manifest that
    /// old manifests fail closed on; #14313 tracks first-party provenance for
    /// acquired releases, which can then be required here.
    ///
    /// This computes the whole assessment, with the reason behind every
    /// disqualified pack. A caller that only needs the verdict asks
    /// [`Self::python_stdlib_declaration_surface_qualifies`]; this one is for
    /// rendering a refusal.
    pub fn python_stdlib_declaration_surface(&self) -> PythonStdlibDeclarationSurface {
        let active = self.active_models();
        let mut packs = BTreeMap::<&str, Vec<&_>>::new();
        for shard in &active.shards {
            if shard.manifest.language == "python"
                && shard.descriptor.payload_kind == PayloadKind::DeclarationFacts
            {
                packs
                    .entry(shard.manifest.content_sha256.as_str())
                    .or_default()
                    .push(shard);
            }
        }
        let mut qualifying_packs = Vec::new();
        let mut disqualified_packs = Vec::new();
        for shards in packs.values() {
            let manifest = &shards[0].manifest;
            let mut causes = Vec::new();
            if shards[0].completeness() != Completeness::Complete {
                causes.push(format!("claims a {:?} surface", shards[0].completeness()));
            }
            let stub_extraction = manifest.producer.name == PYTHON_STUB_PRODUCER_NAME
                && manifest.extraction.as_ref().is_some_and(|extraction| {
                    extraction.kind == ArtifactExtractionKind::PythonStub
                });
            // Activation withdraws a coordinate-selected extraction's
            // authority from a shard when an exact artifact extraction matches
            // every evidence row it matched: the facts stay active as curated
            // facts, and the shard's effective `extraction()` is `None`. A
            // shard without extraction authority is not the stub-produced
            // whole library.
            let withdrawn = stub_extraction
                && shards.iter().any(|shard| {
                    !shard.extraction().is_some_and(|extraction| {
                        extraction.kind == ArtifactExtractionKind::PythonStub
                    })
                });
            if withdrawn {
                let mut exact = active
                    .shards
                    .iter()
                    .filter(|shard| shard.manifest.language == "python")
                    .filter(|shard| {
                        shard.extraction().is_some_and(|extraction| {
                            extraction.kind != ArtifactExtractionKind::PythonStub
                        })
                    })
                    .map(|shard| shard.manifest.pack_id.as_str())
                    .collect::<Vec<_>>();
                exact.sort();
                exact.dedup();
                causes.push(format!(
                    "stub extraction authority withdrawn by an exact artifact extraction \
                     (active exact extractions: {exact:?})"
                ));
            } else if !stub_extraction {
                causes.push(
                    if manifest.producer.name == PYTHON_STUB_PRODUCER_NAME
                        && manifest.extraction.as_ref().is_some_and(|extraction| {
                            extraction.kind == ArtifactExtractionKind::PythonSource
                        })
                    {
                        "generated from a configured environment's source root, which has no \
                         declarations for built-in and extension modules"
                    } else {
                        "not extracted from Python stubs by the stub producer"
                    }
                    .to_owned(),
                );
            }
            let toolchain_only_selectors = shards.iter().all(|shard| {
                !shard.selectors.is_empty()
                    && shard.selectors.iter().all(|selector| {
                        selector
                            .toolchain
                            .as_ref()
                            .is_some_and(|toolchain| toolchain.name == PYTHON_TOOLCHAIN)
                            && selector.package.is_none()
                            && selector.module.is_none()
                            && selector.artifact_sha256.is_none()
                            && selector.production_input_digest.is_none()
                            && selector.targets.is_empty()
                            && selector.configurations.is_empty()
                    })
            });
            if !toolchain_only_selectors {
                causes.push("not selected by toolchain coordinates alone".to_owned());
            }
            // One exact CPython subject must serve every declaration shard:
            // a pack whose shards matched different versions covers no single
            // standard library. A shard retains every evidence row its
            // selector matched, so a package-bearing row (a distribution or a
            // lockfile dependency under the same toolchain) does not hide the
            // package-free toolchain row that is the standard-library subject.
            let subjects_per_shard = shards
                .iter()
                .map(|shard| {
                    if shard.approximate() {
                        return Vec::new();
                    }
                    let mut subjects = shard
                        .matching_evidence
                        .iter()
                        .filter(|evidence| evidence.package.is_none() && evidence.module.is_none())
                        .filter_map(|evidence| evidence.toolchain.as_ref())
                        .filter(|toolchain| {
                            toolchain.name == PYTHON_TOOLCHAIN && toolchain.version.is_some()
                        })
                        .map(|toolchain| (toolchain.name.as_str(), toolchain.version.as_ref()))
                        .collect::<Vec<_>>();
                    subjects.sort();
                    subjects.dedup();
                    subjects
                })
                .collect::<Vec<_>>();
            if subjects_per_shard.iter().any(Vec::is_empty) {
                causes.push("not applied to an exact CPython toolchain subject".to_owned());
            } else {
                let common = subjects_per_shard[0]
                    .iter()
                    .filter(|subject| subjects_per_shard.iter().all(|set| set.contains(subject)))
                    .copied()
                    .collect::<Vec<_>>();
                if common.is_empty() {
                    let mut all = subjects_per_shard.concat();
                    all.sort();
                    all.dedup();
                    let subjects = all
                        .iter()
                        .map(|(name, version)| {
                            version.map_or_else(|| (*name).to_owned(), |v| format!("{name} {v}"))
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    causes.push(format!(
                        "declaration shards matched different CPython subjects ({subjects})"
                    ));
                } else {
                    // Qualifies through any common subject whose preparation
                    // did not fail.
                    let failures = common
                        .iter()
                        .map(|subject| {
                            active.preparation_failures().iter().find(|failure| {
                                let evidence = &failure.dependency.evidence;
                                evidence.language == "python"
                                    && evidence.package.is_none()
                                    && evidence.module.is_none()
                                    && evidence.toolchain.as_ref().is_some_and(|toolchain| {
                                        (toolchain.name.as_str(), toolchain.version.as_ref())
                                            == *subject
                                    })
                            })
                        })
                        .collect::<Vec<_>>();
                    if failures.iter().all(Option::is_some)
                        && let Some(Some(failure)) = failures.first()
                    {
                        causes.push(format!(
                            "preparation of its subject {} failed ({:?})",
                            failure.dependency.id, failure.cause
                        ));
                    }
                }
            }
            let declaration_shards = manifest
                .shards
                .iter()
                .filter(|descriptor| descriptor.payload_kind == PayloadKind::DeclarationFacts)
                .count();
            if shards.len() != declaration_shards {
                causes.push("not all of its declaration shards are active".to_owned());
            }
            if causes.is_empty() {
                qualifying_packs.push(manifest.pack_id.clone());
            } else {
                disqualified_packs.push(PythonStdlibDisqualifiedPack {
                    pack_id: manifest.pack_id.clone(),
                    causes,
                });
            }
        }
        qualifying_packs.sort();
        qualifying_packs.dedup();
        disqualified_packs.sort_by(|left, right| left.pack_id.cmp(&right.pack_id));
        PythonStdlibDeclarationSurface {
            qualifying_packs,
            disqualified_packs,
        }
    }
}
