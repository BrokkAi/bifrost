use crate::analyzer::semantic_model::artifact::ArtifactEncoding;

use crate::analyzer::semantic_model::artifact::ArtifactError;

use crate::analyzer::semantic_model::artifact::CompiledPackManifest;

use crate::analyzer::semantic_model::artifact::CompiledPayload;

use crate::analyzer::semantic_model::artifact::CompiledProcedureSummary;

use crate::analyzer::semantic_model::artifact::CompiledProcedureTarget;

use crate::analyzer::semantic_model::artifact::CompiledSemanticModelPack;

use crate::analyzer::semantic_model::artifact::CompiledShard;

use crate::analyzer::semantic_model::artifact::CompiledShardArtifact;

use crate::analyzer::semantic_model::artifact::CompiledShardDescriptor;

use crate::analyzer::semantic_model::artifact::DecodeLimits;

use crate::analyzer::semantic_model::artifact::SourceInputFile;

use crate::analyzer::semantic_model::artifact::SourceSetInputs;

use crate::analyzer::semantic_model::artifact::canonical_json;

use crate::analyzer::semantic_model::artifact::content_digest;

use crate::analyzer::semantic_model::artifact::manifest_content_digest;

use crate::analyzer::semantic_model::artifact::manifest_semantic_digest;

use crate::analyzer::semantic_model::artifact::routing_keys;

use crate::analyzer::semantic_model::artifact::semantic_digest;

use crate::analyzer::semantic_model::artifact::shard_inventory;

use crate::analyzer::semantic_model::model::*;

use crate::analyzer::semantic_model::source::SourceFormat;

use crate::analyzer::semantic_model::source::parse_source;

use crate::analyzer::semantic_model::validate::Diagnostic;

use crate::analyzer::semantic_model::validate::ValidationLimits;

use crate::analyzer::semantic_model::validate::validate_pack;

use crate::analyzer::semantic_model::validate::validate_pack_internal;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionPolicy {
    Automatic,
    AlwaysRaw,
    AlwaysDeflate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilerOptions {
    pub max_source_bytes: usize,
    pub max_manifest_bytes: usize,
    pub max_stored_shard_bytes: usize,
    pub max_raw_shard_bytes: usize,
    pub max_total_raw_bytes: u64,
    pub max_shards: usize,
    pub max_records_per_shard: usize,
    pub max_records_per_pack: usize,
    pub max_text_bytes: usize,
    pub max_depth: usize,
    pub compression: CompressionPolicy,
}

impl Default for CompilerOptions {
    fn default() -> Self {
        let decode_limits = DecodeLimits::default();
        Self {
            max_source_bytes: 64 * 1024 * 1024,
            max_manifest_bytes: decode_limits.max_manifest_bytes,
            max_stored_shard_bytes: decode_limits.max_stored_shard_bytes,
            max_raw_shard_bytes: decode_limits.max_raw_shard_bytes,
            max_total_raw_bytes: decode_limits.max_total_raw_bytes,
            max_shards: decode_limits.max_shards,
            max_records_per_shard: decode_limits.max_records_per_shard,
            max_records_per_pack: decode_limits.max_total_records as usize,
            max_text_bytes: decode_limits.max_text_bytes,
            max_depth: decode_limits.max_depth,
            compression: CompressionPolicy::Automatic,
        }
    }
}

pub fn compile_source(
    format: SourceFormat,
    bytes: &[u8],
    options: &CompilerOptions,
) -> Result<CompiledSemanticModelPack, Vec<Diagnostic>> {
    if bytes.len() > options.max_source_bytes {
        return Err(vec![Diagnostic::error(
            "limit.source_bytes",
            "$",
            format!("source exceeds {} bytes", options.max_source_bytes),
        )]);
    }
    let pack = parse_source(format, bytes)?;
    compile_pack(&pack, options)
}

fn validation_limits(options: &CompilerOptions) -> ValidationLimits {
    ValidationLimits {
        max_shards: options.max_shards,
        max_records_per_shard: options.max_records_per_shard,
        max_records_per_pack: options.max_records_per_pack,
        max_text_bytes: options.max_text_bytes,
        max_depth: options.max_depth,
    }
}

/// The lowest schema version that expresses `pack`: the highest per-field
/// version gate its content meets, and never below the version-independent
/// floor. A producer writes this instead of the current version so a release
/// requires only the reader versions its content needs (#6251). Returns the
/// pack's validation diagnostics when it is invalid at its declared version.
pub fn lowest_schema_version(
    pack: &AuthoredSemanticModelPack,
    options: &CompilerOptions,
) -> Result<u32, Vec<Diagnostic>> {
    // Versions below the floor carry an engine range whose meaning a lower
    // number would change; producers never write them.
    assert!(
        pack.schema_version >= VERSION_INDEPENDENT_COMPATIBILITY_SCHEMA_VERSION,
        "lowest_schema_version is for version-independent packs, found schema {}",
        pack.schema_version
    );
    let (diagnostics, required, _, _) =
        validate_pack_internal(pack, validation_limits(options), true);
    if diagnostics.is_empty() {
        Ok(required)
    } else {
        Err(diagnostics)
    }
}

pub fn compile_pack(
    pack: &AuthoredSemanticModelPack,
    options: &CompilerOptions,
) -> Result<CompiledSemanticModelPack, Vec<Diagnostic>> {
    let selector_errors = crate::analyzer::semantic_model::validate::check_authored_selectors(pack);
    compile_structural_pack(pack, options, selector_errors)
}

pub fn compile_generated_pack(
    pack: &AuthoredSemanticModelPack,
    options: &CompilerOptions,
) -> Result<CompiledSemanticModelPack, Vec<Diagnostic>> {
    let selector_errors =
        crate::analyzer::semantic_model::validate::check_generated_selectors(pack);
    compile_structural_pack(pack, options, selector_errors)
}

fn compile_structural_pack(
    pack: &AuthoredSemanticModelPack,
    options: &CompilerOptions,
    selector_errors: Vec<Diagnostic>,
) -> Result<CompiledSemanticModelPack, Vec<Diagnostic>> {
    // Selector provenance is reported beside the structural diagnostics: a
    // pack with both defects shows both.
    let mut diagnostics = validate_pack(pack, validation_limits(options));
    diagnostics.extend(selector_errors);
    if !diagnostics.is_empty() {
        return Err(diagnostics);
    }

    let normalized = normalize(pack.clone());
    let mut artifacts = Vec::with_capacity(normalized.shards.len());
    let mut total_raw = 0u64;
    for shard in &normalized.shards {
        let compiled = compiled_shard(&normalized, shard).map_err(artifact_diagnostic)?;
        let raw = canonical_json(&compiled).map_err(artifact_diagnostic)?;
        if raw.len() > options.max_raw_shard_bytes {
            return Err(vec![Diagnostic::error(
                "limit.raw_shard_bytes",
                format!("$.shards[{}]", shard.id),
                format!(
                    "compiled shard exceeds {} bytes",
                    options.max_raw_shard_bytes
                ),
            )]);
        }
        total_raw = total_raw.saturating_add(raw.len() as u64);
        if total_raw > options.max_total_raw_bytes {
            return Err(vec![Diagnostic::error(
                "limit.total_raw_bytes",
                "$.shards",
                format!(
                    "compiled pack exceeds {} raw bytes",
                    options.max_total_raw_bytes
                ),
            )]);
        }
        let (encoding, bytes) =
            encode_shard(&raw, options.compression).map_err(artifact_diagnostic)?;
        if bytes.len() > options.max_stored_shard_bytes {
            return Err(vec![Diagnostic::error(
                "limit.stored_shard_bytes",
                format!("$.shards[{}]", shard.id),
                format!(
                    "stored shard exceeds {} bytes",
                    options.max_stored_shard_bytes
                ),
            )]);
        }
        let (defined_ids, referenced_ids) = shard_inventory(&compiled);
        let descriptor = CompiledShardDescriptor {
            shard_id: compiled.shard_id.clone(),
            payload_kind: compiled.payload_kind(),
            routing_keys: routing_keys(&compiled.activation, &compiled.payload),
            encoding,
            raw_size: raw.len() as u64,
            stored_size: bytes.len() as u64,
            record_count: compiled.record_count() as u64,
            defined_ids,
            referenced_ids,
            semantic_sha256: semantic_digest(&compiled).map_err(artifact_diagnostic)?,
            content_sha256: content_digest(&raw),
            stored_sha256: content_digest(&bytes),
        };
        artifacts.push(CompiledShardArtifact { descriptor, bytes });
    }

    let mut manifest = CompiledPackManifest {
        extraction: normalized.extraction.clone(),
        schema_version: normalized.schema_version,
        pack_id: normalized.pack_id,
        version: normalized.version,
        producer: normalized.producer,
        language: normalized.language,
        ecosystem: normalized.ecosystem,
        compatibility: normalized.compatibility,
        provenance: normalized.provenance,
        license: normalized.license,
        completeness: normalized.completeness,
        safety: normalized.safety,
        cpp_portability: normalized.cpp_portability,
        python_correspondence: normalized.python_correspondence,
        rust_external_reexports: normalized.rust_external_reexports,
        rust_external_reexports_truncated: normalized.rust_external_reexports_truncated,
        rust_external_reexports_glob_incomplete: normalized.rust_external_reexports_glob_incomplete,
        carried_sources: normalized.carried_sources,
        source_inputs: None,
        semantic_sha256: String::new(),
        content_sha256: String::new(),
        shards: artifacts
            .iter()
            .map(|artifact| artifact.descriptor.clone())
            .collect(),
    };
    manifest.semantic_sha256 = manifest_semantic_digest(&manifest).map_err(artifact_diagnostic)?;
    manifest.content_sha256 = manifest_content_digest(&manifest).map_err(artifact_diagnostic)?;
    let manifest_bytes = encode_manifest(&manifest, options)?;
    Ok(CompiledSemanticModelPack {
        manifest,
        manifest_bytes,
        shards: artifacts,
    })
}

impl CompiledSemanticModelPack {
    /// Retain the exact acquired source snapshot in the manifest's content
    /// identity. Input-only edits do not change the pack's semantic digest.
    pub fn with_source_set_inputs(
        mut self,
        artifact: &crate::analyzer::semantic_model::ExactArtifact,
        options: &CompilerOptions,
    ) -> Result<Self, Vec<Diagnostic>> {
        assert!(
            !artifact.source_entries().is_empty(),
            "source input provenance requires a source set"
        );
        self.manifest.source_inputs = Some(SourceSetInputs {
            sha256: artifact.sha256().to_owned(),
            files: artifact
                .source_entries()
                .iter()
                .map(|entry| SourceInputFile {
                    path: entry.relative_path().to_owned(),
                    sha256: content_digest(entry.bytes()),
                    bytes: entry.bytes().len() as u64,
                })
                .collect(),
        });
        self.manifest.content_sha256 =
            manifest_content_digest(&self.manifest).map_err(artifact_diagnostic)?;
        self.manifest_bytes = encode_manifest(&self.manifest, options)?;
        Ok(self)
    }
}

fn encode_manifest(
    manifest: &CompiledPackManifest,
    options: &CompilerOptions,
) -> Result<Vec<u8>, Vec<Diagnostic>> {
    let manifest_bytes = canonical_json(manifest).map_err(artifact_diagnostic)?;
    if manifest_bytes.len() > options.max_manifest_bytes {
        return Err(vec![Diagnostic::error(
            "limit.manifest_bytes",
            "$",
            format!(
                "compiled manifest exceeds {} bytes",
                options.max_manifest_bytes
            ),
        )]);
    }
    Ok(manifest_bytes)
}

fn artifact_diagnostic(error: ArtifactError) -> Vec<Diagnostic> {
    vec![Diagnostic::error("artifact.encode", "$", error.to_string())]
}

fn deflate(bytes: &[u8]) -> Result<Vec<u8>, ArtifactError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(6));
    encoder
        .write_all(bytes)
        .map_err(ArtifactError::Decompression)?;
    encoder.finish().map_err(ArtifactError::Decompression)
}

fn compression_is_worthwhile(raw: usize, compressed: usize) -> bool {
    raw.saturating_sub(compressed) >= 1024
        && compressed.saturating_mul(100) <= raw.saturating_mul(95)
}

/// Canonically orders callable-values records and their unordered members.
/// Distinct facts and diagnostic alternatives are retained, even when their
/// semantic payloads compare equal.
pub fn normalize_callable_values_payload(payload: &mut CallableValuesPayload) {
    for fact in &mut payload.facts {
        fact.provenance.sort_unstable();
    }
    payload.facts.sort_by_cached_key(canonical_sort_key);

    for coverage in &mut payload.coverage {
        coverage.provenance.sort_unstable();
        coverage.limitations.sort_by_cached_key(canonical_sort_key);
    }
    payload.coverage.sort_by_cached_key(canonical_sort_key);
    payload
        .anonymous_callables
        .sort_by_cached_key(canonical_sort_key);
}

fn encode_shard(
    raw: &[u8],
    policy: CompressionPolicy,
) -> Result<(ArtifactEncoding, Vec<u8>), ArtifactError> {
    #[cfg(test)]
    ENCODE_WATCH.with(|watch| {
        if let Some((size, count)) = watch.get()
            && size == raw.len()
        {
            watch.set(Some((size, count + 1)));
        }
    });
    let compressed = deflate(raw)?;
    let use_compressed = match policy {
        CompressionPolicy::AlwaysRaw => false,
        CompressionPolicy::AlwaysDeflate => true,
        CompressionPolicy::Automatic => compression_is_worthwhile(raw.len(), compressed.len()),
    };
    Ok(if use_compressed {
        (ArtifactEncoding::Deflate, compressed)
    } else {
        (ArtifactEncoding::Raw, raw.to_vec())
    })
}

fn compiled_shard(
    pack: &AuthoredSemanticModelPack,
    shard: &AuthoredShard,
) -> Result<CompiledShard, ArtifactError> {
    Ok(CompiledShard {
        extraction: pack.extraction.clone(),
        schema_version: pack.schema_version,
        pack_id: pack.pack_id.clone(),
        pack_version: pack.version.clone(),
        producer: pack.producer.clone(),
        shard_id: shard.id.clone(),
        language: pack.language.clone(),
        ecosystem: pack.ecosystem.clone(),
        compatibility: pack.compatibility.clone(),
        activation: shard.activation.clone(),
        provenance: pack.provenance.clone(),
        license: pack.license.clone(),
        completeness: pack.completeness,
        safety: pack.safety.clone(),
        runtime_values: shard.runtime_values.clone().map(std::sync::Arc::new),
        runtime_contracts: shard.runtime_contracts.clone().map(std::sync::Arc::new),
        collection_flows: shard.collection_flows.clone().map(std::sync::Arc::new),
        deferred_yields: shard.deferred_yields.clone().map(std::sync::Arc::new),
        conditional_type_refinements: shard.conditional_type_refinements.clone(),
        callable_values: shard.callable_values.clone(),
        macro_effects: shard.macro_effects.clone(),
        cpp_portability: pack.cpp_portability.clone(),
        python_correspondence: pack.python_correspondence.clone(),
        payload: compile_payload(&pack.pack_id, &shard.payload)?,
    })
}

#[cfg(test)]
thread_local! { pub(crate) static PARTITION_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
thread_local! { static ENCODE_WATCH: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) }; }

/// Split generated declaration shards only after their final envelope is known.
/// Refuse to split shapes whose shard boundaries carry independent meaning.
/// Greedily pack independent of encoding using raw bytes against min(raw, stored)
/// and the record cap, then verify each chunk exactly once. A stored cap below
/// the raw cap can reject groups that compression would fit; AlwaysDeflate can
/// also expand incompressible chunks. Both fail closed with the original shard.
/// Optimal packing under a non-monotonic deflate threshold is out of scope.
pub(crate) fn partition_oversized_declaration_shards(
    pack: &mut AuthoredSemanticModelPack,
    options: &CompilerOptions,
) -> bool {
    use std::collections::{HashMap, HashSet};
    #[cfg(test)]
    PARTITION_CALLS.with(|calls| calls.set(calls.get() + 1));

    let normalized = normalize(pack.clone());
    let by_id: HashMap<_, _> = normalized
        .shards
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    let mut used: HashSet<String> = pack.shards.iter().map(|s| s.id.clone()).collect();
    if used.len() != pack.shards.len() {
        return false;
    }
    let mut changed = false;
    let mut shard_count = pack.shards.len();
    let mut result = Vec::with_capacity(shard_count);
    for original in std::mem::take(&mut pack.shards) {
        let Some(shard) = by_id.get(original.id.as_str()).copied() else {
            result.push(original);
            continue;
        };
        let AuthoredPayload::DeclarationFacts {
            assembly_identity,
            type_forwards,
            types,
            members,
            relations,
        } = &shard.payload
        else {
            result.push(original);
            continue;
        };
        if assembly_identity.is_some()
            || !type_forwards.is_empty()
            || !relations.is_empty()
            || shard.runtime_values.is_some()
            || shard.runtime_contracts.is_some()
            || shard.collection_flows.is_some()
            || shard.deferred_yields.is_some()
            || shard.conditional_type_refinements.is_some()
            || shard.callable_values.is_some()
            || shard.macro_effects.is_some()
        {
            result.push(original);
            continue;
        }
        if shard.payload.record_count() <= options.max_records_per_shard {
            let Ok(compiled) = compiled_shard(&normalized, shard) else {
                result.push(original);
                continue;
            };
            let Ok(raw) = canonical_json(&compiled) else {
                result.push(original);
                continue;
            };
            if raw.len() <= options.max_raw_shard_bytes {
                let Ok((_, stored)) = encode_shard(&raw, options.compression) else {
                    result.push(original);
                    continue;
                };
                if stored.len() <= options.max_stored_shard_bytes {
                    result.push(original);
                    continue;
                }
            }
        }
        let mut owners: HashMap<&str, Vec<&MemberFact>> = HashMap::new();
        let mut valid = true;
        for ty in types {
            if owners.insert(&ty.id, Vec::new()).is_some() {
                valid = false;
                break;
            }
        }
        for member in members {
            if let Some(group) = owners.get_mut(member.owner.as_str()) {
                group.push(member);
            } else {
                valid = false;
                break;
            }
        }
        if !valid || types.is_empty() {
            result.push(original);
            continue;
        }
        let mut empty = shard.clone();
        empty.id = format!("{}.0000", shard.id);
        empty.payload = AuthoredPayload::DeclarationFacts {
            assembly_identity: None,
            type_forwards: Vec::new(),
            types: Vec::new(),
            members: Vec::new(),
            relations: Vec::new(),
        };
        let Ok(empty_compiled) = compiled_shard(&normalized, &empty) else {
            result.push(original);
            continue;
        };
        let Ok(envelope) = canonical_json(&empty_compiled) else {
            result.push(original);
            continue;
        };
        let byte_budget = options
            .max_raw_shard_bytes
            .min(options.max_stored_shard_bytes);
        let mut groups = Vec::with_capacity(types.len());
        for ty in types {
            let members = owners.remove(ty.id.as_str()).expect("validated owner");
            let Ok(raw) = canonical_json(ty) else {
                valid = false;
                break;
            };
            let mut size = raw.len();
            for member in &members {
                let Ok(raw) = canonical_json(*member) else {
                    valid = false;
                    break;
                };
                size = size.saturating_add(raw.len());
            }
            if !valid {
                break;
            }
            groups.push((ty, members, size));
        }
        let mut chunks = Vec::new();
        let mut start = 0usize;
        while valid && start < groups.len() {
            let index = chunks.len();
            if index >= 10_000 || shard_count.saturating_add(index) > options.max_shards {
                valid = false;
                break;
            }
            let id = format!("{}.{index:04}", shard.id);
            if brokk_bifrost_core::analyzer::identifier::validate_identifier(&id, 256, true)
                .is_err()
                || used.contains(&id)
            {
                valid = false;
                break;
            }
            let mut end = start;
            let mut bytes = envelope.len();
            let mut count = 0usize;
            let mut member_count = 0usize;
            while end < groups.len() {
                let (_, members, size) = &groups[end];
                let contribution = size
                    .saturating_add(usize::from(end > start))
                    .saturating_add(members.len().saturating_sub(usize::from(member_count == 0)));
                let next_count = count.saturating_add(1).saturating_add(members.len());
                if next_count > options.max_records_per_shard
                    || bytes.saturating_add(contribution) > byte_budget
                {
                    break;
                }
                bytes += contribution;
                count = next_count;
                member_count += members.len();
                end += 1;
            }
            if end == start {
                valid = false;
                break;
            }
            let mut chunk = empty.clone();
            chunk.id = id;
            let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut chunk.payload
            else {
                unreachable!()
            };
            for (ty, group, _) in &groups[start..end] {
                types.push((*ty).clone());
                members.extend(group.iter().map(|member| (*member).clone()));
            }
            members.sort_by(|a, b| a.id.cmp(&b.id));
            let verified = compiled_shard(&normalized, &chunk)
                .and_then(|compiled| canonical_json(&compiled))
                .and_then(|raw| {
                    let (_, stored) = encode_shard(&raw, options.compression)?;
                    Ok(raw.len() <= options.max_raw_shard_bytes
                        && stored.len() <= options.max_stored_shard_bytes)
                });
            if !matches!(verified, Ok(true)) {
                valid = false;
                break;
            }
            start = end;
            chunks.push(chunk);
        }
        if valid && chunks.len() >= 2 {
            changed = true;
            shard_count += chunks.len() - 1;
            used.extend(chunks.iter().map(|chunk| chunk.id.clone()));
            result.extend(chunks);
        } else {
            result.push(original);
        }
    }
    pack.shards = result;
    changed
}

pub(crate) fn normalize(mut pack: AuthoredSemanticModelPack) -> AuthoredSemanticModelPack {
    pack.compatibility.toolchains.sort_by(|left, right| {
        (&left.name, &left.requirement).cmp(&(&right.name, &right.requirement))
    });
    for shard in &mut pack.shards {
        for selector in &mut shard.activation {
            selector.targets.sort_unstable();
            selector.targets.dedup();
            selector.configurations.sort_unstable();
            selector.configurations.dedup();
        }
        shard.activation.sort_by_key(selector_sort_key);
        if let Some(runtime_values) = &mut shard.runtime_values {
            runtime_values
                .exposures
                .sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
            runtime_values
                .behaviors
                .sort_by(|left, right| left.behavior_id.cmp(&right.behavior_id));
            runtime_values
                .binding_evidence
                .sort_by(|left, right| left.binding_evidence_id.cmp(&right.binding_evidence_id));
            runtime_values
                .observations
                .sort_by(|left, right| left.observation_id.cmp(&right.observation_id));
        }
        if let Some(runtime_contracts) = &mut shard.runtime_contracts {
            crate::analyzer::semantic_model::normalize_runtime_contract_payload(
                &mut runtime_contracts.payload,
            )
            .expect("typed runtime-contract payload is JSON serializable");
            if let Some(envelope) = &mut runtime_contracts.envelope {
                crate::analyzer::semantic_model::normalize_runtime_contract_envelope(envelope)
                    .expect("retained runtime-contract envelope is JSON serializable");
            }
        }
        if let Some(collection_flows) = &mut shard.collection_flows {
            collection_flows
                .flows
                .sort_by(|left, right| left.callable.cmp(&right.callable));
        }
        if let Some(refinements) = &mut shard.conditional_type_refinements {
            for fact in &mut refinements.refinements {
                fact.provenance.sort_unstable();
                fact.provenance.dedup();
            }
            refinements
                .refinements
                .sort_by_cached_key(canonical_sort_key);
            refinements.refinements.dedup();
        }
        if let Some(deferred_yields) = &mut shard.deferred_yields {
            for fact in &mut deferred_yields.yields {
                fact.provenance.sort_unstable();
                fact.provenance.dedup();
            }
            deferred_yields
                .yields
                .sort_by_cached_key(canonical_sort_key);
            deferred_yields.yields.dedup();
        }
        if let Some(callable_values) = &mut shard.callable_values {
            normalize_callable_values_payload(callable_values);
        }
        match &mut shard.payload {
            AuthoredPayload::DeclarationFacts {
                types,
                members,
                relations,
                type_forwards,
                ..
            } => {
                type_forwards.sort_by(|left, right| left.name.cmp(&right.name));
                for fact in &mut *types {
                    fact.aliases.sort_unstable();
                    fact.aliases.dedup();
                    fact.extension_surfaces.sort_unstable();
                    fact.extension_surfaces.dedup();
                    normalize_guard(fact.guard.as_mut());
                    fact.hierarchy.sort_by_key(hierarchy_sort_key);
                    // runtime_bases is ordered runtime evidence: never sort or deduplicate it.
                    fact.type_parameter_constraints
                        .sort_by(|left, right| left.parameter.cmp(&right.parameter));
                    if let Some(entries) = &mut fact.declaration_type_parameter_bounds {
                        entries.sort_by(|left, right| left.parameter.cmp(&right.parameter));
                        for entry in entries {
                            if let Some(bounds) = &mut entry.bounds {
                                let mut pending: Vec<_> = bounds.iter_mut().collect();
                                while let Some(bound) = pending.pop() {
                                    bound
                                        .bound
                                        .associated_types
                                        .sort_by(|left, right| left.name.cmp(&right.name));
                                    pending.extend(&mut bound.bound.bounds);
                                }
                                bounds.sort_by_cached_key(canonical_sort_key);
                                bounds.dedup();
                            }
                        }
                    }
                    fact.embedded_types.sort_by_cached_key(canonical_sort_key);
                    fact.embedded_types.dedup();
                }
                for fact in &mut *members {
                    fact.aliases.sort_unstable();
                    fact.aliases.dedup();
                    if let Some(bounds) = &mut fact.inherent_impl_bounds {
                        bounds.sort_by_cached_key(canonical_sort_key);
                        bounds.dedup();
                    }
                    normalize_guard(fact.guard.as_mut());
                }
                types.sort_by(|left, right| left.id.cmp(&right.id));
                members.sort_by(|left, right| left.id.cmp(&right.id));
                relations.sort_by(|left, right| left.id.cmp(&right.id));
            }
            AuthoredPayload::GeneratorRules { rules } => {
                rules.sort_by(|left, right| left.id.cmp(&right.id));
            }
            AuthoredPayload::ProcedureSummaries { summaries } => {
                for summary in &mut *summaries {
                    summary
                        .locations
                        .sort_by(|left, right| left.id.cmp(&right.id));
                    summary.transfers.sort_by_cached_key(canonical_sort_key);
                    summary.transfers.dedup();
                    for effect in &mut summary.effects {
                        match effect {
                            AuthoredSummaryEffect::AmbiguousCall { candidates, .. } => {
                                candidates.sort_unstable();
                            }
                            AuthoredSummaryEffect::Sanitize { removes, .. } => {
                                removes.sort_unstable();
                                removes.dedup();
                            }
                            AuthoredSummaryEffect::Allocation { .. }
                            | AuthoredSummaryEffect::Call { .. }
                            | AuthoredSummaryEffect::Escape { .. }
                            | AuthoredSummaryEffect::UnknownCall { .. }
                            | AuthoredSummaryEffect::UnknownCallBoundary { .. } => {}
                        }
                    }
                    summary.effects.sort_by_cached_key(canonical_sort_key);
                    summary.effects.dedup();
                    summary
                        .concurrency_effects
                        .sort_by_cached_key(canonical_sort_key);
                    summary.concurrency_effects.dedup();
                    // Declared effects (#2437) are a set keyed by id; validation
                    // already rejected two entries sharing one id, so sorting by
                    // id is a total order over what survives.
                    summary
                        .declared_effects
                        .sort_by(|left, right| left.id.cmp(&right.id));
                    summary.declared_effects.dedup();
                    if let Some(preconditions) = &mut summary.preconditions {
                        preconditions.sort();
                    }
                    for contract in &mut summary.result_contracts {
                        for member in &mut contract.member_contracts {
                            if let Some(preconditions) = &mut member.preconditions {
                                preconditions.sort();
                            }
                        }
                    }
                    summary.result_contracts.sort();
                    summary.result_contracts.dedup();
                    summary.result_use_obligations.sort();
                    summary.result_use_obligations.dedup();
                    summary.conditional_result_refinements.sort();
                    summary.conditional_result_refinements.dedup();
                    summary.conditional_indirect_writes.sort();
                    summary.conditional_indirect_writes.dedup();
                    summary.normal_return_refinements.sort();
                    summary.normal_return_refinements.dedup();
                    for refinement in &mut summary.normal_return_type_refinements {
                        refinement.required_receiver_members.sort();
                        refinement.required_receiver_members.dedup();
                    }
                    summary.normal_return_type_refinements.sort();
                    summary.normal_return_type_refinements.dedup();
                    if let Some(identity) = &mut summary.class_decorator_identity
                        && let Some(keywords) = &mut identity.factory_keywords
                    {
                        for keyword in keywords.iter_mut() {
                            keyword.allowed_values.sort_unstable();
                            keyword.allowed_values.dedup();
                        }
                        keywords.sort();
                        keywords.dedup();
                    }
                }
                summaries.sort_by(|left, right| left.id.cmp(&right.id));
            }
        }
    }
    pack.shards.sort_by(|left, right| left.id.cmp(&right.id));
    if let Some(evidence) = &mut pack.cpp_portability {
        evidence.normalize();
    }
    if let Some(evidence) = &mut pack.python_correspondence {
        evidence.symbols.sort_by_cached_key(canonical_sort_key);
        evidence.mappings.sort_by_cached_key(canonical_sort_key);
    }
    pack
}

/// A guard's target lists are sets, so one canonical order keeps two producers
/// that read the same condition at the same content digest.
fn normalize_guard(guard: Option<&mut DeclarationGuard>) {
    let Some(guard) = guard else {
        return;
    };
    for targets in [&mut guard.required_targets, &mut guard.excluded_targets] {
        targets.sort_unstable();
        targets.dedup();
    }
}

fn selector_sort_key(selector: &ActivationSelector) -> Vec<u8> {
    serde_json::to_vec(selector).expect("authoring model is JSON serializable")
}

fn hierarchy_sort_key(hierarchy: &HierarchyFact) -> Vec<u8> {
    match hierarchy.declaration_ordinal {
        Some(ordinal) => {
            let mut key = vec![0];
            key.extend_from_slice(&ordinal.to_be_bytes());
            key.extend(
                serde_json::to_vec(hierarchy).expect("authoring model is JSON serializable"),
            );
            key
        }
        None => {
            let mut key = vec![1];
            key.extend(
                serde_json::to_vec(hierarchy).expect("authoring model is JSON serializable"),
            );
            key
        }
    }
}

fn canonical_sort_key(value: &impl serde::Serialize) -> Vec<u8> {
    crate::analyzer::semantic_model::compact_json_bytes(value)
        .expect("authoring model is JSON serializable")
}

fn compile_payload(
    pack_id: &str,
    payload: &AuthoredPayload,
) -> Result<CompiledPayload, ArtifactError> {
    Ok(match payload {
        AuthoredPayload::DeclarationFacts {
            types,
            members,
            relations,
            assembly_identity,
            type_forwards,
        } => CompiledPayload::DeclarationFacts {
            assembly_identity: assembly_identity.clone(),
            type_forwards: type_forwards.clone(),
            types: types.iter().cloned().map(std::sync::Arc::new).collect(),
            members: members.iter().cloned().map(std::sync::Arc::new).collect(),
            relations: relations.iter().cloned().map(std::sync::Arc::new).collect(),
        },
        AuthoredPayload::GeneratorRules { rules } => CompiledPayload::GeneratorRules {
            rules: rules.iter().cloned().map(std::sync::Arc::new).collect(),
        },
        AuthoredPayload::ProcedureSummaries { summaries } => CompiledPayload::ProcedureSummaries {
            summaries: summaries
                .iter()
                .map(|summary| compile_procedure_summary(pack_id, summary).map(std::sync::Arc::new))
                .collect::<Result<Vec<_>, _>>()?,
        },
    })
}

fn compile_procedure_summary(
    pack_id: &str,
    summary: &AuthoredProcedureSummary,
) -> Result<CompiledProcedureSummary, ArtifactError> {
    let content_sha256 = content_digest(&canonical_json(summary)?);
    Ok(CompiledProcedureSummary {
        id: summary.id.clone(),
        model_id: format!("{pack_id}#{}", summary.id),
        // #9431: claim-free summaries retain their v1 compiled identity.
        contract_version: if summary.subject_effects.is_empty()
            && summary.lifecycle_coverage.is_empty()
        {
            1
        } else {
            PROCEDURE_SUMMARY_CONTRACT_VERSION
        },
        content_sha256,
        target: CompiledProcedureTarget {
            path: summary.target.path.clone(),
            symbol: summary.target.symbol.clone(),
            has_receiver: summary.target.has_receiver,
            variadic: summary.target.variadic,
            parameter_count: summary.target.parameter_count,
            formals: summary.target.formals.clone(),
        },
        completeness: summary.completeness,
        ordinary_heap_unchanged: summary.ordinary_heap_unchanged,
        no_concurrency_effects: summary.no_concurrency_effects,
        covers_overrides: summary.covers_overrides,
        normal_continuation_absent: summary.normal_continuation_absent,
        normal_result_count: summary.normal_result_count,
        locations: summary.locations.clone(),
        transfers: summary.transfers.clone(),
        transfer_partitions: summary.transfer_partitions.clone(),
        effects: summary.effects.clone(),
        concurrency_effects: summary.concurrency_effects.clone(),
        returned_callables: summary.returned_callables.clone(),
        declared_effects: summary.declared_effects.clone(),
        subject_effects: summary.subject_effects.clone(),
        lifecycle_coverage: summary.lifecycle_coverage.clone(),
        preconditions: summary.preconditions.clone(),
        result_contracts: summary.result_contracts.clone(),
        result_use_obligations: summary.result_use_obligations.clone(),
        conditional_result_refinements: summary.conditional_result_refinements.clone(),
        conditional_indirect_writes: summary.conditional_indirect_writes.clone(),
        normal_return_refinements: summary.normal_return_refinements.clone(),
        normal_return_type_refinements: summary.normal_return_type_refinements.clone(),
        class_decorator_identity: summary.class_decorator_identity.clone(),
    })
}

#[cfg(test)]
mod callable_values_normalization_tests {

    use crate::analyzer::semantic_model::compiler::*;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesArgument;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesDiagnostic;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesLimitation;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesModality;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesPayload;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesShape;

    use crate::analyzer::semantic_model::csmi::CsmiCallableValuesTiming;

    use crate::analyzer::semantic_model::csmi::CsmiCoverageStatus;

    use crate::analyzer::semantic_model::csmi::CsmiInputBoundaryRoot;

    use crate::analyzer::semantic_model::csmi::CsmiInputLocation;

    use crate::analyzer::semantic_model::csmi::CsmiInputParameterRoot;

    use crate::analyzer::semantic_model::csmi::CsmiInputPhase;

    use crate::analyzer::semantic_model::csmi::CsmiParameterRootRole;

    fn input_location(position: u32) -> CsmiInputLocation {
        CsmiInputLocation {
            root: CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot {
                phase: CsmiInputPhase::Input,
                role: CsmiParameterRootRole::Parameter,
                position,
            }),
            projection: None,
        }
    }

    fn callback_fact(message: &str, provenance: &[&str]) -> CallableValuesFact {
        CallableValuesFact {
            payload: CsmiCallableValuesPayload::CallbackInvocation {
                callable: "callback".to_owned(),
                callback: input_location(0),
                shape: CsmiCallableValuesShape {
                    parameters: 1,
                    results: 0,
                },
                arguments: vec![CsmiCallableValuesArgument::Unknown {
                    limitation: CsmiCallableValuesLimitation {
                        kind: "other".to_owned(),
                        diagnostic: Some(CsmiCallableValuesDiagnostic {
                            message: message.to_owned(),
                            code: Some("origin.unknown".to_owned()),
                            details: Some(serde_json::json!({"source": message})),
                        }),
                    },
                }],
                timing: CsmiCallableValuesTiming::DuringCall,
                modality: CsmiCallableValuesModality::May,
            },
            provenance: provenance.iter().map(|id| (*id).to_owned()).collect(),
        }
    }

    fn coverage(code: &str, provenance: &[&str]) -> CallableValuesCoverage {
        CallableValuesCoverage {
            family: CallableValuesFamily::CallbackInvocations,
            callable: "callback".to_owned(),
            status: CsmiCoverageStatus::Partial,
            limitations: vec![
                crate::analyzer::semantic_model::csmi::CsmiLimitation {
                    kind: format!("{code}-first"),
                    diagnostic: Some(
                        crate::analyzer::semantic_model::csmi::CsmiDiagnosticMetadata {
                            code: Some(format!("{code}.first")),
                            message: Some("first coverage explanation".to_owned()),
                        },
                    ),
                },
                crate::analyzer::semantic_model::csmi::CsmiLimitation {
                    kind: format!("{code}-second"),
                    diagnostic: Some(
                        crate::analyzer::semantic_model::csmi::CsmiDiagnosticMetadata {
                            code: Some(format!("{code}.second")),
                            message: Some("second coverage explanation".to_owned()),
                        },
                    ),
                },
            ],
            provenance: provenance.iter().map(|id| (*id).to_owned()).collect(),
        }
    }

    #[test]
    fn callable_values_normalization_is_order_independent_and_preserves_alternatives() {
        let first = callback_fact("alpha diagnostic", &["z", "a"]);
        let second = callback_fact("beta diagnostic", &["y", "b"]);
        let mut permuted_a_coverage = coverage("unknown.a", &["b", "y"]);
        permuted_a_coverage.limitations.reverse();
        let mut permuted_b_coverage = coverage("unknown.b", &["a", "z"]);
        permuted_b_coverage.limitations.reverse();
        let mut left = CallableValuesPayload {
            facts: vec![first.clone(), second.clone(), first.clone()],
            coverage: vec![
                coverage("unknown.b", &["z", "a"]),
                coverage("unknown.a", &["y", "b"]),
            ],
            anonymous_callables: Vec::new(),
        };
        let mut right = CallableValuesPayload {
            facts: vec![second.clone(), first.clone(), first],
            coverage: vec![permuted_a_coverage, permuted_b_coverage],
            anonymous_callables: Vec::new(),
        };

        normalize_callable_values_payload(&mut left);
        normalize_callable_values_payload(&mut right);

        assert_eq!(left, right);
        assert_eq!(left.facts.len(), 3, "duplicate alternatives are retained");
        assert_eq!(left.coverage.len(), 2);
        assert!(
            left.facts
                .iter()
                .all(|fact| fact.provenance.windows(2).all(|pair| pair[0] <= pair[1]))
        );
        assert!(
            left.coverage
                .iter()
                .all(|item| item.provenance.windows(2).all(|pair| pair[0] <= pair[1]))
        );
        let diagnostics: Vec<_> = left
            .facts
            .iter()
            .filter_map(|fact| match &fact.payload {
                CsmiCallableValuesPayload::CallbackInvocation { arguments, .. } => {
                    match &arguments[0] {
                        CsmiCallableValuesArgument::Unknown { limitation } => {
                            limitation.diagnostic.as_ref()
                        }
                        CsmiCallableValuesArgument::Input { .. } => None,
                    }
                }
                CsmiCallableValuesPayload::ReturnedCallable { .. } => None,
            })
            .collect();
        assert_eq!(diagnostics.len(), 3);
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message == "alpha diagnostic")
        );
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message == "beta diagnostic")
        );
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.details.is_some())
        );
    }
}

#[cfg(test)]
mod extraction_contract_tests {
    use super::*;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, DecodeLimits, decode_manifest,
        decode_shard_for_manifest,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: a compiled cross-shard enclosing binder was rejected on shard decode"
    )]
    fn compiled_cross_shard_enclosing_binder_decodes() {
        let source = include_bytes!("../../../tests/fixtures/extraction-contract.json");
        let mut value: serde_json::Value = serde_json::from_slice(source).unwrap();
        value["schema_version"] = 51.into();
        value["shards"][0]["payload"]["types"][0] = serde_json::json!({
            "id": "type.outer", "name": "p.Outer", "type_kind": "class",
            "visibility": "public", "type_parameters": ["T"],
            "locator": {"kind": "artifact", "path": "p/Outer.class", "symbol": "p.Outer"}
        });
        let mut inner_shard = value["shards"][0].clone();
        inner_shard["id"] = "declarations.inner".into();
        inner_shard["payload"]["types"][0] = serde_json::json!({
            "id": "type.inner", "name": "p.Outer.Inner", "type_kind": "class",
            "visibility": "public", "enclosing_type_parameters": ["T"],
            "locator": {"kind": "artifact", "path": "p/Outer$Inner.class", "symbol": "p.Outer.Inner"}
        });
        inner_shard["payload"]["members"] = serde_json::json!([{
            "id": "member.get", "owner": "type.inner", "name": "get",
            "member_kind": "method", "visibility": "public",
            "signature": {"returns": {"kind": "type_parameter", "name": "T"}},
            "locator": {"kind": "artifact", "path": "p/Outer$Inner.class", "symbol": "p.Outer.Inner#get"}
        }]);
        value["shards"].as_array_mut().unwrap().push(inner_shard);
        let pack: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
        let compiled = compile_pack(&pack, &CompilerOptions::default())
            .unwrap_or_else(|errors| panic!("full pack: {errors:#?}"));
        assert_eq!(compiled.shards.len(), 2);
        for shard in &compiled.shards {
            super::super::artifact::decode_shard_with_census(
                &shard.descriptor,
                &shard.bytes,
                &DecodeLimits::default(),
            )
            .expect("each compiled shard validates locally");
        }
        // Rebuild canonical artifacts after changing only the outer shard.
        // Both shards remain locally valid, so installation must check their
        // combined declarations rather than trusting the compiler.
        crate::analyzer::semantic_model::catalog::validate_pack(
            &compiled,
            &DecodeLimits::default(),
        )
        .expect("valid cross-shard pack installs");
        for static_boundary in [false, true] {
            let mut changed = compiled.clone();
            let index = changed
                .shards
                .iter()
                .position(|s| s.descriptor.shard_id == "declarations.fixture")
                .unwrap();
            let artifact = &mut changed.shards[index];
            let mut shard = super::super::artifact::decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            let CompiledPayload::DeclarationFacts { types, .. } = &mut shard.payload else {
                unreachable!()
            };
            let outer = std::sync::Arc::make_mut(&mut types[0]);
            if static_boundary {
                outer.type_kind = serde_json::from_value(serde_json::json!("interface")).unwrap();
            } else {
                outer.type_parameters = vec!["Q".to_owned()];
            }
            let bytes = canonical_json(&shard).unwrap();
            artifact.descriptor.encoding = ArtifactEncoding::Raw;
            artifact.descriptor.raw_size = bytes.len() as u64;
            artifact.descriptor.stored_size = bytes.len() as u64;
            artifact.descriptor.content_sha256 = content_digest(&bytes);
            artifact.descriptor.stored_sha256 = content_digest(&bytes);
            artifact.descriptor.semantic_sha256 = semantic_digest(&shard).unwrap();
            artifact.bytes = bytes;
            super::super::artifact::decode_shard(
                &artifact.descriptor,
                &artifact.bytes,
                &DecodeLimits::default(),
            )
            .expect("modified shard remains locally valid");
            let descriptor = &artifact.descriptor;
            *changed
                .manifest
                .shards
                .iter_mut()
                .find(|s| s.shard_id == descriptor.shard_id)
                .unwrap() = descriptor.clone();
            changed.manifest.semantic_sha256 = manifest_semantic_digest(&changed.manifest).unwrap();
            changed.manifest.content_sha256 = manifest_content_digest(&changed.manifest).unwrap();
            changed.manifest_bytes =
                encode_manifest(&changed.manifest, &CompilerOptions::default()).unwrap();
            let error = crate::analyzer::semantic_model::catalog::validate_pack(
                &changed,
                &DecodeLimits::default(),
            )
            .err()
            .expect("cross-shard defect rejected");
            let code = if static_boundary {
                "type.static_enclosing_scope"
            } else {
                "type.invalid_enclosing_parameter"
            };
            assert!(format!("{error:?}").contains(code), "{error:?}");
        }
        let mut static_owner = pack.clone();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut static_owner.shards[1].payload
        else {
            unreachable!()
        };
        types[0].type_kind = serde_json::from_value(serde_json::json!("enum")).unwrap();
        let errors = crate::analyzer::semantic_model::validate::validate_pack_locally(
            &static_owner,
            validation_limits(&CompilerOptions::default()),
        );
        assert!(
            !errors
                .iter()
                .any(|error| error.code == "type.static_enclosing_scope"),
            "{errors:#?}"
        );
        let errors = compile_pack(&static_owner, &CompilerOptions::default()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.code == "type.static_enclosing_scope"),
            "{errors:#?}"
        );
        let mut missing = pack.clone();
        missing.shards.remove(0);
        let errors = compile_pack(&missing, &CompilerOptions::default()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.code == "type.invalid_enclosing_parameter"),
            "{errors:#?}"
        );
        let mut shadowed = missing;
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut shadowed.shards[0].payload
        else {
            unreachable!()
        };
        types[0].type_parameters.push("T".to_owned());
        let errors = crate::analyzer::semantic_model::validate::validate_pack_locally(
            &shadowed,
            validation_limits(&CompilerOptions::default()),
        );
        assert!(
            errors
                .iter()
                .any(|error| error.code == "type.invalid_enclosing_parameter"),
            "{errors:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: a locally visible outer binder hid a nearer binder in another shard"
    )]
    fn cross_shard_nearest_binder_avoids_false_static_boundary() {
        let mut value: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../tests/fixtures/extraction-contract.json"
        ))
        .unwrap();
        value["schema_version"] = 51.into();
        let outer = serde_json::json!({
            "id":"type.outer", "name":"p.Outer", "type_kind":"class", "visibility":"public", "type_parameters":["T"],
            "locator":{"kind":"artifact", "path":"p/Outer.class", "symbol":"p.Outer"},
            "jvm_inventory":{"callables_complete":false,"values_complete":false,"types_complete":false,"supertypes_complete":false,"supertypes":[],"additional_members":[],"nested_types":[{"name":"Mid","owner_fqn":"p.Outer.Mid","visibility":"public","is_static":true}]}
        });
        let inner = serde_json::json!({
            "id":"type.inner", "name":"p.Outer.Mid.Inner", "type_kind":"class", "visibility":"public", "enclosing_type_parameters":["T"],
            "locator":{"kind":"artifact", "path":"p/Outer$Mid$Inner.class", "symbol":"p.Outer.Mid.Inner"}
        });
        value["shards"][0]["payload"]["types"] = serde_json::json!([outer, inner]);
        let mut second = value["shards"][0].clone();
        second["id"] = "declarations.mid".into();
        second["payload"]["types"] = serde_json::json!([{
            "id":"type.mid", "name":"p.Outer.Mid", "type_kind":"class", "visibility":"public", "type_parameters":["T"],
            "locator":{"kind":"artifact", "path":"p/Outer$Mid.class", "symbol":"p.Outer.Mid"}
        }]);
        value["shards"].as_array_mut().unwrap().push(second);
        let pack: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
        let compiled = compile_pack(&pack, &CompilerOptions::default())
            .unwrap_or_else(|errors| panic!("{errors:#?}"));
        assert_eq!(compiled.shards.len(), 2);
        for shard in &compiled.shards {
            super::super::artifact::decode_shard_with_census(
                &shard.descriptor,
                &shard.bytes,
                &DecodeLimits::default(),
            )
            .expect("each shard decodes");
        }
        crate::analyzer::semantic_model::catalog::validate_pack(
            &compiled,
            &DecodeLimits::default(),
        )
        .expect("nearest binder validates at installation");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: static Java signatures incorrectly inherited class type parameters"
    )]
    fn java_static_members_cannot_capture_class_parameters() {
        let mut value: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../tests/fixtures/extraction-contract.json"
        ))
        .unwrap();
        value["shards"][0]["payload"]["types"][0]["type_parameters"] = serde_json::json!(["T"]);
        let member = serde_json::json!({"id":"member.static", "owner":"type.fixture", "name":"get", "member_kind":"method", "visibility":"public", "is_static":true,
            "signature":{"returns":{"kind":"type_parameter", "name":"T"}},
            "locator":{"kind":"artifact", "path":"example/Fixture.class", "symbol":"get"}});
        for additional in [false, true] {
            let mut item = value.clone();
            if additional {
                item["shards"][0]["payload"]["types"][0]["jvm_inventory"] = serde_json::json!({
                    "callables_complete":false, "values_complete":false, "types_complete":false, "supertypes_complete":false,
                    "supertypes":[], "nested_types":[], "additional_members":[member.clone()]
                });
            } else {
                item["shards"][0]["payload"]["members"] = serde_json::json!([member.clone()]);
            }
            item["schema_version"] = 50.into();
            let mut pack: AuthoredSemanticModelPack = serde_json::from_value(item).unwrap();
            compile_pack(&pack, &CompilerOptions::default())
                .expect("legacy schema allows owner scope");
            pack.schema_version = 51;
            let errors = compile_pack(&pack, &CompilerOptions::default()).unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|error| error.code == "type.unknown_parameter"),
                "additional={additional}: {errors:#?}"
            );
            let AuthoredPayload::DeclarationFacts { types, members, .. } =
                &mut pack.shards[0].payload
            else {
                unreachable!()
            };
            let signature = if additional {
                types[0].jvm_inventory.as_mut().unwrap().additional_members[0]
                    .signature
                    .as_mut()
                    .unwrap()
            } else {
                members[0].signature.as_mut().unwrap()
            };
            signature.type_parameters.push("T".into());
            compile_pack(&pack, &CompilerOptions::default())
                .expect("method binder shadows owner and is valid");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: static nesting evidence from another inventory was ignored or overwritten"
    )]
    fn enclosing_binder_rejects_cross_inventory_static_evidence() {
        let mut value: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../tests/fixtures/extraction-contract.json"
        ))
        .unwrap();
        value["schema_version"] = 51.into();
        let inventory = |is_static| serde_json::json!({"callables_complete":false,"values_complete":false,"types_complete":false,"supertypes_complete":false,"supertypes":[],"additional_members":[],"nested_types":[{"name":"Inner","owner_fqn":"p.Outer.Inner","visibility":"public","is_static":is_static}]});
        let outer = serde_json::json!({"id":"type.outer","name":"p.Outer","type_kind":"class","visibility":"public","type_parameters":["T"],"locator":{"kind":"artifact","path":"p/Outer.class","symbol":"p.Outer"}});
        let inner = serde_json::json!({"id":"type.inner","name":"p.Outer.Inner","type_kind":"class","visibility":"public","enclosing_type_parameters":["T"],"locator":{"kind":"artifact","path":"p/Outer$Inner.class","symbol":"p.Outer.Inner"}});
        let mut other = serde_json::json!({"id":"type.other","name":"p.Other","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"p/Other.class","symbol":"p.Other"}});
        other["jvm_inventory"] = inventory(true);
        for contradict in [false, true] {
            let mut outer = outer.clone();
            if contradict {
                outer["jvm_inventory"] = inventory(false);
            }
            for reverse in [false, true] {
                let mut items = vec![outer.clone(), inner.clone(), other.clone()];
                if reverse {
                    items.reverse();
                }
                value["shards"][0]["payload"]["types"] = serde_json::json!(items);
                let pack: AuthoredSemanticModelPack =
                    serde_json::from_value(value.clone()).unwrap();
                let errors = compile_pack(&pack, &CompilerOptions::default())
                    .expect_err("static evidence must fail closed");
                assert!(
                    errors
                        .iter()
                        .any(|error| error.code == "type.static_enclosing_scope"),
                    "contradict={contradict} reverse={reverse}: {errors:#?}"
                );
            }
        }
        // Start with a valid pack, then change just the decoded listing to
        // exercise the same whole-unit check at the catalog install boundary.
        other["jvm_inventory"] = inventory(false);
        value["shards"][0]["payload"]["types"] = serde_json::json!([outer, inner, other]);
        let mut unrelated = value.clone();
        unrelated["shards"][0]["payload"]["types"][0]["jvm_inventory"] = inventory(false);
        unrelated["shards"][0]["payload"]["types"][0]["jvm_inventory"]["nested_types"][0]["owner_fqn"] =
            "p.Unrelated".into();
        unrelated["shards"][0]["payload"]["types"][2]["jvm_inventory"]["nested_types"][0]["owner_fqn"] =
            "p.Unrelated".into();
        unrelated["shards"][0]["payload"]["types"][2]["jvm_inventory"]["nested_types"][0]["is_static"] =
            true.into();
        let unrelated: AuthoredSemanticModelPack = serde_json::from_value(unrelated).unwrap();
        compile_pack(&unrelated, &CompilerOptions::default())
            .expect("unrelated contradictions do not cross this binder");
        let pack: AuthoredSemanticModelPack = serde_json::from_value(value).unwrap();
        let compiled = compile_pack(&pack, &CompilerOptions::default())
            .expect("non-static evidence validates");
        let mut validated = crate::analyzer::semantic_model::catalog::validate_pack(
            &compiled,
            &DecodeLimits::default(),
        )
        .expect("valid pack installs");
        let CompiledPayload::DeclarationFacts { types, .. } =
            &mut validated.shards[0].decoded.payload
        else {
            unreachable!()
        };
        let other = types
            .iter_mut()
            .find(|fact| fact.name == "p.Other")
            .unwrap();
        std::sync::Arc::make_mut(other)
            .jvm_inventory
            .as_mut()
            .unwrap()
            .nested_types[0]
            .is_static = true;
        let error = crate::analyzer::semantic_model::catalog::validate_decoded_pack_invariants(
            &validated.manifest,
            &validated.shards,
        )
        .expect_err("install rejects static evidence");
        assert!(
            format!("{error:?}").contains("type.static_enclosing_scope"),
            "{error:?}"
        );
    }

    #[test]
    fn rust_approximation_pack_requires_schema_28() {
        let source = include_bytes!("../../../tests/fixtures/extraction-contract.json");
        let mut pack: AuthoredSemanticModelPack = serde_json::from_slice(source).unwrap();
        pack.compatibility.bifrost = None;
        pack.provenance.rust_artifact_approximation = Some(
            crate::analyzer::semantic_model::model::RustArtifactApproximation {
                built_from_version: "0.4.23".to_owned(),
                built_from_features: vec!["std".to_owned()],
                built_from_cfgs: vec!["docsrs".to_owned()],
                target: "x86_64-unknown-linux-gnu".to_owned(),
                format_version: 61,
                toolchain: "nightly-2026-08-24".to_owned(),
                docsrs_build: true,
                original_sha256: "11".repeat(32),
                produced_sha256: "11".repeat(32),
                activation_version_requirement: ">=0.4.0, <0.5.0".to_owned(),
                mismatch_kinds: Vec::new(),
                selection_rule_id: "cargo-compatible-nearest".to_owned(),
                selection_rule_version: 1,
            },
        );
        pack.schema_version = 27;
        let rejected = compile_pack(&pack, &CompilerOptions::default()).unwrap_err();
        assert!(rejected.iter().any(|diagnostic| {
            diagnostic.code == "provenance.rust_artifact_approximation_schema_version"
        }));

        pack.schema_version = 28;
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        assert_eq!(compiled.manifest.schema_version, 28);
        let mut old_manifest = compiled.manifest.clone();
        old_manifest.schema_version = 26;
        let old_bytes = serde_json::to_vec(&old_manifest).unwrap();
        assert!(decode_manifest(&old_bytes, &DecodeLimits::default()).is_err());
    }

    #[test]
    fn extraction_is_producer_only_and_part_of_both_semantic_identities() {
        let source = include_bytes!("../../../tests/fixtures/extraction-contract.json");
        let mut pack: AuthoredSemanticModelPack = serde_json::from_slice(source).unwrap();
        pack.schema_version = 19;
        pack.compatibility.bifrost = None;
        let curated = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        let claim =
            ArtifactExtraction::source_set(ArtifactExtractionKind::JdkJmodSet, &"a".repeat(64));
        pack.extraction = Some(claim.clone());
        let produced = compile_pack(&pack, &CompilerOptions::default()).unwrap();
        assert_ne!(
            curated.manifest.semantic_sha256,
            produced.manifest.semantic_sha256
        );
        assert_ne!(
            curated.shards[0].descriptor.semantic_sha256,
            produced.shards[0].descriptor.semantic_sha256
        );
        let manifest = decode_manifest(&produced.manifest_bytes, &DecodeLimits::default()).unwrap();
        assert_eq!(manifest.extraction, Some(claim.clone()));
        let shard = decode_shard_for_manifest(
            &manifest,
            &produced.shards[0].descriptor,
            &produced.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(shard.extraction, Some(claim.clone()));
        let mut mismatched = manifest.clone();
        mismatched.extraction = None;
        let error = decode_shard_for_manifest(
            &mismatched,
            &produced.shards[0].descriptor,
            &produced.shards[0].bytes,
            &DecodeLimits::default(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("envelope"), "{error}");
        let mut authored: serde_json::Value = serde_json::from_slice(source).unwrap();
        authored["extraction"] = serde_json::to_value(claim).unwrap();
        let diagnostics = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&authored).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{diagnostics:?}").contains("extraction"));
        pack.schema_version = 18;
        assert!(compile_pack(&pack, &CompilerOptions::default()).is_err());
    }
}

#[cfg(test)]
mod generated_partition_tests {
    use super::*;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, DecodeLimits,
    };

    fn fixture() -> AuthoredSemanticModelPack {
        let mut pack: AuthoredSemanticModelPack = serde_json::from_slice(include_bytes!(
            "../../../tests/fixtures/extraction-contract.json"
        ))
        .unwrap();
        pack.extraction = Some(ArtifactExtraction::source_set(
            ArtifactExtractionKind::JdkJmodSet,
            &"a".repeat(64),
        ));
        pack.shards[0].activation[0].production_input_digest = Some("b".repeat(64));
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut pack.shards[0].payload
        else {
            unreachable!()
        };
        let mut second = types[0].clone();
        second.id = "type.second".into();
        second.name = "example.Second".into();
        types.push(second);
        members.push(serde_json::from_value(serde_json::json!({
            "id": "member.second", "owner": "type.second", "name": "get", "member_kind": "method", "visibility": "public",
            "locator": {"kind":"artifact", "path":"example/Second.class", "symbol":"example.Second#get"}
        })).unwrap());
        pack
    }

    #[test]
    fn exact_cap_preserves_original_shard() {
        let mut pack = fixture();
        let original = pack.clone();
        let normalized = normalize(pack.clone());
        let size = canonical_json(&compiled_shard(&normalized, &normalized.shards[0]).unwrap())
            .unwrap()
            .len();
        let options = CompilerOptions {
            max_raw_shard_bytes: size,
            ..CompilerOptions::default()
        };
        partition_oversized_declaration_shards(&mut pack, &options);
        assert_eq!(pack, original);
        assert_eq!(
            compile_generated_pack(&pack, &options).unwrap(),
            compile_generated_pack(&original, &options).unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19010: oversized generated declaration shards were refused wholesale"
    )]
    fn oversized_generated_declarations_split_by_owner() {
        let original = fixture();
        let mut pack = original.clone();
        let options = CompilerOptions {
            max_records_per_shard: 2,
            ..CompilerOptions::default()
        };
        assert!(
            compile_generated_pack(&pack, &options)
                .unwrap_err()
                .iter()
                .any(|d| d.code == "limit.shard_records")
        );
        partition_oversized_declaration_shards(&mut pack, &options);
        assert_eq!(
            pack.shards
                .iter()
                .map(|s| s.id.as_str())
                .collect::<Vec<_>>(),
            ["declarations.fixture.0000", "declarations.fixture.0001"]
        );
        for shard in &pack.shards {
            assert_eq!(shard.activation, original.shards[0].activation);
            let AuthoredPayload::DeclarationFacts { types, members, .. } = &shard.payload else {
                panic!()
            };
            assert_eq!(types.len(), 1);
            assert!(members.iter().all(|member| member.owner == types[0].id));
        }
        let compiled = compile_generated_pack(&pack, &options).unwrap();
        crate::analyzer::semantic_model::catalog::validate_pack(
            &compiled,
            &DecodeLimits::default(),
        )
        .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19010: generated shards over the stored-byte cap were refused wholesale"
    )]
    fn stored_cap_always_raw_splits_generated_shard() {
        let mut pack = fixture();
        let normalized = normalize(pack.clone());
        let raw =
            canonical_json(&compiled_shard(&normalized, &normalized.shards[0]).unwrap()).unwrap();
        let options = CompilerOptions {
            compression: CompressionPolicy::AlwaysRaw,
            max_stored_shard_bytes: raw.len() - 1,
            ..CompilerOptions::default()
        };
        assert!(
            compile_generated_pack(&pack, &options)
                .unwrap_err()
                .iter()
                .any(|d| d.code == "limit.stored_shard_bytes")
        );
        assert!(partition_oversized_declaration_shards(&mut pack, &options));
        let compiled = compile_generated_pack(&pack, &options).unwrap();
        assert!(compiled.shards.len() > 1);
        assert!(
            compiled
                .shards
                .iter()
                .all(|s| s.descriptor.stored_size as usize <= options.max_stored_shard_bytes)
        );
    }

    #[test]
    fn compressed_owner_above_raw_budget_fails_closed() {
        let mut pack = fixture();
        let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload else {
            unreachable!()
        };
        types[0].name = "a".repeat(4096);
        let original = pack.clone();
        for compression in [
            CompressionPolicy::AlwaysDeflate,
            CompressionPolicy::Automatic,
        ] {
            let options = CompilerOptions {
                compression,
                max_stored_shard_bytes: 100,
                ..CompilerOptions::default()
            };
            let errors = compile_generated_pack(&pack, &options).unwrap_err();
            assert!(errors.iter().any(|d| d.code == "limit.stored_shard_bytes"));
            assert!(!partition_oversized_declaration_shards(&mut pack, &options));
            assert_eq!(pack, original);
            assert!(
                compile_generated_pack(&pack, &options)
                    .unwrap_err()
                    .iter()
                    .any(|d| d.code == "limit.stored_shard_bytes")
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19010: retry deflated the whole shard after a known raw or record limit refusal"
    )]
    fn shard_retry_skips_whole_shard_deflate_for_record_and_raw_refusals() {
        let original = fixture();
        let normalized = normalize(original.clone());
        let raw =
            canonical_json(&compiled_shard(&normalized, &normalized.shards[0]).unwrap()).unwrap();
        for options in [
            CompilerOptions {
                max_records_per_shard: 2,
                ..CompilerOptions::default()
            },
            CompilerOptions {
                max_raw_shard_bytes: raw.len() - 1,
                ..CompilerOptions::default()
            },
        ] {
            let mut pack = original.clone();
            ENCODE_WATCH.with(|watch| watch.set(Some((raw.len(), 0))));
            assert!(partition_oversized_declaration_shards(&mut pack, &options));
            assert_eq!(
                ENCODE_WATCH.with(|watch| watch.replace(None)),
                Some((raw.len(), 0))
            );
            compile_generated_pack(&pack, &options).unwrap();
        }
    }

    #[test]
    fn unsafe_shapes_and_limits_remain_unsplit() {
        let options = CompilerOptions {
            max_records_per_shard: 2,
            ..CompilerOptions::default()
        };
        let original = fixture();
        let mut variants = Vec::new();
        let mut pack = original.clone();
        if let AuthoredPayload::DeclarationFacts { relations, .. } = &mut pack.shards[0].payload {
            relations.push(RelationFact {
                id: "relation.fixture".into(),
                relation_kind: RelationKind::References,
                from: "type.fixture".into(),
                to: "type.second".into(),
            });
        }
        variants.push(pack);
        let identity = AssemblyReference {
            name: "Fixture".into(),
            version: "1.0.0.0".into(),
            culture: None,
            public_key_token: None,
        };
        let mut pack = original.clone();
        if let AuthoredPayload::DeclarationFacts {
            assembly_identity, ..
        } = &mut pack.shards[0].payload
        {
            *assembly_identity = Some(identity.clone());
        }
        variants.push(pack);
        let mut pack = original.clone();
        if let AuthoredPayload::DeclarationFacts { type_forwards, .. } = &mut pack.shards[0].payload
        {
            type_forwards.push(TypeForwardFact {
                name: "example.Forward".into(),
                namespace: "example".into(),
                outer: None,
                target: identity,
            });
        }
        variants.push(pack);
        for field in [
            "runtime_values",
            "runtime_contracts",
            "collection_flows",
            "deferred_yields",
            "conditional_type_refinements",
            "callable_values",
            "macro_effects",
        ] {
            let mut value = serde_json::to_value(&original).unwrap();
            value["shards"][0][field] = match field {
                "runtime_contracts" => serde_json::json!({"payload": {}}),
                "macro_effects" => serde_json::json!([]),
                _ => serde_json::json!({}),
            };
            variants.push(serde_json::from_value(value).unwrap());
        }
        let mut pack = original.clone();
        if let AuthoredPayload::DeclarationFacts { members, .. } = &mut pack.shards[0].payload {
            members[0].owner = "type.missing".into();
        }
        variants.push(pack);
        let mut pack = original.clone();
        if let AuthoredPayload::DeclarationFacts { types, .. } = &mut pack.shards[0].payload {
            types[1].id = types[0].id.clone();
        }
        variants.push(pack);
        for mut pack in variants {
            let before = pack.clone();
            partition_oversized_declaration_shards(&mut pack, &options);
            assert_eq!(pack, before);
            assert!(compile_generated_pack(&pack, &options).is_err());
        }
        let mut pack = original.clone();
        let too_few_shards = CompilerOptions {
            max_shards: 1,
            ..options
        };
        partition_oversized_declaration_shards(&mut pack, &too_few_shards);
        assert_eq!(pack, original);
        assert!(compile_generated_pack(&pack, &too_few_shards).is_err());

        let mut pack = original.clone();
        let mut other = pack.shards[0].clone();
        other.id = "declarations.other".into();
        if let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut other.payload {
            types.truncate(1);
            types[0].id = "type.other".into();
            types[0].name = "example.Other".into();
            members.clear();
        }
        pack.shards.push(other);
        let before = pack.clone();
        let pack_limit = CompilerOptions {
            max_shards: 2,
            ..options
        };
        partition_oversized_declaration_shards(&mut pack, &pack_limit);
        assert_eq!(
            pack, before,
            "an existing shard counts against the pack limit"
        );
        assert!(compile_generated_pack(&pack, &pack_limit).is_err());

        let mut pack = original.clone();
        let mut collision = pack.shards[0].clone();
        collision.id.push_str(".0000");
        if let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut collision.payload {
            types.truncate(1);
            members.clear();
        }
        pack.shards.push(collision);
        let before = pack.clone();
        partition_oversized_declaration_shards(&mut pack, &options);
        assert_eq!(pack, before);
        assert!(compile_generated_pack(&pack, &options).is_err());

        let mut pack = original.clone();
        let single_owner = CompilerOptions {
            max_records_per_shard: 1,
            ..options
        };
        partition_oversized_declaration_shards(&mut pack, &single_owner);
        assert_eq!(pack, original);
        assert!(compile_generated_pack(&pack, &single_owner).is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#19010: raw shard cap refused a generated inventory")]
    fn oversized_raw_shard_direct_compiler_refuses() {
        let mut pack = fixture();
        let normalized = normalize(pack.clone());
        let raw =
            canonical_json(&compiled_shard(&normalized, &normalized.shards[0]).unwrap()).unwrap();
        let options = CompilerOptions {
            max_raw_shard_bytes: raw.len() - 1,
            ..CompilerOptions::default()
        };
        let errors = compile_generated_pack(&pack, &options).unwrap_err();
        assert!(
            errors.iter().any(|d| d.code == "limit.raw_shard_bytes"),
            "{errors:?}"
        );
        partition_oversized_declaration_shards(&mut pack, &options);
        assert_eq!(pack.shards.len(), 2);
        compile_generated_pack(&pack, &options).unwrap();
    }
}
