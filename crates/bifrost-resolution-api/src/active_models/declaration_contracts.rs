//! Query-local authored declaration contracts shared by composition and admission.
use super::{ActivatedSemanticModelRecord, ResolvedActiveSemanticModels};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_semantic_model::analyzer::semantic_model::{
    CallableValuesCoverage, Completeness, ModelProvider, TypeFact, TypeRef,
    csmi::model::{
        CsmiCallableValuesPayload, CsmiCollectionFlowPayload, CsmiConditionalTypeRefinement,
        CsmiCoverageStatus, CsmiDeferredYieldPayload,
    },
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclarationContractSignature {
    collection_flows: Vec<(String, CsmiCollectionFlowPayload, Option<Completeness>)>,
    deferred_yields: Vec<(
        String,
        String,
        String,
        CsmiDeferredYieldPayload,
        Option<Completeness>,
    )>,
    conditional_refinements: Vec<(CsmiConditionalTypeRefinement, Option<CsmiCoverageStatus>)>,
    callable_values: Vec<CsmiCallableValuesPayload>,
    callable_value_coverage: Vec<CallableValuesCoverage>,
    runtime_bases: Option<Vec<TypeRef>>,
}

/// Exact-ID signatures owned by one bounded composition request.
#[doc(hidden)]
pub type DeclarationContractBatch = HashMap<(String, ModelProvider), DeclarationContractSignature>;

impl DeclarationContractSignature {
    #[doc(hidden)]
    pub fn add_collection_flow(
        &mut self,
        fact: &brokk_bifrost_semantic_model::analyzer::semantic_model::CollectionFlowFact,
    ) {
        self.collection_flows
            .push((fact.callable.clone(), fact.payload.clone(), fact.coverage));
    }
    #[doc(hidden)]
    pub fn add_deferred_yield(
        &mut self,
        fact: &brokk_bifrost_semantic_model::analyzer::semantic_model::DeferredYieldFact,
    ) {
        self.deferred_yields.push((
            fact.factory.clone(),
            fact.resume.clone(),
            fact.handle_type.clone(),
            fact.payload.clone(),
            fact.coverage,
        ));
    }
    #[doc(hidden)]
    pub fn add_refinement(
        &mut self,
        fact: &brokk_bifrost_semantic_model::analyzer::semantic_model::ConditionalTypeRefinementFact,
    ) {
        self.conditional_refinements
            .push((fact.payload.clone(), fact.coverage));
    }
    #[doc(hidden)]
    pub fn add_callable_value(&mut self, payload: CsmiCallableValuesPayload) {
        self.callable_values.push(payload);
    }
    #[doc(hidden)]
    pub fn add_callable_value_coverage(&mut self, mut coverage: CallableValuesCoverage) {
        coverage.provenance.clear();
        self.callable_value_coverage.push(coverage);
    }
    fn equivalent<E>(
        &self,
        other: &Self,
        visit: &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<bool, E> {
        if !equal_unordered(&self.collection_flows, &other.collection_flows, visit)?
            || !equal_unordered(&self.deferred_yields, &other.deferred_yields, visit)?
            || !equal_unordered(
                &self.conditional_refinements,
                &other.conditional_refinements,
                visit,
            )?
            || !equal_unordered(&self.callable_values, &other.callable_values, visit)?
            || !equal_unordered(
                &self.callable_value_coverage,
                &other.callable_value_coverage,
                visit,
            )?
        {
            return Ok(false);
        }
        if let (Some(left), Some(right)) = (&self.runtime_bases, &other.runtime_bases) {
            if left.len() != right.len() {
                return Ok(false);
            }
            for (left, right) in left.iter().zip(right) {
                visit()?;
                if left != right {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

fn equal_unordered<T: PartialEq, E>(
    left: &[T],
    right: &[T],
    visit: &mut dyn FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    if left.len() != right.len() {
        return Ok(false);
    }
    let mut used = vec![false; right.len()];
    'next: for value in left {
        for (index, candidate) in right.iter().enumerate() {
            visit()?;
            if !used[index] && value == candidate {
                used[index] = true;
                continue 'next;
            }
        }
        return Ok(false);
    }
    Ok(true)
}

pub fn declaration_contracts_agree<E>(
    providers: &[ModelProvider],
    mut signature: impl FnMut(
        &ModelProvider,
        &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<Option<DeclarationContractSignature>, E>,
    visit: &mut dyn FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    if providers.len() < 2 {
        return Ok(true);
    }
    let mut signatures = Vec::with_capacity(providers.len());
    for provider in providers {
        visit()?;
        let Some(signature) = signature(provider, visit)? else {
            return Ok(false);
        };
        signatures.push(signature);
    }
    // All pairs matter: an abstaining first provider cannot hide two conflicting claims.
    for (index, left) in signatures.iter().enumerate() {
        for right in &signatures[index + 1..] {
            visit()?;
            if !left.equivalent(right, visit)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

#[derive(Debug, Clone, Copy)]
enum ContractRow {
    CollectionFlow(usize, usize),
    DeferredYield(usize, usize),
    ConditionalRefinement(usize, usize),
    CallableValue(usize, usize),
    CallableCoverage(usize, usize),
}

type ProviderContractRows = HashMap<String, Vec<ContractRow>>;

/// Immutable activation postings, retaining decoded contributions even when
/// another shard of the same provider is row-backed.
#[derive(Debug, Clone)]
struct ProviderContracts {
    rows: ProviderContractRows,
    complete: bool,
}
#[derive(Debug, Default, Clone)]
pub(super) struct DeclarationContractIndex {
    providers: HashMap<ModelProvider, ProviderContracts>,
    by_id: HashMap<String, HashSet<ModelProvider>>,
}

/// Retained bytes of the three strings of a provider key copy.
fn provider_bytes(provider: &ModelProvider) -> usize {
    provider.pack_id.len() + provider.pack_version.len() + provider.pack_digest.len()
}

/// Retained-byte growth of the next insert into a std hash table holding `len`
/// items in `capacity`, as `retained_hash_table_bytes` measures it. Insertion
/// into a full table reserves for one more item, which at most doubles the
/// bucket count (4, 8, 16, ...; capacity 0, 3, 7, 14, ...). Nothing is removed,
/// so the table is full exactly when `len >= capacity`.
fn table_growth<T>(len: usize, capacity: usize) -> usize {
    use brokk_bifrost_semantic::analyzer::semantic::service::retained_hash_table_bytes as table;
    if len < capacity {
        return 0;
    }
    let buckets = capacity.saturating_mul(8).div_ceil(7).next_power_of_two();
    let next_buckets = if capacity == 0 {
        4
    } else {
        buckets.saturating_mul(2)
    };
    let next_capacity = if next_buckets < 8 {
        3
    } else {
        next_buckets / 8 * 7
    };
    table::<T>(next_capacity).saturating_sub(table::<T>(capacity))
}

/// Retained-byte growth of pushing onto a vector that doubles from at least 4.
fn vec_growth<T>(len: usize, capacity: usize) -> usize {
    if len < capacity {
        return 0;
    }
    capacity
        .saturating_mul(2)
        .max(4)
        .saturating_sub(capacity)
        .saturating_mul(std::mem::size_of::<T>())
}

impl DeclarationContractIndex {
    /// Adds one shard's contract rows. `visit` is called before each allocation
    /// step with the retained bytes that step is about to add (an upper bound
    /// measured as `retained_bytes` does), so the caller can refuse or cancel
    /// before the index grows.
    pub(super) fn add_shard<E>(
        &mut self,
        shard_index: usize,
        shard: &super::ActiveSemanticModelShard,
        mut visit: impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        // A decoded shard with no declarations or contract-bearing payloads
        // cannot contribute to declaration reconciliation. In particular,
        // procedure-summary-only shards need no provider posting.
        if let Some(decoded) = &shard.decoded
            && decoded.payload().declaration_facts().is_none()
            && decoded.collection_flows().is_none()
            && decoded.deferred_yields().is_none()
            && decoded.conditional_type_refinements().is_none()
            && decoded.callable_values().is_none()
        {
            return Ok(());
        }
        let provider = ModelProvider {
            pack_id: shard.manifest.pack_id.clone(),
            pack_version: shard.manifest.version.clone(),
            pack_digest: shard.manifest.semantic_sha256.clone(),
        };
        if !self.providers.contains_key(&provider) {
            visit(
                provider_bytes(&provider)
                    + table_growth::<(ModelProvider, ProviderContracts)>(
                        self.providers.len(),
                        self.providers.capacity(),
                    ),
            )?;
            self.providers.insert(
                provider.clone(),
                ProviderContracts {
                    rows: HashMap::default(),
                    complete: true,
                },
            );
        }
        let contracts = self
            .providers
            .get_mut(&provider)
            .expect("provider inserted above");
        let Some(decoded) = shard.decoded.as_ref() else {
            contracts.complete = false;
            return Ok(());
        };
        let contracts = &mut contracts.rows;
        let mut add = |id: &str, row| -> Result<(), E> {
            let by_id = &mut self.by_id;
            // Charge every allocation this row can make, then allocate only what is absent.
            let rows_bytes = match contracts.get(id) {
                Some(rows) => vec_growth::<ContractRow>(rows.len(), rows.capacity()),
                None => {
                    id.len()
                        + table_growth::<(String, Vec<ContractRow>)>(
                            contracts.len(),
                            contracts.capacity(),
                        )
                        + std::mem::size_of::<ContractRow>()
                }
            };
            let by_id_bytes = match by_id.get(id) {
                Some(set) if set.contains(&provider) => 0,
                Some(set) => {
                    provider_bytes(&provider)
                        + table_growth::<ModelProvider>(set.len(), set.capacity())
                }
                None => {
                    id.len()
                        + table_growth::<(String, HashSet<ModelProvider>)>(
                            by_id.len(),
                            by_id.capacity(),
                        )
                        + provider_bytes(&provider)
                        + table_growth::<ModelProvider>(0, 0)
                }
            };
            visit(rows_bytes.saturating_add(by_id_bytes))?;
            match contracts.get_mut(id) {
                Some(rows) => rows.push(row),
                None => {
                    contracts.insert(id.to_owned(), vec![row]);
                }
            }
            match by_id.get_mut(id) {
                Some(set) => {
                    if !set.contains(&provider) {
                        set.insert(provider.clone());
                    }
                }
                None => {
                    let mut set = HashSet::default();
                    set.insert(provider.clone());
                    by_id.insert(id.to_owned(), set);
                }
            }
            Ok(())
        };
        if let Some(payload) = decoded.collection_flows() {
            for (index, fact) in payload.flows.iter().enumerate() {
                add(
                    &fact.callable,
                    ContractRow::CollectionFlow(shard_index, index),
                )?;
            }
        }
        if let Some(payload) = decoded.deferred_yields() {
            for (index, fact) in payload.yields.iter().enumerate() {
                add(
                    &fact.factory,
                    ContractRow::DeferredYield(shard_index, index),
                )?;
            }
        }
        if let Some(payload) = decoded.conditional_type_refinements() {
            for (index, fact) in payload.refinements.iter().enumerate() {
                add(
                    &fact.payload.callable,
                    ContractRow::ConditionalRefinement(shard_index, index),
                )?;
            }
        }
        if let Some(payload) = decoded.callable_values() {
            for (index, coverage) in payload.coverage.iter().enumerate() {
                add(
                    &coverage.callable,
                    ContractRow::CallableCoverage(shard_index, index),
                )?;
            }
            for (index, fact) in payload.facts.iter().enumerate() {
                let id = match &fact.payload {
                    CsmiCallableValuesPayload::ReturnedCallable { callable, .. }
                    | CsmiCallableValuesPayload::CallbackInvocation { callable, .. } => callable,
                };
                add(id, ContractRow::CallableValue(shard_index, index))?;
            }
        }
        Ok(())
    }

    pub(super) fn retained_bytes(&self) -> u64 {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::default();
        heap.map(&self.providers);
        for (provider, contracts) in &self.providers {
            heap.add(provider.pack_id.capacity());
            heap.add(provider.pack_version.capacity());
            heap.add(provider.pack_digest.capacity());
            heap.map(&contracts.rows);
            for (id, rows) in &contracts.rows {
                heap.add(id.capacity());
                heap.vec(rows);
            }
        }
        heap.map(&self.by_id);
        for (id, providers) in &self.by_id {
            heap.add(id.capacity());
            heap.hash_set(providers);
            for provider in providers {
                heap.add(
                    provider.pack_id.capacity()
                        + provider.pack_version.capacity()
                        + provider.pack_digest.capacity(),
                );
            }
        }
        heap.total() as u64
    }

    pub fn signature<E>(
        &self,
        active: &ResolvedActiveSemanticModels,
        id: &str,
        provider: &ModelProvider,
        visit: &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<Option<DeclarationContractSignature>, E> {
        let Some(contracts) = self.providers.get(provider) else {
            return Ok(None);
        };
        if !contracts.complete {
            return Ok(None);
        }
        self.signature_rows(active, id, contracts, false, visit)
    }

    pub(super) fn decoded_providers(&self, id: &str) -> impl Iterator<Item = &ModelProvider> {
        self.by_id.get(id).into_iter().flatten()
    }

    pub(super) fn decoded_signature<E>(
        &self,
        active: &ResolvedActiveSemanticModels,
        id: &str,
        provider: &ModelProvider,
        visit: &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<DeclarationContractSignature, E> {
        let Some(contracts) = self.providers.get(provider) else {
            return Ok(DeclarationContractSignature::default());
        };
        Ok(self
            .signature_rows(active, id, contracts, true, visit)?
            .unwrap_or_default())
    }

    fn signature_rows<E>(
        &self,
        active: &ResolvedActiveSemanticModels,
        id: &str,
        contracts: &ProviderContracts,
        decoded_only: bool,
        visit: &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<Option<DeclarationContractSignature>, E> {
        let mut signature = DeclarationContractSignature::default();
        for row in contracts.rows.get(id).into_iter().flatten() {
            visit()?;
            let shard = match *row {
                ContractRow::CollectionFlow(shard, _)
                | ContractRow::DeferredYield(shard, _)
                | ContractRow::ConditionalRefinement(shard, _)
                | ContractRow::CallableValue(shard, _)
                | ContractRow::CallableCoverage(shard, _) => shard,
            };
            if active.shards[shard].decoded.is_none() {
                if decoded_only {
                    continue;
                }
                return Ok(None);
            }
            match *row {
                ContractRow::CollectionFlow(shard, index) => {
                    let fact = &active.shards[shard]
                        .decoded
                        .as_ref()
                        .unwrap()
                        .collection_flows()
                        .unwrap()
                        .flows[index];
                    signature.add_collection_flow(fact);
                }
                ContractRow::DeferredYield(shard, index) => {
                    let fact = &active.shards[shard]
                        .decoded
                        .as_ref()
                        .unwrap()
                        .deferred_yields()
                        .unwrap()
                        .yields[index];
                    signature.add_deferred_yield(fact);
                }
                ContractRow::ConditionalRefinement(shard, index) => {
                    let fact = &active.shards[shard]
                        .decoded
                        .as_ref()
                        .unwrap()
                        .conditional_type_refinements()
                        .unwrap()
                        .refinements[index];
                    signature.add_refinement(fact);
                }
                ContractRow::CallableCoverage(shard, index) => {
                    let coverage = &active.shards[shard]
                        .decoded
                        .as_ref()
                        .unwrap()
                        .callable_values()
                        .unwrap()
                        .coverage[index];
                    signature.add_callable_value_coverage(coverage.clone());
                }
                ContractRow::CallableValue(shard, index) => {
                    let fact = &active.shards[shard]
                        .decoded
                        .as_ref()
                        .unwrap()
                        .callable_values()
                        .unwrap()
                        .facts[index];
                    signature.add_callable_value(fact.payload.clone());
                }
            }
        }
        Ok(Some(signature))
    }
}

/// One dominance-and-contract decision for the selected raw owner posting.
/// Single-provider callers cannot join and do not allocate or read contracts.
#[doc(hidden)]
pub fn authored_owner_representative_with_contracts<E>(
    records: &[ActivatedSemanticModelRecord<TypeFact>],
    contracts: impl FnMut(
        &ModelProvider,
        &mut dyn FnMut() -> Result<(), E>,
    ) -> Result<Option<DeclarationContractSignature>, E>,
    visit: &mut dyn FnMut() -> Result<(), E>,
    dominance_visits: &mut usize,
) -> Result<Option<usize>, E> {
    let Some(first) = records.first() else {
        return Ok(None);
    };
    if !records.iter().any(|other| {
        first.shard.manifest.pack_id != other.shard.manifest.pack_id
            || first.shard.manifest.version != other.shard.manifest.version
            || first.shard.manifest.semantic_sha256 != other.shard.manifest.semantic_sha256
    }) || records.iter().any(|record| {
        record.shard.extraction().is_some()
            || !record
                .shard
                .guard_proves_applicable(record.record.guard.as_ref())
    }) {
        return Ok(None);
    }
    // Runtime bases abstain when absent; every explicit claim must agree.
    let mut bases = None;
    for record in records {
        visit()?;
        if let Some(claim) = &record.record.runtime_bases {
            if bases.is_some_and(|previous| previous != claim) {
                return Ok(None);
            }
            bases = Some(claim);
        }
    }
    let mut ordered = (0..records.len()).collect::<Vec<_>>();
    let key = |index: usize| {
        let manifest = &records[index].shard.manifest;
        (
            &manifest.pack_id,
            &manifest.version,
            &manifest.semantic_sha256,
        )
    };
    ordered.sort_by(|&left, &right| key(left).cmp(&key(right)));
    if 1 + ordered
        .windows(2)
        .filter(|pair| key(pair[0]) != key(pair[1]))
        .count()
        > usize::from(u16::MAX) + 1
    {
        return Ok(None);
    }
    let facts = ordered
        .iter()
        .map(|&index| records[index].record.as_ref())
        .collect::<Vec<_>>();
    let Ok(representative) =
        brokk_bifrost_semantic_model::analyzer::semantic_model::authored_owner_representative(
            &facts,
            &mut || {
                visit()?;
                *dominance_visits += 1;
                Ok(())
            },
        )?
    else {
        return Ok(None);
    };
    let mut providers = ordered
        .iter()
        .map(|&index| {
            let manifest = &records[index].shard.manifest;
            ModelProvider {
                pack_id: manifest.pack_id.clone(),
                pack_version: manifest.version.clone(),
                pack_digest: manifest.semantic_sha256.clone(),
            }
        })
        .collect::<Vec<_>>();
    providers.dedup();
    if !declaration_contracts_agree(&providers, contracts, visit)? {
        return Ok(None);
    }
    Ok(Some(ordered[representative]))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_visits_propagate_and_provider_limit_precedes_pairs() {
        use super::super::*;
        use brokk_bifrost_semantic_model::analyzer::semantic_model::{
            CompilerOptions, SourceFormat, compile_source,
        };
        use std::sync::Arc;
        let compiled = compile_source(
            SourceFormat::Json,
            br#"{
  "schema_version": 2,
  "pack_id": "acme.widget",
  "version": "1.2.0",
  "producer": { "name": "artifact-scanner", "version": "2.0.0" },
  "language": "java",
  "ecosystem": "maven",
  "compatibility": {
    "bifrost": ">=0.8.0, <1.0.0",
    "toolchains": [{ "name": "jdk", "requirement": ">=17.0.0" }]
  },
  "provenance": {
    "source": "https://repo.example/acme/widget-1.2.0.jar",
    "revision": "sha256:example"
  },
  "license": "Apache-2.0",
  "completeness": "complete",
  "safety": { "generated_code_only": false, "review_required": false },
  "shards": [{
    "id": "declarations.widget",
    "activation": [{
      "package": { "name": "com.acme:widget", "version": ">=1.0.0, <2.0.0" },
      "targets": ["jvm"],
      "configurations": ["release"]
    }],
    "payload": {
      "kind": "declaration_facts",
      "types": [{
        "id": "type.widget",
        "name": "com.acme.Widget",
        "type_kind": "class",
        "visibility": "public",
        "type_parameters": ["t"],
        "hierarchy": [{
          "hierarchy_kind": "extends",
          "target": { "kind": "named", "name": "java.lang.Object" }
        }],
        "aliases": ["com.acme.LegacyWidget"],
        "extension_surfaces": ["com.acme.WidgetExtensions"],
        "locator": {
          "kind": "artifact",
          "path": "com/acme/Widget.class",
          "symbol": "com.acme.Widget"
        }
      }],
      "members": [{
        "id": "member.widget.create",
        "owner": "type.widget",
        "name": "create",
        "member_kind": "method",
        "visibility": "public",
        "signature": {
          "parameters": [{
            "name": "input",
            "type": { "kind": "named", "name": "java.lang.String" }
          }],
          "returns": { "kind": "named", "name": "com.acme.Widget" }
        },
        "aliases": [],
        "locator": {
          "kind": "artifact",
          "path": "com/acme/Widget.class",
          "symbol": "create(java.lang.String)"
        }
      }],
      "relations": [{
        "id": "relation.widget.navigation",
        "relation_kind": "navigates_to",
        "from": "member.widget.create",
        "to": "type.widget"
      }]
    }
  }]
}"#,
            &CompilerOptions::default(),
        )
        .unwrap();
        let manifest = Arc::new(compiled.manifest);
        let metadata = ActiveSemanticModelShardMetadata {
            hidden_ids: None,
            standard_library_selection: None,
            approximation: None,
            assumed_rust_toolchain: false,
            descriptor: manifest.shards[0].clone(),
            manifest,
            selectors: Vec::new(),
            row_store: None,
            has_callable_values: false,
            source_kind: CatalogPackSourceKind::Installed,
            source_id: "fixture".into(),
            matched_evidence: SemanticModelActivationEvidence {
                authored_block: None,
                language: "java".into(),
                ecosystem: "maven".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                verified_raw_artifacts: Vec::new(),
                production_input_digest: None,
            },
            matching_evidence: Vec::new(),
            evidence_rank: EvidenceRank::Language,
            source_rank: 0,
            extraction_deferred: false,
        };
        let fact: TypeFact = serde_json::from_value(serde_json::json!({
            "id": "type.example.Owner", "name": "example.Owner", "type_kind": "class", "visibility": "public",
            "locator": {"kind": "artifact", "path": "example.rs", "symbol": "example.Owner"}
        })).unwrap();
        let fact = Arc::new(fact);
        let record = |i: usize| {
            let mut metadata = metadata.clone();
            Arc::make_mut(&mut metadata.manifest).pack_id = format!("provider.{i:05}");
            ActivatedSemanticModelRecord::new(
                Arc::clone(&fact),
                Arc::new(ActiveSemanticModelShard {
                    metadata: Arc::new(metadata),
                    decoded: None,
                }),
            )
        };
        let records = [record(0), record(1)];
        let mut visits = 0;
        let result = authored_owner_representative_with_contracts(
            &records,
            |_, _| Ok(None),
            &mut || {
                visits += 1;
                if visits == 3 { Err("stop") } else { Ok(()) }
            },
            &mut 0,
        );
        assert_eq!(result, Err("stop"));
        assert_eq!(visits, 3);
        // A cached claimant replays the original non-dominance visits, but
        // the pair comparisons were only performed by the first claimant.
        #[derive(Debug)]
        struct Stop;
        impl From<FamilyOpen> for Stop {
            fn from(_: FamilyOpen) -> Self {
                Stop
            }
        }
        let records = (0..4).map(record).collect::<Vec<_>>();
        let mut active = ResolvedActiveSemanticModels::default();
        for record in &records {
            let manifest = &record.shard.manifest;
            active.indexes.declaration_contracts.providers.insert(
                ModelProvider {
                    pack_id: manifest.pack_id.clone(),
                    pack_version: manifest.version.clone(),
                    pack_digest: manifest.semantic_sha256.clone(),
                },
                ProviderContracts {
                    rows: HashMap::default(),
                    complete: true,
                },
            );
        }
        let mut group = TypeDeclarationGroup {
            multiple_providers: true,
            selected: Some(Arc::clone(&fact)),
            records,
            join: None,
        };
        let claimant = group.records[0].clone();
        let mut counts = Vec::new();
        for _ in 0..3 {
            let mut count = 0;
            assert!(
                active
                    .type_declaration_admitted_in_group(&claimant, &mut group, &mut || {
                        count += 1;
                        Ok::<_, Stop>(())
                    })
                    .unwrap()
            );
            counts.push(count);
        }
        assert!(group.join.unwrap().0);
        let dominance = 4 * 3 / 2 + 4;
        assert_eq!(counts[0] - counts[1], dominance);
        assert_eq!(counts[1], counts[2]);
        assert!(
            active
                .type_declaration_admitted_after_group_scan(&claimant, &mut group, &mut || Err::<
                    (),
                    _,
                >(
                    Stop
                ))
                .is_err()
        );
        let records = (0..=usize::from(u16::MAX) + 1)
            .map(record)
            .collect::<Vec<_>>();
        let mut visits = 0;
        let result = authored_owner_representative_with_contracts(
            &records,
            |_, _| Ok::<_, ()>(None),
            &mut || {
                visits += 1;
                Ok(())
            },
            &mut 0,
        );
        assert_eq!(result, Ok(None));
        assert_eq!(visits, records.len());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16490: an abstaining first contract must not hide disagreement between later explicit claims"
    )]
    fn abstaining_first_contract_does_not_hide_later_disagreement() {
        let providers = ["a", "b", "c"].map(|name| ModelProvider {
            pack_id: name.into(),
            pack_version: "1".into(),
            pack_digest: name.into(),
        });
        let signatures = [None, Some("fixture.Root"), Some("fixture.Base")].map(|base| {
            DeclarationContractSignature {
                runtime_bases: base.map(|name| {
                    vec![TypeRef::Named {
                        name: name.into(),
                        arguments: vec![],
                        nullable: false,
                    }]
                }),
                ..Default::default()
            }
        });
        assert!(
            !declaration_contracts_agree(
                &providers,
                |provider, _visit| {
                    let index = providers
                        .iter()
                        .position(|candidate| candidate == provider)
                        .unwrap();
                    Ok::<_, std::convert::Infallible>(Some(signatures[index].clone()))
                },
                &mut || Ok(())
            )
            .unwrap()
        );
    }
}
