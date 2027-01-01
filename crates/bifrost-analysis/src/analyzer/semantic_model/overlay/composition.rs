//! Activation-local composition of artifact structure and curated semantics.

use super::*;
pub use crate::analyzer::store::semantic_composition::{
    ComposedGroup, CompositionGroupKey, GroupSidecar, JoinedOwnerSidecar, RepresentativeIdentity,
    SemanticModelCompositionDiagnostic,
};
mod decoded;
mod rows;
use crate::analyzer::store::active_models::FamilyRows;
pub use crate::analyzer::store::active_models::{
    DeclarationContractBatch, DeclarationContractSignature,
};
use crate::analyzer::store::active_models::{
    authored_owner_representative_with_contracts, declaration_contracts_agree,
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogError;
pub(super) use decoded::SelectedDecodedReads;
#[cfg(test)]
pub(super) use rows::CONTRACTS;
pub use rows::RowCompositionReads;
#[cfg(test)]
pub(super) use rows::SEARCH_OWNER_IDS_FOR_GROUPS;
pub(super) use rows::{CompositionScopeIdentity, GroupInput, GroupProjection, admits_row_relation};
type ReadResult<T> = Result<T, CatalogError>;

fn check_composition_cancellation(
    cancellation: Option<&crate::CancellationToken>,
) -> ReadResult<()> {
    if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
        return Err(CatalogError::Cancelled);
    }
    Ok(())
}

use crate::analyzer::semantic_model::{
    ActivatedSemanticModelRecord, CompiledProcedureSummary, ModelProvider,
    ProcedureSummaryMemberKey, SemanticModelProvenance,
};

fn admits_defining_owner(
    defining: Option<&SemanticModelProvenance>,
    provider: &ModelProvider,
    extraction: Option<&crate::analyzer::semantic_model::ArtifactExtraction>,
) -> bool {
    defining.is_none_or(|defining| {
        (defining.extraction.is_some() && extraction.is_none())
            || ModelProvider::from(defining) == *provider
    })
}

/// Reads outside one alias group. The decoded and catalog implementations
/// apply the same selection rules before returning records.
pub trait CompositionReads {
    fn all_type_records_with_id(
        &self,
        id: &str,
    ) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>>;
    fn types_with_id(&self, id: &str) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>> {
        Ok(
            crate::analyzer::store::active_models::resolve_records(FamilyRows::complete(
                self.all_type_records_with_id(id)?,
            ))
            .records,
        )
    }
    fn types_named(&self, name: &str) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>>;
    fn all_member_records_with_id(
        &self,
        id: &str,
    ) -> ReadResult<Vec<ActivatedSemanticModelRecord<MemberFact>>>;
    fn members_with_id(
        &self,
        id: &str,
    ) -> ReadResult<Vec<ActivatedSemanticModelRecord<MemberFact>>> {
        Ok(
            crate::analyzer::store::active_models::resolve_records(FamilyRows::complete(
                self.all_member_records_with_id(id)?,
            ))
            .records,
        )
    }
    fn procedure_summaries_for_member(
        &self,
        key: ProcedureSummaryMemberKey<'_>,
    ) -> ReadResult<Vec<Arc<CompiledProcedureSummary>>>;

    /// Attached declaration contracts of one provider's declaration. `None`
    /// means the reader cannot prove the contract set, so the caller must not
    /// join the declaration.
    fn declaration_contracts(
        &self,
        _id: &str,
        _provider: &ModelProvider,
    ) -> ReadResult<Option<DeclarationContractSignature>> {
        Ok(None)
    }
}

/// Derive endpoint identity from owners alone. No member or relation is composed.
pub fn representative_identity(
    owners: &[&SemanticModelSymbol],
    active: &(impl CompositionReads + ?Sized),
) -> ReadResult<RepresentativeIdentity> {
    let mut result = RepresentativeIdentity {
        representative_id: None,
        replacements: Vec::new(),
        composed: false,
        disagreement: false,
    };
    let artifacts = owners
        .iter()
        .copied()
        .filter(|s| s.provenance.extraction.is_some())
        .collect::<Vec<_>>();
    let Some(first_symbol) = artifacts.first() else {
        return Ok(result);
    };
    if owners.len() == 1 {
        return Ok(result);
    }
    let mut scopes = HashSet::default();
    if artifacts.iter().all(|s| {
        s.provenance
            .activation
            .matched_evidence
            .artifact_sha256
            .as_deref()
            .is_some_and(|digest| {
                scopes.insert(digest);
                true
            })
    }) && scopes.len() > 1
    {
        return Ok(result);
    }
    let first = active
        .all_type_records_with_id(&first_symbol.id)?
        .into_iter()
        .find(|r| r.shard.manifest.semantic_sha256 == first_symbol.provenance.pack_digest)
        .expect("overlay owner comes from an active type");
    for symbol in &artifacts {
        result.disagreement |= active
            .all_type_records_with_id(&symbol.id)?
            .iter()
            .any(|other| {
                other.shard.extraction().is_some()
                    && if jvm_record_pair(&first, other) {
                        !owner_structure_agrees(
                            &effective_claims(first.record.as_ref(), &first.shard),
                            &effective_claims(other.record.as_ref(), &other.shard),
                        )
                    } else {
                        !owner_structure_agrees(&first.record, &other.record)
                    }
            });
    }
    if result.disagreement {
        return Ok(result);
    }
    result.composed = true;
    result.representative_id = Some(first_symbol.id.clone());
    result.replacements = owners
        .iter()
        .filter(|s| !std::ptr::eq(**s, *first_symbol))
        .map(|s| (s.id.clone(), first_symbol.id.clone()))
        .collect();
    Ok(result)
}

/// The symbol merge of one alias group, without relations. Search needs only
/// these; a full `ComposedGroup` adds the rewritten relations.
pub(super) struct ComposedSymbols {
    pub(super) symbols: Vec<SemanticModelSymbol>,
    source_indices: Vec<usize>,
    diagnostics: Vec<SemanticModelCompositionDiagnostic>,
    joined_owners: Vec<JoinedOwnerSidecar>,
    representative: RepresentativeIdentity,
}

impl ComposedSymbols {
    fn with_relations(self, relations: Vec<(usize, SemanticModelRelation)>) -> ComposedGroup {
        ComposedGroup {
            symbols: self.symbols,
            source_indices: self.source_indices,
            // Round-trip through boxed slices so retained vectors have no spare slots.
            relations: relations.into_boxed_slice().into_vec(),
            sidecar: self
                .diagnostics
                .into_iter()
                .map(GroupSidecar::Diagnostic)
                .chain(
                    self.joined_owners
                        .into_iter()
                        .map(|owner| GroupSidecar::JoinedOwner(Box::new(owner))),
                )
                .collect(),
            representative: self.representative,
        }
    }
}

/// The selected type declarations of one (realm, ID), from the raw read.
/// Composition decisions use this set, never the declarations that happen to
/// sit in the current alias group.
fn realm_type_records(
    active: &(impl CompositionReads + ?Sized),
    id: &str,
    realm: &str,
) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>> {
    Ok(active
        .all_type_records_with_id(id)?
        .into_iter()
        .filter(|record| {
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &record.shard.manifest.language,
            ) == realm
        })
        .collect())
}

/// Whether the selected declarations of one same-ID group can join under the
/// Python identity rule. `rows` must belong to one realm. Non-joinable groups publish through master's ranked
/// path and composition leaves them alone.
pub(super) fn same_id_owner_group_joins(
    active: &ResolvedActiveSemanticModels,
    id: &str,
    rows: &[crate::analyzer::store::active_models::ActivatedSemanticModelRecord<TypeFact>],
) -> ReadResult<bool> {
    // Fewer than two distinct providers can never produce a JoinedOwner.
    if !multiple_record_providers(rows) {
        return Ok(false);
    }
    let providers = record_provider_set(rows);
    let realm = rows.first().map(|row| {
        brokk_bifrost_core::analyzer::model::semantic_pack_realm(&row.shard.manifest.language)
    });
    Ok(authored_owner_join(
        &providers,
        rows,
        |provider| {
            active.declaration_contract_signature(id, provider, &mut || {
                check_composition_cancellation(
                    crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
                )
            })
        },
        || {
            let mut members = active.activation_owned().all_member_records_with_id(id);
            Ok(members.rows.any(|row| {
                Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &row.shard.manifest.language,
                )) == realm
            }))
        },
    )?
    .is_some())
}

/// Join proof over the current projection so batched owner/member records are reused.
/// `rows` must belong to one realm.
fn row_same_id_owner_group_joins(
    reads: &(impl CompositionReads + ?Sized),
    id: &str,
    rows: &[ActivatedSemanticModelRecord<TypeFact>],
) -> ReadResult<bool> {
    if !multiple_record_providers(rows) {
        return Ok(false);
    }
    let providers = record_provider_set(rows);
    let realm = rows.first().map(|row| {
        brokk_bifrost_core::analyzer::model::semantic_pack_realm(&row.shard.manifest.language)
    });
    Ok(authored_owner_join(
        &providers,
        rows,
        |provider| reads.declaration_contracts(id, provider),
        || {
            Ok(reads.all_member_records_with_id(id)?.iter().any(|row| {
                Some(brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &row.shard.manifest.language,
                )) == realm
            }))
        },
    )?
    .is_some())
}

/// The unselected publication decision shared by eager and row projections.
/// Only a proved join retains provider partitions; every refused group uses
/// the baseline ranked declaration surface before composition.
pub(super) fn owner_declaration_families(
    active: &ResolvedActiveSemanticModels,
    id: &str,
    rows: Vec<ActivatedSemanticModelRecord<TypeFact>>,
) -> ReadResult<Vec<(String, SemanticModelMatch<TypeFact>)>> {
    partition_by_realm(rows, |rows| {
        if multiple_record_providers(&rows) && same_id_owner_group_joins(active, id, &rows)? {
            Ok(provider_declaration_families(rows))
        } else {
            Ok(ranked_declaration_families(rows))
        }
    })
}

// Preserve the original allocation on the common single-realm path.
fn partition_by_realm<T, U>(
    rows: Vec<ActivatedSemanticModelRecord<T>>,
    mut publish: impl FnMut(Vec<ActivatedSemanticModelRecord<T>>) -> ReadResult<Vec<U>>,
) -> ReadResult<Vec<U>> {
    let realm = |row: &ActivatedSemanticModelRecord<T>| {
        brokk_bifrost_core::analyzer::model::semantic_pack_realm(&row.shard.manifest.language)
            .to_owned()
    };
    if rows.first().is_none_or(|first| {
        rows.iter().all(|row| {
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(&row.shard.manifest.language)
                == brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &first.shard.manifest.language,
                )
        })
    }) {
        return publish(rows);
    }
    let mut groups: Vec<(String, Vec<_>)> = Vec::new();
    for row in rows {
        let key = realm(&row);
        let index = groups
            .iter()
            .position(|(realm, _)| *realm == key)
            .unwrap_or_else(|| {
                groups.push((key, Vec::new()));
                groups.len() - 1
            });
        groups[index].1.push(row);
    }
    let mut result = Vec::new();
    for (_, rows) in groups {
        result.extend(publish(rows)?);
    }
    Ok(result)
}

/// A member's provider copies are needed only when at least one of its
/// owners actually joins. Otherwise member IDs retain their baseline ranked
/// publication, including pack-local IDs reused under unrelated owners.
#[derive(Default)]
pub(super) struct MemberPublication {
    owners: std::cell::RefCell<HashMap<String, HashMap<String, bool>>>,
}

fn multiple_record_providers<T>(records: &[ActivatedSemanticModelRecord<T>]) -> bool {
    records.first().is_some_and(|first| {
        records.iter().any(|other| {
            first.shard.manifest.pack_id != other.shard.manifest.pack_id
                || first.shard.manifest.version != other.shard.manifest.version
                || first.shard.manifest.semantic_sha256 != other.shard.manifest.semantic_sha256
        })
    })
}

fn ranked_declaration_families<T: Eq + Clone>(
    rows: Vec<ActivatedSemanticModelRecord<T>>,
) -> Vec<(String, SemanticModelMatch<T>)> {
    matches_by_family(with_artifact_declarations(
        resolve_records(FamilyRows::complete(rows.clone())),
        rows.into_iter(),
    ))
}

fn provider_declaration_families<T: Eq + Clone>(
    rows: Vec<ActivatedSemanticModelRecord<T>>,
) -> Vec<(String, SemanticModelMatch<T>)> {
    // Providers keep their first publication position: the owners, and the
    // hierarchy relations that follow them, must not take hash order.
    let mut providers: Vec<(ModelProvider, Vec<_>)> = Vec::new();
    for row in rows {
        let provider = record_provider(&row);
        match providers.iter_mut().find(|(known, _)| *known == provider) {
            Some((_, rows)) => rows.push(row),
            None => providers.push((provider, vec![row])),
        }
    }
    providers
        .into_iter()
        .flat_map(|(_, rows)| ranked_declaration_families(rows))
        .collect()
}

pub(super) fn member_declaration_families(
    active: &ResolvedActiveSemanticModels,
    rows: Vec<ActivatedSemanticModelRecord<MemberFact>>,
    publication: &MemberPublication,
) -> ReadResult<Vec<(String, SemanticModelMatch<MemberFact>)>> {
    publication.families(rows, |realm, owner| {
        let records = active.activation_owned().all_type_records_with_id(owner);
        let rows = records
            .rows
            .filter(|row| {
                brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &row.shard.manifest.language,
                ) == realm
            })
            .collect::<Vec<_>>();
        same_id_owner_group_joins(active, owner, &rows)
    })
}

impl MemberPublication {
    pub(super) fn families(
        &self,
        rows: Vec<ActivatedSemanticModelRecord<MemberFact>>,
        mut owner_joins: impl FnMut(&str, &str) -> ReadResult<bool>,
    ) -> ReadResult<Vec<(String, SemanticModelMatch<MemberFact>)>> {
        partition_by_realm(rows, |rows| {
            // Fewer than two providers cannot produce a JoinedOwner. Keep the
            // common single-provider path allocation- and lookup-free here.
            if !multiple_record_providers(&rows)
                || rows.iter().any(|row| row.shard.extraction().is_some())
            {
                return Ok(ranked_declaration_families(rows));
            }
            for row in &rows {
                let realm = brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                    &row.shard.manifest.language,
                );
                let cached = self
                    .owners
                    .borrow()
                    .get(realm)
                    .and_then(|owners| owners.get(row.record.owner.as_str()))
                    .copied();
                let joined = match cached {
                    Some(joined) => joined,
                    None => {
                        let joined = owner_joins(realm, &row.record.owner)?;
                        self.owners
                            .borrow_mut()
                            .entry(realm.to_owned())
                            .or_default()
                            .insert(row.record.owner.clone(), joined);
                        joined
                    }
                };
                if joined {
                    return Ok(provider_declaration_families(rows));
                }
            }
            Ok(ranked_declaration_families(rows))
        })
    }
}

struct DecodedCompositionReads<'a> {
    active: &'a ResolvedActiveSemanticModels,
    language: &'a str,
    rows: Option<RowCompositionReads<'a>>,
}

impl<'a> DecodedCompositionReads<'a> {
    fn new(
        active: &'a ResolvedActiveSemanticModels,
        language: &'a str,
        rows: Option<&RowCompositionReads<'a>>,
    ) -> Self {
        Self {
            active,
            language,
            rows: rows.map(|rows| rows.for_language(language)),
        }
    }
}

/// Match the active set's backing choice once per build. Language scopes are
/// then prepared once per language, rather than scanning shards for each group.
fn mixed_composition_rows(
    active: &ResolvedActiveSemanticModels,
) -> Option<RowCompositionReads<'_>> {
    active
        .source_reader
        .as_ref()
        .filter(|_| active.shards.iter().any(|shard| shard.decoded.is_none()))
        .map(|_| RowCompositionReads::activation_only(active, &[], &[]))
}
impl CompositionReads for DecodedCompositionReads<'_> {
    fn all_type_records_with_id(
        &self,
        id: &str,
    ) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>> {
        if let Some(rows) = &self.rows {
            return rows.all_type_records_with_id(id);
        }
        let records = self.active.all_type_records_with_id(id);
        if let Some(open) = records.open_for_language(self.language) {
            return Err(CatalogError::FamilyOpen(open));
        }
        Ok(records
            .rows
            .filter(|r| r.shard.manifest.language == self.language)
            .collect())
    }
    fn types_named(&self, name: &str) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>> {
        if let Some(rows) = &self.rows {
            return rows.types_named(name);
        }
        let records = self.active.all_type_records_named(name);
        if let Some(open) = records.open_for_language(self.language) {
            return Err(CatalogError::FamilyOpen(open));
        }
        Ok(
            crate::analyzer::store::active_models::resolve_records(FamilyRows::complete(
                records
                    .rows
                    .filter(|r| r.shard.manifest.language == self.language)
                    .collect(),
            ))
            .records,
        )
    }
    fn all_member_records_with_id(
        &self,
        id: &str,
    ) -> ReadResult<Vec<ActivatedSemanticModelRecord<MemberFact>>> {
        if let Some(rows) = &self.rows {
            return rows.all_member_records_with_id(id);
        }
        let records = self.active.all_member_records_with_id(id);
        if let Some(open) = records.open_for_language(self.language) {
            return Err(CatalogError::FamilyOpen(open));
        }
        Ok(records
            .rows
            .filter(|r| r.shard.manifest.language == self.language)
            .collect())
    }
    fn procedure_summaries_for_member(
        &self,
        key: ProcedureSummaryMemberKey<'_>,
    ) -> ReadResult<Vec<Arc<CompiledProcedureSummary>>> {
        if let Some(rows) = &self.rows {
            return rows.procedure_summaries_for_member(key);
        }
        Ok(self
            .active
            .procedure_summaries_for_member_in_language(key)
            .records
            .into_iter()
            .map(|r| r.record)
            .collect())
    }
    fn declaration_contracts(
        &self,
        id: &str,
        provider: &ModelProvider,
    ) -> ReadResult<Option<DeclarationContractSignature>> {
        self.active
            .declaration_contract_signature(id, provider, &mut || {
                check_composition_cancellation(
                    crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
                )
            })
    }
}

fn procedure_owner_names(
    declarations: Vec<ActivatedSemanticModelRecord<TypeFact>>,
    key: ProcedureSummaryMemberKey<'_>,
) -> Vec<String> {
    let realm = brokk_bifrost_core::analyzer::model::semantic_pack_realm(key.language);
    let mut owners = HashSet::default();
    for declaration in declarations {
        if declaration.shard.extraction().is_some()
            && brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &declaration.shard.manifest.language,
            ) == realm
        {
            owners.insert(declaration.record.name.clone());
            owners.extend(declaration.record.aliases.iter().cloned());
        }
    }
    owners.remove(key.owner);
    let mut owners = owners.into_iter().collect::<Vec<_>>();
    owners.sort_unstable();
    owners.push(key.owner.to_owned());
    owners
}

fn select_procedure_summaries(
    records: Vec<ActivatedSemanticModelRecord<CompiledProcedureSummary>>,
    owners: &[String],
    key: ProcedureSummaryMemberKey<'_>,
) -> ReadResult<Vec<Arc<CompiledProcedureSummary>>> {
    use crate::analyzer::semantic::oracle::dispatch::authored_procedure_target_identity_for_pack;
    use crate::analyzer::store::active_models::resolve_procedure_records;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::{
        ProcedureSummaryAcceptance, procedure_claims_agree, procedure_summary_minimum_actual_count,
    };
    let mut candidates = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let target = &record.record.target;
        if key.language == "ruby"
            && record.shard.manifest.schema_version >= brokk_bifrost_semantic_model::analyzer::semantic_model::model::RUBY_MEMBER_DOMAIN_SYMBOLS_MIN_SCHEMA_VERSION
            && let Some((_, _, is_static)) =
                crate::analyzer::semantic::split_ruby_member_domain(&target.symbol)
            && key.ruby_is_static.is_some_and(|domain| domain != is_static)
        {
            continue;
        }
        let (owner, _) = authored_procedure_target_identity_for_pack(
            &record.shard.manifest.language,
            record.shard.manifest.schema_version,
            &target.path,
            &target.symbol,
        )
        .expect("member question has target identity");
        let owner = owners
            .iter()
            .position(|name| name == &owner)
            .expect("question restricts owners");
        if !target.variadic && target.parameter_count == key.parameter_count {
            candidates.push(((0, 0, 0, owner, index), record.clone()));
        }
        let minimum = procedure_summary_minimum_actual_count(target);
        if target.variadic && minimum <= key.parameter_count {
            candidates.push(((1, minimum, 0, owner, index), record.clone()));
        }
        if !target.formals.is_empty() && target.formals.iter().any(|f| f.optional) {
            let minimum = u32::try_from(target.formals.iter().filter(|f| !f.optional).count())
                .expect("validated formal count");
            if minimum <= key.parameter_count && target.parameter_count >= key.parameter_count {
                candidates.push((
                    (2, minimum, target.parameter_count, owner, index),
                    record.clone(),
                ));
            }
        }
    }
    candidates.sort_by_key(|(order, _)| *order);
    Ok(resolve_procedure_records(
        FamilyRows::complete(candidates.into_iter().map(|(_, r)| r)),
        procedure_claims_agree,
        |_, _| ProcedureSummaryAcceptance::Accept(None),
    )
    .records
    .into_iter()
    .map(|r| r.record)
    .collect())
}

fn realm_member_records(
    active: &(impl CompositionReads + ?Sized),
    id: &str,
    realm: &str,
) -> ReadResult<Vec<ActivatedSemanticModelRecord<MemberFact>>> {
    Ok(active
        .all_member_records_with_id(id)?
        .into_iter()
        .filter(|record| {
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &record.shard.manifest.language,
            ) == realm
        })
        .collect())
}

fn sorted_providers(providers: impl IntoIterator<Item = ModelProvider>) -> Vec<ModelProvider> {
    let mut providers = providers.into_iter().collect::<Vec<_>>();
    providers.sort();
    providers.dedup();
    providers
}

fn record_provider_set<T>(records: &[ActivatedSemanticModelRecord<T>]) -> Vec<ModelProvider> {
    let mut providers = records.iter().map(record_provider).collect::<Vec<_>>();
    providers.sort();
    providers.dedup();
    providers
}

/// Capability to clear ambiguity after the whole authored identity posting has
/// been checked. Ordinary single-provider publication never requests one.
struct AuthoredIdentityProof;

impl AuthoredIdentityProof {
    fn clear(&self, provenance: &mut SemanticModelProvenance) {
        provenance.ambiguous = false;
    }
}

fn prove_authored_identity_group<T>(
    providers: &[ModelProvider],
    records: &[ActivatedSemanticModelRecord<T>],
    guard: impl Fn(&T) -> Option<&crate::analyzer::semantic_model::DeclarationGuard>,
    opposite_kind_present: impl FnOnce() -> ReadResult<bool>,
) -> ReadResult<Result<AuthoredIdentityProof, ModelIdentityConflictKind>> {
    if records.is_empty() || providers != record_provider_set(records) {
        return Ok(Err(ModelIdentityConflictKind::UnreconciledContributors));
    }
    if opposite_kind_present()? {
        return Ok(Err(ModelIdentityConflictKind::Kind));
    }
    if records.iter().any(|record| {
        record.shard.extraction().is_some()
            || !record.shard.guard_proves_applicable(guard(&record.record))
    }) {
        return Ok(Err(ModelIdentityConflictKind::GuardUnproven));
    }
    Ok(Ok(AuthoredIdentityProof))
}

/// The full join decides whether publication retains provider partitions or
/// uses ranked families; composition also uses it to authorize a merge.
fn authored_owner_join(
    providers: &[ModelProvider],
    records: &[ActivatedSemanticModelRecord<TypeFact>],
    mut contracts: impl FnMut(&ModelProvider) -> ReadResult<Option<DeclarationContractSignature>>,
    opposite_kind_present: impl FnOnce() -> ReadResult<bool>,
) -> ReadResult<Option<(JoinedAuthoredOwner, AuthoredIdentityProof)>> {
    if providers.len() < 2 {
        return Ok(None);
    }
    let Some(representative) = authored_owner_representative_with_contracts(
        records,
        |provider, _visit| contracts(provider),
        &mut || {
            check_composition_cancellation(
                crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
            )
        },
        &mut 0,
    )?
    else {
        return Ok(None);
    };
    let Ok(proof) = prove_authored_identity_group(
        providers,
        records,
        |record| record.guard.as_ref(),
        opposite_kind_present,
    )?
    else {
        return Ok(None);
    };
    let owned = records
        .iter()
        .map(|record| (record.record.clone(), record_provider(record)))
        .collect::<Vec<_>>();
    let facts = owned
        .iter()
        .map(|(fact, provider)| (fact.as_ref(), provider))
        .collect::<Vec<_>>();
    let joined = joined_authored_owner(&facts, facts[representative])
        .expect("shared owner decision proved representative and provider limits");
    Ok(Some((joined, proof)))
}

fn symbols_have_multiple_providers(symbols: &[SemanticModelSymbol], group: &[usize]) -> bool {
    group.first().is_some_and(|&first| {
        group.iter().any(|&other| {
            let left = &symbols[first].provenance;
            let right = &symbols[other].provenance;
            left.pack_id != right.pack_id
                || left.pack_version != right.pack_version
                || left.pack_digest != right.pack_digest
        })
    })
}

/// Join one authored same-ID owner group. The dominant raw fact is selected by
/// the same helper the projection sites consult; the surviving symbol keeps its
/// own raw fact and receives the other providers only as provenance claims.
fn compose_authored_same_id_owners(
    symbols: &mut [SemanticModelSymbol],
    group: &[usize],
    members_by_owner: &HashMap<String, Vec<usize>>,
    active: &(impl CompositionReads + ?Sized),
    removed: &mut HashSet<usize>,
) -> ReadResult<Vec<JoinedOwnerSidecar>> {
    let mut by_id: HashMap<String, Vec<usize>> = HashMap::default();
    for &index in group {
        if symbols[index].owner_id.is_none() {
            by_id
                .entry(symbols[index].id.clone())
                .or_default()
                .push(index);
        }
    }
    let Some(&first) = group.first() else {
        return Ok(Vec::new());
    };
    let realm = brokk_bifrost_core::analyzer::model::semantic_pack_realm(&symbols[first].language)
        .to_owned();
    let mut sidecars = Vec::new();
    for (id, mut subset) in by_id {
        subset.sort_unstable();
        if !symbols_have_multiple_providers(symbols, &subset) {
            continue;
        }
        let providers = sorted_providers(
            subset
                .iter()
                .map(|&index| ModelProvider::from(&symbols[index].provenance)),
        );
        let member_indices = members_by_owner.get(&id).map(Vec::as_slice).unwrap_or(&[]);
        let records = realm_type_records(active, &id, &realm)?;
        let Some((joined, proof)) = authored_owner_join(
            &providers,
            &records,
            |provider| active.declaration_contracts(&id, provider),
            || Ok(!realm_member_records(active, &id, &realm)?.is_empty()),
        )?
        else {
            continue;
        };
        let rep = subset
            .iter()
            .copied()
            .find(|&index| ModelProvider::from(&symbols[index].provenance) == joined.representative)
            .expect("joined representative is in the group");
        if symbols[rep].python_runtime_bases.is_none() {
            // The full join decision already proved every explicit list agrees.
            // Preserve an explicit empty list as distinct from abstention.
            symbols[rep].python_runtime_bases = records
                .iter()
                .find_map(|record| record.record.runtime_bases.clone());
        }
        proof.clear(&mut symbols[rep].provenance);
        for &other in &subset {
            if other == rep {
                continue;
            }
            removed.insert(other);
            let mut provenance = symbols[other].provenance.clone();
            proof.clear(&mut provenance);
            symbols[rep].semantic_contributors.push(provenance);
            let qualified_name = symbols[other].qualified_name.clone();
            let other_aliases = symbols[other].aliases.clone();
            symbols[rep].aliases.push(qualified_name);
            symbols[rep].aliases.extend(other_aliases);
        }
        symbols[rep].aliases.sort();
        symbols[rep].aliases.dedup();
        let representative = &mut symbols[rep];
        representative
            .aliases
            .retain(|alias| alias != &representative.qualified_name);
        let owner_representative = joined.representative.clone();
        sidecars.push(JoinedOwnerSidecar { symbol_index: rep });
        compose_authored_same_id_members(
            symbols,
            &id,
            &owner_representative,
            member_indices,
            active,
            removed,
        )?;
    }
    Ok(sidecars)
}

/// Clear or join the declaration-layer member rows of one joined owner id.
/// Agreement is decided per (realm, member ID) over every selected declaration
/// from the raw read. A member whose ID is declared outside this owner group,
/// or whose declarations disagree, stays ambiguous even when the group contains
/// only one provider for it.
fn compose_authored_same_id_members(
    symbols: &mut [SemanticModelSymbol],
    owner_id: &str,
    owner_representative: &ModelProvider,
    member_indices: &[usize],
    active: &(impl CompositionReads + ?Sized),
    removed: &mut HashSet<usize>,
) -> ReadResult<()> {
    let mut by_id: HashMap<String, Vec<usize>> = HashMap::default();
    for &index in member_indices {
        by_id
            .entry(symbols[index].id.clone())
            .or_default()
            .push(index);
    }
    for (member_id, mut subset) in by_id {
        subset.sort_unstable();
        let providers = sorted_providers(
            subset
                .iter()
                .map(|&index| ModelProvider::from(&symbols[index].provenance)),
        );
        let realm =
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(&symbols[subset[0]].language);
        let records = realm_member_records(active, &member_id, realm)?;
        let record_providers = record_provider_set(&records);
        let all_in_group = !records.is_empty() && providers == record_providers;
        let same_owner = records.iter().all(|record| record.record.owner == owner_id);
        let proof = match prove_authored_identity_group(
            &providers,
            &records,
            |record| record.guard.as_ref(),
            || Ok(!realm_type_records(active, &member_id, realm)?.is_empty()),
        )? {
            Ok(proof) => proof,
            Err(_cause) => {
                // This includes GuardUnproven for contributor-only members,
                // exactly as for mirrored members. No record is cleared.
                for &index in &subset {
                    symbols[index].provenance.ambiguous = true;
                }
                continue;
            }
        };
        if all_in_group && same_owner && records.len() == 1 {
            for &index in &subset {
                proof.clear(&mut symbols[index].provenance);
            }
            continue;
        }
        if !all_in_group || !same_owner || records.len() < 2 {
            for &index in &subset {
                symbols[index].provenance.ambiguous = true;
            }
            continue;
        }
        // A member merge may drop every copy but one. Every attached
        // collection-flow, deferred-yield, refinement and callable-values
        // claim must be known and equal before that is safe.
        if !declaration_contracts_agree(
            &providers,
            |provider, _visit| active.declaration_contracts(&member_id, provider),
            &mut || {
                check_composition_cancellation(
                    crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
                )
            },
        )? {
            for &index in &subset {
                symbols[index].provenance.ambiguous = true;
            }
            continue;
        }
        // The symmetric authored-member comparator owns correspondence. It is
        // applied to the projected member shapes with the raw declaration
        // locators, never the directional curated-to-artifact wildcard.
        let by_provider = records
            .iter()
            .map(|record| (record_provider(record), &record.record))
            .collect::<HashMap<_, _>>();
        let mut correspondence = true;
        'pairs: for (position, &left) in subset.iter().enumerate() {
            for &right in &subset[position + 1..] {
                let left_provider = ModelProvider::from(&symbols[left].provenance);
                let right_provider = ModelProvider::from(&symbols[right].provenance);
                let (Some(left_fact), Some(right_fact)) = (
                    by_provider.get(&left_provider),
                    by_provider.get(&right_provider),
                ) else {
                    correspondence = false;
                    break 'pairs;
                };
                if !authored_members_correspond(
                    &symbols[left],
                    &symbols[right],
                    &left_fact.locator,
                    &right_fact.locator,
                    active,
                )? {
                    correspondence = false;
                    break 'pairs;
                }
            }
        }
        let adjudication = if correspondence {
            adjudicate_same_id_members(&records)
        } else {
            SameIdMemberAdjudication::Refused(ModelIdentityConflictKind::MemberIdentity)
        };
        match adjudication {
            SameIdMemberAdjudication::Joined(joined) => {
                // The member copy kept must be the owner representative's
                // when that provider declares it, so mirrored members compare
                // like with like and coverage cannot count them as additions.
                let rep = subset
                    .iter()
                    .copied()
                    .find(|&index| {
                        ModelProvider::from(&symbols[index].provenance) == *owner_representative
                    })
                    .or_else(|| {
                        subset.iter().copied().find(|&index| {
                            ModelProvider::from(&symbols[index].provenance) == joined.representative
                        })
                    })
                    .expect("joined member representative is in the group");
                proof.clear(&mut symbols[rep].provenance);
                for &other in &subset {
                    if other == rep {
                        continue;
                    }
                    removed.insert(other);
                    let mut provenance = symbols[other].provenance.clone();
                    proof.clear(&mut provenance);
                    symbols[rep].semantic_contributors.push(provenance);
                    let qualified_name = symbols[other].qualified_name.clone();
                    let other_aliases = symbols[other].aliases.clone();
                    symbols[rep].aliases.push(qualified_name);
                    symbols[rep].aliases.extend(other_aliases);
                }
                symbols[rep].aliases.sort();
                symbols[rep].aliases.dedup();
                let representative = &mut symbols[rep];
                representative
                    .aliases
                    .retain(|alias| alias != &representative.qualified_name);
            }
            SameIdMemberAdjudication::Refused(_) | SameIdMemberAdjudication::NotApplicable => {
                for &index in &subset {
                    symbols[index].provenance.ambiguous = true;
                }
            }
        }
    }
    Ok(())
}

fn finish_symbols(
    mut symbols: Vec<SemanticModelSymbol>,
    removed: HashSet<usize>,
    mut diagnostics: Vec<SemanticModelCompositionDiagnostic>,
    representative: RepresentativeIdentity,
    mut joined_owners: Vec<JoinedOwnerSidecar>,
) -> ComposedSymbols {
    let source_indices: Vec<_> = (0..symbols.len())
        .filter(|i| !removed.contains(i))
        .collect();
    // The sidecar addresses a retained symbol position; composition carries
    // the original source order, so translate once here.
    for owner in &mut joined_owners {
        owner.symbol_index = source_indices
            .iter()
            .position(|&index| index == owner.symbol_index)
            .expect("joined owner remains published");
    }
    let mut index = 0;
    symbols.retain(|_| {
        let keep = !removed.contains(&index);
        index += 1;
        keep
    });
    normalize_diagnostics(&mut diagnostics);
    ComposedSymbols {
        // Round-trip through boxed slices so retained vectors have no spare slots.
        symbols: symbols.into_boxed_slice().into_vec(),
        source_indices: source_indices.into_boxed_slice().into_vec(),
        diagnostics: diagnostics.into_boxed_slice().into_vec(),
        joined_owners: joined_owners.into_boxed_slice().into_vec(),
        representative,
    }
}

#[derive(Debug, Clone)]
pub(super) struct OriginIdentity {
    replacement: Option<String>,
    composed: bool,
}

// Raw IDs are pack-local. Only relation origins use publication qualification;
// external endpoint resolution keeps its existing identity rules.
pub(super) type OriginRewrites = HashMap<String, HashMap<String, OriginIdentity>>;

pub(super) fn record_origin_identities(
    origins: &mut OriginRewrites,
    owners: &[&SemanticModelSymbol],
    identity: &RepresentativeIdentity,
) {
    for owner in owners {
        origins
            .entry(owner.provenance.pack_digest.clone())
            .or_default()
            .insert(
                owner.id.clone(),
                OriginIdentity {
                    replacement: identity
                        .replacements
                        .iter()
                        .rev()
                        .find(|(id, _)| id == &owner.id)
                        .map(|(_, replacement)| replacement.clone()),
                    composed: identity.composed,
                },
            );
    }
}

/// Compose one alias group in pre-composition source order. Provenance travels
/// with each owner, member and relation. Outside reads never inspect another
/// group's composed members.
pub(super) fn compose(
    symbols: Vec<SemanticModelSymbol>,
    relations: Vec<(usize, SemanticModelRelation)>,
    active: &(impl CompositionReads + ?Sized),
    representatives: &HashMap<(String, String), String>,
    composed_owners: &HashSet<(String, String)>,
    origin_identities: &OriginRewrites,
) -> ReadResult<ComposedGroup> {
    Ok(
        compose_symbols(symbols, active)?.with_relations(rewrite_relations(
            relations,
            representatives,
            composed_owners,
            origin_identities,
        )),
    )
}

/// The one symbol merge. Relations never influence it: the full composition and
/// the symbols-only search entry both go through here.
pub(super) fn compose_symbols(
    mut symbols: Vec<SemanticModelSymbol>,
    active: &(impl CompositionReads + ?Sized),
) -> ReadResult<ComposedSymbols> {
    let group = symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.owner_id.is_none())
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let representative = representative_identity(
        &group.iter().map(|&i| &symbols[i]).collect::<Vec<_>>(),
        active,
    )?;
    let mut members_by_owner = HashMap::<String, Vec<usize>>::default();
    for (index, symbol) in symbols.iter().enumerate() {
        if let Some(owner) = &symbol.owner_id {
            members_by_owner
                .entry(owner.clone())
                .or_default()
                .push(index);
        }
    }
    let mut removed = HashSet::default();
    let mut diagnostics = Vec::new();
    let artifacts = group
        .iter()
        .copied()
        .filter(|index| symbols[*index].provenance.extraction.is_some())
        .collect::<Vec<_>>();
    let Some(&selected) = artifacts.first() else {
        // A JoinedOwner needs distinct providers. Keep even the language
        // hook lookup and all join setup off the ordinary single-provider path.
        if !symbols_have_multiple_providers(&symbols, &group) {
            return Ok(finish_symbols(
                symbols,
                removed,
                diagnostics,
                representative,
                Vec::new(),
            ));
        }
        let joined_owners = compose_authored_same_id_owners(
            &mut symbols,
            &group,
            &members_by_owner,
            active,
            &mut removed,
        )?;
        return Ok(finish_symbols(
            symbols,
            removed,
            diagnostics,
            representative,
            joined_owners,
        ));
    };
    if group.len() == 1 {
        return Ok(finish_symbols(
            symbols,
            removed,
            diagnostics,
            representative,
            Vec::new(),
        ));
    }
    // #6542: exact artifact facets are selected by the caller. Two
    // source-bound JDKs (or other exact artifacts) can share an owner name
    // while applying to different source modules. Retain those facets;
    // unscoped lookup stays Conflict and exact lookup can select its own
    // artifact. Activation-wide composition must not erase that selection.
    if !representative.composed {
        if representative.disagreement {
            for &index in &group {
                symbols[index].provenance.ambiguous = true;
            }
        }
        return Ok(finish_symbols(
            symbols,
            removed,
            diagnostics,
            representative,
            Vec::new(),
        ));
    }
    let artifact = &symbols[selected];
    let first = active
        .all_type_records_with_id(&artifact.id)?
        .into_iter()
        .find(|r| r.shard.manifest.semantic_sha256 == artifact.provenance.pack_digest)
        .expect("overlay owner comes from an active type");
    symbols[selected].provenance.ambiguous = false;
    let representative_id = symbols[selected].id.clone();
    for &index in &group {
        if symbols[index].provenance.extraction.is_some() {
            continue;
        }
        let curated = symbols[index].clone();
        let matched = active.types_with_id(&curated.id)?;
        if let Some(record) = matched
            .iter()
            .find(|r| r.shard.manifest.semantic_sha256 == curated.provenance.pack_digest)
        {
            let curated_owner = &record.record;
            let artifact_owner = &first.record;
            for (field, disagrees) in [
                (
                    "type_kind",
                    curated_owner.type_kind != artifact_owner.type_kind,
                ),
                (
                    "type_parameters",
                    !curated_owner.type_parameters.is_empty()
                        && curated_owner.type_parameters != artifact_owner.type_parameters,
                ),
                (
                    "type_parameter_defaults",
                    !curated_owner.type_parameter_defaults.is_empty()
                        && curated_owner.type_parameter_defaults
                            != artifact_owner.type_parameter_defaults,
                ),
                (
                    "hierarchy",
                    !curated_owner.hierarchy.is_empty()
                        && curated_owner.hierarchy != artifact_owner.hierarchy,
                ),
                (
                    "python_runtime_bases",
                    curated_owner.runtime_bases.is_some()
                        && artifact_owner.runtime_bases.is_some()
                        && curated_owner.runtime_bases != artifact_owner.runtime_bases,
                ),
                (
                    "implemented_traits",
                    !curated_owner.implemented_traits.is_empty()
                        && curated_owner.implemented_traits != artifact_owner.implemented_traits,
                ),
                (
                    "generic_trait_impls",
                    !curated_owner.generic_trait_impls.is_empty()
                        && curated_owner.generic_trait_impls != artifact_owner.generic_trait_impls,
                ),
            ] {
                if disagrees {
                    diagnostic(&mut diagnostics, &curated, &representative_id, field);
                }
            }
        }
        fill_semantics(&mut symbols[selected], &curated);
    }

    let mut aliases = symbols[selected].aliases.clone();
    let mut contributors = Vec::new();
    for &index in &group {
        if index == selected {
            continue;
        }
        let symbol = &symbols[index];
        aliases.push(symbol.qualified_name.clone());
        aliases.extend(symbol.aliases.iter().cloned());
        contributors.push(symbol.provenance.clone());
        removed.insert(index);
    }
    aliases.sort();
    aliases.dedup();
    symbols[selected].aliases = aliases;
    symbols[selected].semantic_contributors.extend(contributors);
    // Every member in the identity group is now in one family namespace.
    let owner_ids = group
        .iter()
        .map(|index| symbols[*index].id.clone())
        .collect::<HashSet<_>>();
    let mut members = owner_ids
        .iter()
        .flat_map(|owner| members_by_owner.get(owner).into_iter().flatten().copied())
        .collect::<Vec<_>>();
    members.sort_unstable();
    members.dedup();
    let original_member_owner_ids = symbols
        .iter()
        .map(|symbol| symbol.owner_id.clone())
        .collect::<Vec<_>>();
    // Static form is the shared callable receiver form. Free functions
    // have no receiver regardless of a producer's redundant is_static bit.
    // A curated static method can describe an extracted module function:
    // kind is an authoritative structural field, not correspondence (#6542).
    let mut artifact_families =
        HashMap::<(String, bool, bool, Option<bool>), Vec<usize>>::default();
    for &index in &members {
        if symbols[index].provenance.extraction.is_some() {
            let m = &symbols[index];
            artifact_families
                .entry((
                    m.name.clone(),
                    m.has_receiver(),
                    member_is_callable(m),
                    (m.language == "ruby").then_some(m.is_static),
                ))
                .or_default()
                .push(index);
        }
    }
    for &index in &members {
        symbols[index].owner_id = Some(representative_id.clone());
        let canonical_name = format!(
            "{}.{}",
            symbols[selected].qualified_name, symbols[index].name
        );
        if symbols[index].qualified_name != canonical_name {
            let previous = std::mem::replace(&mut symbols[index].qualified_name, canonical_name);
            symbols[index].aliases.push(previous);
        }
        if symbols[index].language == "ruby"
            && symbols[index].kind == SemanticModelSymbolKind::Method
        {
            let separator = if symbols[index].is_static { "::" } else { "#" };
            let alias = format!(
                "{}{separator}{}",
                symbols[selected].qualified_name, symbols[index].name
            );
            if !symbols[index].aliases.contains(&alias) {
                symbols[index].aliases.push(alias);
            }
        }
        if symbols[index].provenance.extraction.is_some() {
            // #6542: a curated stub can reuse the artifact's local ID.
            // Its structural disagreement is resolved by composition;
            // disagreement between artifact records must remain visible.
            let mut artifacts = active
                .all_member_records_with_id(&symbols[index].id)?
                .into_iter()
                .filter(|r| r.shard.extraction().is_some());
            if let Some(first) = artifacts.next() {
                symbols[index].provenance.ambiguous = !owner_ids.contains(&first.record.owner)
                    || artifacts.any(|other| {
                        !owner_ids.contains(&other.record.owner)
                            || if jvm_record_pair(&first, &other) {
                                !member_declarations_agree(
                                    &effective_claims(first.record.as_ref(), &first.shard),
                                    &effective_claims(other.record.as_ref(), &other.shard),
                                )
                            } else {
                                !member_declarations_agree(&first.record, &other.record)
                            }
                    });
            }
            continue;
        }
        let curated = symbols[index].clone();
        let candidates = artifact_families
            .get(&(
                curated.name.clone(),
                curated.has_receiver(),
                member_is_callable(&curated),
                (curated.language == "ruby").then_some(curated.is_static),
            ))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut corresponding = Vec::new();
        for &candidate in candidates {
            if member_corresponds(&curated, &symbols[candidate], active)? {
                corresponding.push(candidate);
            }
        }
        if corresponding.is_empty() {
            // #6542: owner-present unmatched members are data errors,
            // including missing names/static forms/arity, not silent gaps.
            diagnostic(
                &mut diagnostics,
                &curated,
                &representative_id,
                "signature.parameters",
            );
            continue;
        }
        let original_owner = original_member_owner_ids[index]
            .as_deref()
            .and_then(|id| group.iter().find(|&&owner| symbols[owner].id == id))
            .map(|&owner| &symbols[owner]);
        // An authored `callable_family_complete` claim covers every callable
        // with the member's exact owner, name, receiver form and declared
        // arity. Composition keeps it on the artifact member only when the
        // claim names that same declaration: the artifact's family of that
        // shape holds exactly the one member the curated record corresponds
        // to, and the original structured owner and member paths agree, which
        // excludes aliases and reexports. The rule is language-neutral: a
        // Rust free function (#10045) and a Java method a collection-flow
        // pack certifies (#10989) meet it the same way.
        let mut arity_family = candidates
            .iter()
            .copied()
            .filter(|&candidate| same_declared_arity(&curated, &symbols[candidate]));
        let preserve_authored_family = curated.callable_family_complete
            && curated.structured_signature.is_some()
            && corresponding.len() == 1
            && arity_family.next() == Some(corresponding[0])
            && arity_family.next().is_none()
            && original_owner.is_some_and(|owner| {
                owner
                    .pre_composition_qualified_name
                    .as_deref()
                    .unwrap_or(&owner.qualified_name)
                    == symbols[selected]
                        .pre_composition_qualified_name
                        .as_deref()
                        .unwrap_or(&symbols[selected].qualified_name)
            })
            && corresponding.iter().all(|&candidate| {
                let generated = &symbols[candidate];
                generated.structured_signature.is_some()
                    && curated
                        .pre_composition_qualified_name
                        .as_deref()
                        .unwrap_or(&curated.qualified_name)
                        == generated
                            .pre_composition_qualified_name
                            .as_deref()
                            .unwrap_or(&generated.qualified_name)
            });
        // member_corresponds above establishes normalized signature identity.
        // Original structured owner/member paths exclude aliases and reexports.
        for &artifact_index in &corresponding {
            let artifact = &mut symbols[artifact_index];
            structural_diagnostics(&curated, artifact, active, &mut diagnostics)?;
            fill_semantics(artifact, &curated);
            if preserve_authored_family
                && symbol_exhaustion_allowed(&curated)
                && symbol_exhaustion_allowed(artifact)
                && authored_family_survives(
                    artifact.provenance.activation.approximation,
                    curated.callable_family_target_independent,
                )
            {
                artifact.callable_family_complete = true;
            }
            artifact
                .semantic_contributors
                .push(curated.provenance.clone());
            artifact.aliases.extend(curated.aliases.iter().cloned());
            artifact.aliases.push(curated.qualified_name.clone());
            artifact.aliases.sort();
            artifact.aliases.dedup();
        }
        check_flow_agreement(
            &symbols[selected].qualified_name,
            &curated,
            &corresponding,
            &symbols,
            active,
            &mut diagnostics,
        )?;
        removed.insert(index);
    }
    Ok(finish_symbols(
        symbols,
        removed,
        diagnostics,
        representative,
        Vec::new(),
    ))
}

pub(super) fn rewrite_relations(
    mut relations: Vec<(usize, SemanticModelRelation)>,
    representatives: &HashMap<(String, String), String>,
    composed_owners: &HashSet<(String, String)>,
    origin_identities: &OriginRewrites,
) -> Vec<(usize, SemanticModelRelation)> {
    let origin = |relation: &SemanticModelRelation| {
        origin_identities
            .get(&relation.provenance.pack_digest)
            .and_then(|ids| ids.get(&relation.from))
    };
    let from_replacement = |relation: &SemanticModelRelation| match origin(relation) {
        Some(origin) => origin.replacement.as_ref(),
        None => representatives.get(&(
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &relation.provenance.activation.matched_evidence.language,
            )
            .to_owned(),
            relation.from.clone(),
        )),
    };
    // Curated hierarchy never overrides the authoritative owner's hierarchy.
    relations.retain(|(_, relation)| {
        relation.provenance.extraction.is_some()
            || from_replacement(relation).is_none()
            || !matches!(
                relation.kind.as_str(),
                "extends"
                    | "implements"
                    | "uses_trait"
                    | "mixin_include"
                    | "mixin_prepend"
                    | "mixin_extend"
            )
    });
    for (_, relation) in &mut relations {
        if relation.provenance.extraction.is_some()
            && origin(relation).map_or_else(
                || {
                    composed_owners.contains(&(
                        brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                            &relation.provenance.activation.matched_evidence.language,
                        )
                        .to_owned(),
                        relation.from.clone(),
                    ))
                },
                |origin| origin.composed,
            )
            && matches!(
                relation.kind.as_str(),
                "extends"
                    | "implements"
                    | "uses_trait"
                    | "mixin_include"
                    | "mixin_prepend"
                    | "mixin_extend"
            )
        {
            relation.provenance.ambiguous = false;
        }
        if let Some(replacement) = from_replacement(relation) {
            relation.from.clone_from(replacement);
        }
        if let Some(replacement) = representatives.get(&(
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &relation.provenance.activation.matched_evidence.language,
            )
            .to_owned(),
            relation.to.clone(),
        )) {
            relation.to.clone_from(replacement);
        }
    }
    relations
}

pub(super) fn normalize_diagnostics<
    T: std::borrow::Borrow<SemanticModelCompositionDiagnostic> + PartialEq,
>(
    diagnostics: &mut Vec<T>,
) {
    diagnostics.sort_by(|a, b| {
        let a = a.borrow();
        let b = b.borrow();
        (
            &a.pack_id,
            &a.declaration_id,
            &a.artifact_id,
            &a.conflicting_artifact_id,
            a.field,
        )
            .cmp(&(
                &b.pack_id,
                &b.declaration_id,
                &b.artifact_id,
                &b.conflicting_artifact_id,
                b.field,
            ))
    });
    diagnostics.dedup();
}

fn root(parents: &[usize], mut index: usize) -> usize {
    while parents[index] != index {
        index = parents[index];
    }
    index
}

fn owner_structure_agrees(left: &TypeFact, right: &TypeFact) -> bool {
    let mut normalized = left.clone();
    // Identity spellings, navigation and semantic roles are not structure.
    normalized.id.clone_from(&right.id);
    normalized.name.clone_from(&right.name);
    normalized.aliases.clone_from(&right.aliases);
    normalized.locator.clone_from(&right.locator);
    normalized
        .value_semantics
        .clone_from(&right.value_semantics);
    normalized.ambient_use = right.ambient_use;
    normalized.guard.clone_from(&right.guard);
    normalized == *right
}

/// The representative is one original row, never a synthesized TypeFact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JoinedAuthoredOwner {
    representative: ModelProvider,
}

fn joined_authored_owner(
    contributors: &[(&TypeFact, &ModelProvider)],
    (_, representative): (&TypeFact, &ModelProvider),
) -> Result<JoinedAuthoredOwner, ModelIdentityConflictKind> {
    let mut providers = contributors
        .iter()
        .map(|(_, provider)| (**provider).clone())
        .collect::<Vec<_>>();
    providers.sort();
    providers.dedup();
    assert!(
        providers.len() >= 2,
        "a joined owner has distinct providers"
    );
    if providers.len() > usize::from(u16::MAX) + 1 {
        return Err(ModelIdentityConflictKind::ProviderLimit);
    }
    Ok(JoinedAuthoredOwner {
        representative: representative.clone(),
    })
}

pub(super) fn record_provider<T>(record: &ActivatedSemanticModelRecord<T>) -> ModelProvider {
    ModelProvider {
        pack_id: record.shard.manifest.pack_id.clone(),
        pack_version: record.shard.manifest.version.clone(),
        pack_digest: record.shard.manifest.semantic_sha256.clone(),
    }
}

pub(super) struct JoinedAuthoredMember {
    pub representative: ModelProvider,
}

#[allow(dead_code)] // The typed refusal cause is retained for the next consumer.
pub(super) enum SameIdMemberAdjudication {
    NotApplicable,
    Joined(JoinedAuthoredMember),
    Refused(ModelIdentityConflictKind),
}

pub(super) fn adjudicate_same_id_members(
    records: &[ActivatedSemanticModelRecord<MemberFact>],
) -> SameIdMemberAdjudication {
    let mut providers = records.iter().map(record_provider).collect::<Vec<_>>();
    providers.sort();
    providers.dedup();
    if records.len() < 2 || providers.len() < 2 {
        return SameIdMemberAdjudication::NotApplicable;
    }
    if records
        .iter()
        .any(|record| record.shard.extraction().is_some())
    {
        return SameIdMemberAdjudication::NotApplicable;
    }
    if records.iter().any(|record| {
        !record
            .shard
            .guard_proves_applicable(record.record.guard.as_ref())
    }) {
        return SameIdMemberAdjudication::Refused(ModelIdentityConflictKind::GuardUnproven);
    }
    let first = &records[0].record;
    for record in &records[1..] {
        let other = &record.record;
        if other.id != first.id
            || other.owner != first.owner
            || other.name != first.name
            || other.member_kind != first.member_kind
            || other.visibility != first.visibility
            || other.is_static != first.is_static
            || other.locator != first.locator
        {
            return SameIdMemberAdjudication::Refused(ModelIdentityConflictKind::MemberIdentity);
        }
        if other.signature != first.signature {
            return SameIdMemberAdjudication::Refused(ModelIdentityConflictKind::MemberSignature);
        }
        // Declaration-layer member equality. A contributor that attaches a
        // different declaration claim is not silently unioned here; it stays
        // refused until the claim families are reconciled.
        // Applicability was proved for every contributor above. Retain the
        // representative's guard, but do not compare the spelling of guards
        // that establish the same applicable declaration.
        let mut applicable = other.as_ref().clone();
        applicable.guard.clone_from(&first.guard);
        if applicable != **first {
            return SameIdMemberAdjudication::Refused(ModelIdentityConflictKind::ExactClaim);
        }
    }
    SameIdMemberAdjudication::Joined(JoinedAuthoredMember {
        representative: providers[0].clone(),
    })
}

/// Mark same-ID postings before composition; a successful join clears them.
pub(super) fn mark_symbol_identity_conflicts_with(symbols: &mut [SemanticModelSymbol]) {
    // Master's marker runs before composition. A same-ID group stays
    // ambiguous until a composition join actually succeeds and clears it.
    brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::mark_symbol_identity_conflicts(
        symbols,
    );
}

fn member_declarations_agree(left: &MemberFact, right: &MemberFact) -> bool {
    let mut normalized = left.clone();
    normalized.owner.clone_from(&right.owner);
    normalized.aliases.clone_from(&right.aliases);
    normalized.locator.clone_from(&right.locator);
    normalized.guard.clone_from(&right.guard);
    normalized == *right
}

fn untyped(ty: &TypeRef) -> bool {
    matches!(ty, TypeRef::Unknown | TypeRef::TypeParameter { .. })
        || matches!(ty, TypeRef::Named { name, .. } if name == "untyped")
}

/// Compare structured type trees iteratively. Canonical identities and aliases
/// are resolved through active type records; source text is never consulted.
fn compatible(
    curated: &TypeRef,
    artifact: &TypeRef,
    active: &(impl CompositionReads + ?Sized),
) -> ReadResult<bool> {
    let mut pending = vec![(curated, artifact)];
    while let Some((curated, artifact)) = pending.pop() {
        if untyped(curated) {
            continue;
        }
        if curated == artifact {
            continue;
        }
        match (curated, artifact) {
            // A curated unbounded wildcard and a generated callable generic
            // (the Rust producer wrote the former before the latter) both
            // denote an unknown type.
            (
                TypeRef::Wildcard {
                    variance:
                        brokk_bifrost_semantic_model::analyzer::semantic_model::WildcardVariance::Any,
                    bound: None,
                },
                TypeRef::TypeParameter { .. },
            ) => {}
            (
                TypeRef::Named {
                    name,
                    arguments,
                    nullable,
                },
                TypeRef::Declared {
                    id,
                    arguments: other,
                    nullable: other_nullable,
                },
            )
            | (
                TypeRef::Declared {
                    id,
                    arguments: other,
                    nullable: other_nullable,
                },
                TypeRef::Named {
                    name,
                    arguments,
                    nullable,
                },
            ) => {
                if nullable != other_nullable
                    || arguments.len() != other.len()
                    || !active
                        .types_with_id(id)?
                        .iter()
                        .any(|r| r.record.name == *name || r.record.aliases.contains(name))
                {
                    return Ok(false);
                }
                pending.extend(arguments.iter().zip(other));
            }
            (
                TypeRef::Named {
                    name,
                    arguments,
                    nullable,
                },
                TypeRef::Named {
                    name: other_name,
                    arguments: other,
                    nullable: other_nullable,
                },
            ) => {
                if nullable != other_nullable
                    || arguments.len() != other.len()
                    || (name != other_name
                        && !active.types_named(name)?.iter().any(|r| {
                            r.record.name == *other_name || r.record.aliases.contains(other_name)
                        }))
                {
                    return Ok(false);
                }
                pending.extend(arguments.iter().zip(other));
            }
            (
                TypeRef::ByRef {
                    element,
                    reference_kind,
                },
                TypeRef::ByRef {
                    element: other,
                    reference_kind: other_kind,
                },
            ) if reference_kind == other_kind => pending.push((element, other)),
            (TypeRef::Array { element }, TypeRef::Array { element: other })
            | (TypeRef::Slice { element }, TypeRef::Slice { element: other })
            | (TypeRef::Pointer { element }, TypeRef::Pointer { element: other }) => {
                pending.push((element, other))
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn member_corresponds(
    curated: &SemanticModelSymbol,
    artifact: &SemanticModelSymbol,
    active: &(impl CompositionReads + ?Sized),
) -> ReadResult<bool> {
    if curated.language == "ruby" && curated.is_static != artifact.is_static {
        return Ok(false);
    }
    if let Some(a) = &curated.extension_receiver {
        let Some(b) = &artifact.extension_receiver else {
            return Ok(false);
        };
        if !compatible(a, b, active)? {
            return Ok(false);
        }
    }
    match (
        &curated.structured_signature,
        &artifact.structured_signature,
    ) {
        (Some(a), Some(b)) => {
            if a.parameters.len() != b.parameters.len() {
                return Ok(false);
            }
            for (a, b) in a.parameters.iter().zip(&b.parameters) {
                if !compatible(&a.r#type, &b.r#type, active)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        (None, None) => Ok(curated.receiver == artifact.receiver),
        _ => Ok(false),
    }
}

/// Two authored declarations may share an identity only when neither needs
/// the curated-to-artifact wildcard accepted by `member_corresponds`. A
/// missing or conflicting structural claim leaves correspondence unproved.
fn authored_members_correspond(
    left: &SemanticModelSymbol,
    right: &SemanticModelSymbol,
    left_locator: &crate::analyzer::semantic_model::Locator,
    right_locator: &crate::analyzer::semantic_model::Locator,
    active: &(impl CompositionReads + ?Sized),
) -> ReadResult<bool> {
    if left.id != right.id
        || left.name != right.name
        || left.kind != right.kind
        || left.has_receiver() != right.has_receiver()
        || left_locator != right_locator
    {
        return Ok(false);
    }
    let agrees = |a: &TypeRef, b: &TypeRef| -> ReadResult<bool> {
        // `compatible` deliberately treats an untyped node as a directional
        // wildcard. Two authored trees may contain an unknown only when the
        // whole trees agree; inspect nested nodes as well as their roots.
        let mut contains_untyped = false;
        crate::analyzer::semantic::common::visit_type_refs([a, b], |ty| {
            contains_untyped |= untyped(ty);
        });
        Ok((!contains_untyped || a == b) && compatible(a, b, active)? && compatible(b, a, active)?)
    };
    match (&left.extension_receiver, &right.extension_receiver) {
        (Some(a), Some(b)) if !agrees(a, b)? => return Ok(false),
        (None, None) | (Some(_), Some(_)) => {}
        _ => return Ok(false),
    }
    match (&left.structured_signature, &right.structured_signature) {
        (Some(a), Some(b)) => {
            if a.parameters.len() != b.parameters.len()
                || a.type_parameters != b.type_parameters
                || a.bounds != b.bounds
            {
                return Ok(false);
            }
            for (a, b) in a.parameters.iter().zip(&b.parameters) {
                if a.optional != b.optional
                    || a.variadic != b.variadic
                    || a.passing_mode != b.passing_mode
                    || matches!((&a.name, &b.name), (Some(a), Some(b)) if a != b)
                    || !agrees(&a.r#type, &b.r#type)?
                {
                    return Ok(false);
                }
            }
            match (&a.returns, &b.returns) {
                (Some(a), Some(b)) => agrees(a, b),
                (None, None) => Ok(true),
                _ => Ok(false),
            }
        }
        (None, None) => Ok(left.receiver == right.receiver),
        _ => Ok(false),
    }
}

/// Whether two structured signatures fall in one declared-arity family: the
/// same number of parameters, and a variadic final parameter on both or
/// neither (`callable_family_complete`'s family identity).
fn same_declared_arity(left: &SemanticModelSymbol, right: &SemanticModelSymbol) -> bool {
    let (Some(left), Some(right)) = (&left.structured_signature, &right.structured_signature)
    else {
        return false;
    };
    left.parameters.len() == right.parameters.len()
        && left.parameters.last().is_some_and(|last| last.variadic)
            == right.parameters.last().is_some_and(|last| last.variadic)
}

fn diagnostic(
    out: &mut Vec<SemanticModelCompositionDiagnostic>,
    curated: &SemanticModelSymbol,
    artifact_id: &str,
    field: &'static str,
) {
    out.push(SemanticModelCompositionDiagnostic {
        pack_id: curated.provenance.pack_id.clone(),
        declaration_id: curated.id.clone(),
        artifact_id: artifact_id.to_owned(),
        conflicting_artifact_id: None,
        field,
    });
}

fn structural_diagnostics(
    curated: &SemanticModelSymbol,
    artifact: &SemanticModelSymbol,
    active: &(impl CompositionReads + ?Sized),
    out: &mut Vec<SemanticModelCompositionDiagnostic>,
) -> ReadResult<()> {
    let curated_records = active.members_with_id(&curated.id)?;
    let artifact_record = active
        .all_member_records_with_id(&artifact.id)?
        .into_iter()
        .find(|r| r.shard.manifest.semantic_sha256 == artifact.provenance.pack_digest);
    if let (Some(curated_record), Some(artifact_record)) = (
        curated_records
            .iter()
            .find(|r| r.shard.manifest.semantic_sha256 == curated.provenance.pack_digest),
        artifact_record,
    ) {
        for (field, disagrees) in [
            ("member_kind", curated.kind != artifact.kind),
            (
                "self_form",
                curated_record.record.self_form.as_ref().is_some_and(|a| {
                    artifact_record
                        .record
                        .self_form
                        .as_ref()
                        .is_some_and(|b| a != b)
                }),
            ),
            (
                "implemented_trait",
                match (
                    &curated_record.record.implemented_trait,
                    &artifact_record.record.implemented_trait,
                ) {
                    (Some(a), Some(b)) => !compatible(a, b, active)?,
                    _ => false,
                },
            ),
        ] {
            if disagrees {
                diagnostic(out, curated, &artifact.id, field);
            }
        }
    }
    for (field, disagrees) in [
        (
            "receiver",
            curated.receiver.is_some() && curated.receiver != artifact.receiver,
        ),
        ("visibility", curated.visibility != artifact.visibility),
        (
            "is_abstract",
            curated.declaration_is_abstract != artifact.declaration_is_abstract,
        ),
        (
            "extension_receiver",
            match (&curated.extension_receiver, &artifact.extension_receiver) {
                (Some(a), Some(b)) => !compatible(a, b, active)?,
                (Some(_), None) => true,
                _ => false,
            },
        ),
    ] {
        if disagrees {
            diagnostic(out, curated, &artifact.id, field);
        }
    }
    if let (Some(a), Some(b)) = (
        &curated.structured_signature,
        &artifact.structured_signature,
    ) {
        if a.parameters.iter().zip(&b.parameters).any(|(a, b)| {
            a.optional != b.optional || a.variadic != b.variadic || a.passing_mode != b.passing_mode
        }) {
            diagnostic(out, curated, &artifact.id, "signature.parameters");
        }
        let returns_disagree = match (&a.returns, &b.returns) {
            (Some(a), Some(b)) => !compatible(a, b, active)?,
            (Some(_), None) => true,
            _ => false,
        };
        if returns_disagree {
            diagnostic(out, curated, &artifact.id, "signature.returns");
        }
    }
    Ok(())
}

fn fill_semantics(artifact: &mut SemanticModelSymbol, curated: &SemanticModelSymbol) {
    if let (Some(target), Some(source)) = (
        &mut artifact.structured_signature,
        &curated.structured_signature,
    ) {
        for (target, source) in target.parameters.iter_mut().zip(&source.parameters) {
            if source.role.is_some() {
                target.role = source.role;
            }
        }
    }
    if !curated.exact_return_classes.is_empty()
        && symbol_exhaustion_allowed(curated)
        && symbol_exhaustion_allowed(artifact)
    {
        artifact
            .exact_return_classes
            .clone_from(&curated.exact_return_classes);
    }
    if curated.python_runtime_bases.is_some() {
        artifact
            .python_runtime_bases
            .clone_from(&curated.python_runtime_bases);
    }
    if curated.implicit_operation.is_some() {
        artifact
            .implicit_operation
            .clone_from(&curated.implicit_operation);
    }
    if curated.explicit_operation.is_some() {
        artifact.explicit_operation = curated.explicit_operation;
    }
    if curated.ambient_use.is_some() {
        artifact.ambient_use = curated.ambient_use;
    }
    if curated.proxied_type.is_some() {
        artifact.proxied_type.clone_from(&curated.proxied_type);
    }
    if curated.value_semantics.is_some() {
        artifact
            .value_semantics
            .clone_from(&curated.value_semantics);
    }
}

/// #6542: the flow binder collapses overloads to owner/name/receiver/arity.
/// Check its exact claim predicate here instead of silently allowing an
/// annotation to become an unusable flow summary after composition.
fn check_flow_agreement(
    owner: &str,
    curated: &SemanticModelSymbol,
    corresponding: &[usize],
    symbols: &[SemanticModelSymbol],
    active: &(impl CompositionReads + ?Sized),
    diagnostics: &mut Vec<SemanticModelCompositionDiagnostic>,
) -> ReadResult<()> {
    use crate::analyzer::semantic_model::{ProcedureSummaryMemberKey, compiled_flow_claims_agree};
    let mut first: Option<(
        &str,
        std::sync::Arc<crate::analyzer::semantic_model::CompiledProcedureSummary>,
    )> = None;
    for &index in corresponding {
        let symbol = &symbols[index];
        let matched = active.procedure_summaries_for_member(
            ProcedureSummaryMemberKey::new(
                &symbol.language,
                owner,
                &symbol.name,
                member_has_receiver(symbol),
                symbol.structured_signature.as_ref().map_or(0, |s| {
                    u32::try_from(s.parameters.len()).expect("validated arity fits u32")
                }),
            )
            .with_ruby_member_domain((symbol.language == "ruby").then_some(symbol.is_static)),
        )?;
        for record in matched {
            if let Some((first_id, first_record)) = &first {
                if !compiled_flow_claims_agree(first_record, &record) {
                    diagnostics.push(SemanticModelCompositionDiagnostic {
                        pack_id: curated.provenance.pack_id.clone(),
                        declaration_id: curated.id.clone(),
                        artifact_id: (*first_id).to_owned(),
                        conflicting_artifact_id: Some(symbol.id.clone()),
                        field: "compiled_flow_claims_agree",
                    });
                }
            } else {
                first = Some((symbol.id.as_str(), record));
            }
        }
    }
    Ok(())
}

/// Close owner identities without requiring declaration payloads. IDs are
/// facet addresses supplied by the caller, never pack-local record identities.
pub(super) fn identity_groups<'a>(
    count: usize,
    identities: impl IntoIterator<Item = (usize, &'a str, bool, &'a str)>,
    cancellation: Option<&crate::CancellationToken>,
) -> Option<Vec<Vec<usize>>> {
    let mut parents = (0..count).collect::<Vec<_>>();
    let mut first = HashMap::default();
    let mut present = HashSet::default();
    for (index, language, module, spelling) in identities {
        if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
            return None;
        }
        present.insert(index);
        if let Some(previous) = first.insert((language, module, spelling), index) {
            let previous = root(&parents, previous);
            let current = root(&parents, index);
            parents[current] = previous;
        }
    }
    let mut groups = HashMap::<usize, Vec<usize>>::default();
    for index in (0..count).filter(|index| present.contains(index)) {
        groups.entry(root(&parents, index)).or_default().push(index);
    }
    let mut groups = groups.into_values().collect::<Vec<_>>();
    groups.sort_by_key(|group| group[0]);
    Some(groups)
}

pub(super) fn alias_groups(
    symbols: &[SemanticModelSymbol],
    cancellation: &crate::CancellationToken,
) -> Result<Vec<Vec<usize>>, SemanticModelOverlayBuildError> {
    identity_groups(
        symbols.len(),
        symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| symbol.owner_id.is_none())
            .flat_map(|(index, symbol)| {
                std::iter::once(&symbol.qualified_name)
                    .chain(&symbol.aliases)
                    .map(move |identity| {
                        (
                            index,
                            symbol.language.as_str(),
                            symbol.kind == SemanticModelSymbolKind::Module,
                            identity.as_str(),
                        )
                    })
            }),
        Some(cancellation),
    )
    .ok_or(SemanticModelOverlayBuildError::Cancelled)
}

pub fn group_key(owners: &[&SemanticModelSymbol]) -> CompositionGroupKey {
    let first = owners.first().expect("an alias group contains an owner");
    CompositionGroupKey {
        language: first.language.clone(),
        module_namespace: first.kind == SemanticModelSymbolKind::Module,
        identity: owners
            .iter()
            .flat_map(|s| std::iter::once(&s.qualified_name).chain(&s.aliases))
            .min()
            .expect("owner has canonical spelling")
            .clone(),
    }
}

/// Eager publication keeps whole-set identity conflict marking and the original
/// source order. Only the composition kernel is group-local.
pub(super) fn compose_eager(
    symbols: &mut Vec<SemanticModelSymbol>,
    relations: &mut Vec<SemanticModelRelation>,
    active: &ResolvedActiveSemanticModels,
    cancellation: &crate::CancellationToken,
) -> Result<Vec<GroupSidecar>, SemanticModelOverlayBuildError> {
    freeze_symbol_order(symbols);
    freeze_relation_order(relations.iter_mut());
    let groups = alias_groups(symbols, cancellation)?;
    let languages = groups
        .iter()
        .map(|group| symbols[group[0]].language.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mixed_rows = mixed_composition_rows(active);
    let reads_by_language = languages
        .iter()
        .map(|language| {
            (
                language.as_str(),
                DecodedCompositionReads::new(active, language, mixed_rows.as_ref()),
            )
        })
        .collect::<HashMap<_, _>>();
    let mut replacements = HashMap::default();
    let mut composed_owners = HashSet::default();
    let mut origin_identities = OriginRewrites::default();
    let mut symbol_groups = HashMap::default();
    for (group_index, group) in groups.iter().enumerate() {
        let owners = group.iter().map(|&i| &symbols[i]).collect::<Vec<_>>();
        let reads = &reads_by_language[owners[0].language.as_str()];
        let representative = representative_identity(&owners, reads)
            .expect("decoded composition reads are infallible");
        if representative.composed {
            composed_owners.extend(owners.iter().map(|s| {
                (
                    brokk_bifrost_core::analyzer::model::semantic_pack_realm(&s.language)
                        .to_owned(),
                    s.id.clone(),
                )
            }));
        }
        record_origin_identities(&mut origin_identities, &owners, &representative);
        replacements.extend(
            representative
                .replacements
                .into_iter()
                .map(|(id, replacement)| {
                    (
                        (
                            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                                &owners[0].language,
                            )
                            .to_owned(),
                            id,
                        ),
                        replacement,
                    )
                }),
        );
        for owner in owners {
            symbol_groups
                .entry((owner.provenance.pack_digest.clone(), owner.id.clone()))
                .or_insert(group_index);
        }
    }
    let mut members_by_owner = HashMap::<(String, String), Vec<usize>>::default();
    for (index, symbol) in symbols.iter().enumerate() {
        if let Some(owner) = &symbol.owner_id {
            members_by_owner
                .entry((symbol.language.clone(), owner.clone()))
                .or_default()
                .push(index);
        }
    }
    let mut inputs = groups
        .iter()
        .map(|group| {
            let mut indices = group.clone();
            for &owner in group {
                indices.extend(
                    members_by_owner
                        .get(&(symbols[owner].language.clone(), symbols[owner].id.clone()))
                        .into_iter()
                        .flatten(),
                );
            }
            indices.sort_unstable();
            indices.dedup();
            (indices, Vec::new())
        })
        .collect::<Vec<_>>();
    let mut relation_output = Vec::new();
    for (index, relation) in std::mem::take(relations).into_iter().enumerate() {
        if let Some(&group) = symbol_groups.get(&(
            relation.provenance.pack_digest.clone(),
            relation.from.clone(),
        )) {
            inputs[group].1.push((index, relation));
        } else {
            relation_output.push((index, relation));
        }
    }
    relation_output = rewrite_relations(
        relation_output,
        &replacements,
        &composed_owners,
        &origin_identities,
    );
    let mut diagnostics = Vec::new();
    let mut joined_owners = Vec::new();
    let mut removed = HashSet::default();
    for (indices, group_relations) in inputs {
        let group_symbols = indices
            .iter()
            .map(|&i| symbols[i].clone())
            .collect::<Vec<_>>();
        debug_assert_group_backing(&group_symbols, active);
        let reads = &reads_by_language[symbols[indices[0]].language.as_str()];
        let result = compose(
            group_symbols,
            group_relations,
            reads,
            &replacements,
            &composed_owners,
            &origin_identities,
        )
        .expect("decoded composition reads are infallible");
        let kept = result
            .source_indices
            .iter()
            .copied()
            .collect::<HashSet<_>>();
        for (index, &source) in indices.iter().enumerate() {
            if !kept.contains(&index) {
                removed.insert(source);
            }
        }
        for entry in result.sidecar {
            match entry {
                GroupSidecar::Diagnostic(diagnostic) => diagnostics.push(diagnostic),
                GroupSidecar::JoinedOwner(mut owner) => {
                    owner.symbol_index = indices[result.source_indices[owner.symbol_index]];
                    joined_owners.push(owner);
                }
            }
        }
        for (index, symbol) in result.source_indices.into_iter().zip(result.symbols) {
            symbols[indices[index]] = symbol;
        }
        relation_output.extend(result.relations);
    }
    // Only joined groups need the old-to-retained index mapping.
    if !joined_owners.is_empty() {
        let mut next = 0;
        let retained_indices = (0..symbols.len())
            .map(|index| {
                if removed.contains(&index) {
                    None
                } else {
                    let retained = next;
                    next += 1;
                    Some(retained)
                }
            })
            .collect::<Vec<_>>();
        for owner in &mut joined_owners {
            owner.symbol_index =
                retained_indices[owner.symbol_index].expect("joined owner must remain published");
        }
    }
    let mut index = 0;
    symbols.retain(|_| {
        let keep = !removed.contains(&index);
        index += 1;
        keep
    });
    relation_output.sort_by_key(|(i, _)| *i);
    *relations = relation_output.into_iter().map(|(_, r)| r).collect();
    normalize_diagnostics(&mut diagnostics);
    let mut sidecar = diagnostics
        .into_iter()
        .map(GroupSidecar::Diagnostic)
        .collect::<Vec<_>>();
    sidecar.extend(joined_owners.into_iter().map(GroupSidecar::JoinedOwner));
    Ok(sidecar)
}

pub(super) fn freeze_symbol_order(symbols: &mut [SemanticModelSymbol]) {
    for symbol in symbols {
        symbol
            .pre_composition_qualified_name
            .get_or_insert_with(|| symbol.qualified_name.clone());
    }
}

pub(super) fn owned_symbol_source_key(symbol: &SemanticModelSymbol) -> (String, String, String) {
    let (name, id, digest) = semantic_symbol_source_key(symbol);
    (name.to_owned(), id.to_owned(), digest.to_owned())
}

pub(super) fn symbol_source_order(
    left: &SemanticModelSymbol,
    right: &SemanticModelSymbol,
) -> std::cmp::Ordering {
    semantic_symbol_source_key(left).cmp(&semantic_symbol_source_key(right))
}
pub(super) fn freeze_relation_order<'a>(
    relations: impl IntoIterator<Item = &'a mut SemanticModelRelation>,
) {
    for relation in relations {
        relation
            .pre_composition_endpoints
            .get_or_insert_with(|| (relation.from.clone(), relation.to.clone()));
    }
}

pub(super) fn relation_source_order(
    left: &SemanticModelRelation,
    right: &SemanticModelRelation,
) -> std::cmp::Ordering {
    semantic_relation_source_key(left).cmp(&semantic_relation_source_key(right))
}

fn debug_assert_group_backing(
    symbols: &[SemanticModelSymbol],
    active: &ResolvedActiveSemanticModels,
) {
    let mut backing = None;
    for owner in symbols {
        for shard in active
            .shards
            .iter()
            .filter(|shard| shard.manifest.semantic_sha256 == owner.provenance.pack_digest)
        {
            let decoded = shard.decoded.is_some();
            debug_assert!(
                backing.is_none_or(|previous| previous == decoded),
                "one alias group must share a backing"
            );
            backing = Some(decoded);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn assert_group_parity(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    _reader: &dyn crate::analyzer::store::model_catalog::ActivationCatalogReader,
    symbols: &[SemanticModelSymbol],
    relations: &[SemanticModelRelation],
    generated: &[SemanticModelSymbol],
    generated_relations: &[SemanticModelRelation],
) -> (usize, usize) {
    let groups = alias_groups(symbols, &crate::CancellationToken::new()).unwrap();
    let languages = groups
        .iter()
        .map(|group| symbols[group[0]].language.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mixed_rows = mixed_composition_rows(active);
    let reads_by_language = languages
        .iter()
        .map(|language| {
            (
                language.as_str(),
                DecodedCompositionReads::new(active, language, mixed_rows.as_ref()),
            )
        })
        .collect::<HashMap<_, _>>();
    let rows = RowCompositionReads::new(active, generated, generated_relations);
    let mut replacements = HashMap::default();
    let mut composed_owners = HashSet::default();
    let mut origin_identities = OriginRewrites::default();
    for group in &groups {
        let owners = group.iter().map(|&i| &symbols[i]).collect::<Vec<_>>();
        let decoded = &reads_by_language[owners[0].language.as_str()];
        let representative = representative_identity(&owners, decoded).unwrap();
        if representative.composed {
            composed_owners.extend(owners.iter().map(|s| {
                (
                    brokk_bifrost_core::analyzer::model::semantic_pack_realm(&s.language)
                        .to_owned(),
                    s.id.clone(),
                )
            }));
        }
        record_origin_identities(&mut origin_identities, &owners, &representative);
        replacements.extend(
            representative
                .replacements
                .into_iter()
                .map(|(id, replacement)| {
                    (
                        (
                            brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                                &owners[0].language,
                            )
                            .to_owned(),
                            id,
                        ),
                        replacement,
                    )
                }),
        );
    }
    let mut generated_groups = 0;
    for group in &groups {
        let owners = group.iter().map(|&i| &symbols[i]).collect::<Vec<_>>();
        let key = group_key(&owners);
        let decoded = &reads_by_language[key.language.as_str()];
        let ids = owners.iter().map(|s| s.id.as_str()).collect::<HashSet<_>>();
        let mut input = symbols
            .iter()
            .filter(|s| {
                if let Some(owner) = &s.owner_id {
                    s.language == key.language && ids.contains(owner.as_str())
                } else {
                    owners.iter().any(|owner| std::ptr::eq(*owner, *s))
                }
            })
            .cloned()
            .collect::<Vec<_>>();
        debug_assert_group_backing(&input, active);
        generated_groups += usize::from(input.iter().any(|s| s.provenance.rule_id.is_some()));
        let actual_input = rows.group_symbols(analyzer, &key).unwrap();
        assert_eq!(input, actual_input, "raw group input {key:?}");
        let origin_ids = owners
            .iter()
            .map(|s| (s.provenance.pack_digest.as_str(), s.id.as_str()))
            .collect::<HashSet<_>>();
        let mut input_relations: Vec<(usize, SemanticModelRelation)> = relations
            .iter()
            // The eager oracle includes decoded-owned relations. The row
            // stream owns only the admitted subset, while its owner symbols
            // still include decoded declarations for endpoint rewriting.
            .filter(|r| {
                origin_ids.contains(&(r.provenance.pack_digest.as_str(), r.from.as_str()))
                    && active
                        .shards
                        .iter()
                        .any(|shard| admits_row_relation(shard, &r.provenance.pack_digest))
            })
            .cloned()
            .enumerate()
            .collect();
        freeze_symbol_order(&mut input);
        freeze_relation_order(input_relations.iter_mut().map(|(_, relation)| relation));
        let expected = compose(
            input,
            input_relations,
            decoded,
            &replacements,
            &composed_owners,
            &origin_identities,
        )
        .unwrap();
        let actual = rows.compose_group(analyzer, &key).unwrap();
        assert_eq!(
            expected.symbols, actual.symbols,
            "composed group symbols {key:?}"
        );
        assert_eq!(
            expected.representative, actual.representative,
            "representative {key:?}"
        );
        assert_eq!(expected.sidecar, actual.sidecar, "group sidecar {key:?}");
        let expected = expected
            .relations
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>();
        let actual = actual
            .relations
            .into_iter()
            .map(|(_, r)| r)
            .collect::<Vec<_>>();
        assert_eq!(expected, actual, "group relations {key:?}");
    }
    (groups.len(), generated_groups)
}

/// Whether an authored `callable_family_complete` claim survives onto an
/// authored or artifact member activated with `approximation`. Exact activation
/// keeps it.
/// An approximate one keeps it only when the claim is reviewed as
/// target-independent and every reason is an unknown target; any version
/// uncertainty withholds it (#12360).
pub(super) fn authored_family_survives(
    approximation: Option<
        brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons,
    >,
    claim_is_target_independent: bool,
) -> bool {
    match approximation {
        None => true,
        Some(reasons) => claim_is_target_independent && reasons.target_unknown_only(),
    }
}

#[cfg(test)]
mod authored_family_survival_tests {
    use super::authored_family_survives;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::{
        ApproximationReason::{
            DependencyVersionApproximate, StdlibBuildUnverified, TargetUnknown,
            ToolchainVersionUnknown,
        },
        ApproximationReasons,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13674: approximate activation survival is exact only for target-independent claims under target-only uncertainty"
    )]
    fn survival_requires_exact_or_target_only_with_a_reviewed_claim() {
        let only = ApproximationReasons::only;
        for claim in [false, true] {
            assert!(authored_family_survives(None, claim));
        }
        assert!(authored_family_survives(Some(only(TargetUnknown)), true));
        assert!(!authored_family_survives(Some(only(TargetUnknown)), false));
        for reasons in [
            only(ToolchainVersionUnknown),
            only(StdlibBuildUnverified),
            only(DependencyVersionApproximate),
            only(TargetUnknown).with(ToolchainVersionUnknown),
            only(TargetUnknown).with(StdlibBuildUnverified),
            only(TargetUnknown).with(DependencyVersionApproximate),
        ] {
            for claim in [false, true] {
                assert!(
                    !authored_family_survives(Some(reasons), claim),
                    "{reasons:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod authored_member_correspondence_tests {
    use super::*;
    use crate::analyzer::semantic_model::overlay::test_support::{class, method};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17651: conflicting diagonal owner bounds previously panicked"
    )]
    fn diagonal_conflicts_fail_closed() {
        let fact: TypeFact = serde_json::from_value(serde_json::json!({
            "id": "type.example.Owner", "name": "example.Owner", "type_kind": "class", "visibility": "public",
            "locator": {"kind": "artifact", "path": "example.rs", "symbol": "example.Owner"},
            "declaration_type_parameter_bounds": [
                {"parameter": "T", "bounds": []},
                {"parameter": "T", "bounds": [{"subject": {"kind": "type_parameter", "name": "T"}, "bound": {"trait_type": {"kind": "named", "name": "example.Trait"}, "associated_types": []}, "maybe": false}]}
            ]
        })).unwrap();
        assert_eq!(
            brokk_bifrost_semantic_model::analyzer::semantic_model::authored_owner_representative(
                &[&fact],
                &mut || Ok::<_, ()>(())
            )
            .unwrap(),
            Err(ModelIdentityConflictKind::ExactClaim)
        );
        let mut non_reflexive = fact.clone();
        non_reflexive
            .declaration_type_parameter_bounds
            .as_mut()
            .unwrap()[0]
            .bounds = None;
        non_reflexive
            .declaration_type_parameter_bounds
            .as_mut()
            .unwrap()[1]
            .bounds = Some(vec![]);
        assert_eq!(
            brokk_bifrost_semantic_model::analyzer::semantic_model::authored_owner_representative(
                &[&non_reflexive],
                &mut || Ok::<_, ()>(())
            )
            .unwrap(),
            Err(ModelIdentityConflictKind::IncomparableOwner)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17651: authored_owner_representative ran two uncancellable O(n^2) passes"
    )]
    fn representative_visits_and_checks_all_pairs() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::authored_owner_representative;
        let base: TypeFact = serde_json::from_value(serde_json::json!({
            "id": "type.example.Owner", "name": "example.Owner", "type_kind": "class", "visibility": "public",
            "locator": {"kind": "artifact", "path": "example.rs", "symbol": "example.Owner"}
        })).unwrap();
        let mut visits = 0;
        let result = authored_owner_representative(&[&base, &base, &base], &mut || {
            visits += 1;
            Ok::<_, ()>(())
        });
        assert_eq!(result, Ok(Ok(0)));
        assert_eq!(visits, 6);
        visits = 0;
        let result = authored_owner_representative(&[&base, &base, &base], &mut || {
            visits += 1;
            if visits == 2 { Err("stop") } else { Ok(()) }
        });
        assert_eq!(result, Err("stop"));
        assert_eq!(visits, 2);
        let mut yes = base.clone();
        let mut no = base.clone();
        yes.is_final = Some(true);
        no.is_final = Some(false);
        let mut full = base.clone();
        full.aliases = vec!["one".into(), "two".into()];
        yes.aliases = vec!["one".into()];
        no.aliases = vec!["two".into()];
        let result = authored_owner_representative(&[&full, &yes, &no], &mut || Ok::<_, ()>(()));
        assert_eq!(result, Ok(Err(ModelIdentityConflictKind::ExactClaim)));
        yes.aliases.clear();
        let result = authored_owner_representative(&[&base, &yes, &yes], &mut || Ok::<_, ()>(()));
        assert_eq!(result, Ok(Ok(1)));
    }

    struct NoExternalTypes;

    fn join_authored_owner_facts(
        contributors: &[(&TypeFact, &ModelProvider)],
    ) -> Result<JoinedAuthoredOwner, ModelIdentityConflictKind> {
        let mut candidates = contributors.to_vec();
        candidates.sort_by(|a, b| a.1.cmp(b.1));
        let facts = candidates.iter().map(|(fact, _)| *fact).collect::<Vec<_>>();
        let selected =
            brokk_bifrost_semantic_model::analyzer::semantic_model::authored_owner_representative(
                &facts,
                &mut || Ok::<_, std::convert::Infallible>(()),
            )
            .unwrap()?;
        joined_authored_owner(contributors, candidates[selected])
    }

    #[test]
    fn authored_owner_declaration_bounds_join_per_parameter() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::model::DeclarationTypeParameterBounds;

        let base: TypeFact = serde_json::from_value(serde_json::json!({
            "id": "type.example.Owner", "name": "example.Owner",
            "type_kind": "class", "visibility": "public", "type_parameters": ["T", "U"],
            "locator": {"kind": "artifact", "path": "example.rs", "symbol": "example.Owner"}
        }))
        .unwrap();
        let provider = |name: &str| ModelProvider {
            pack_id: name.into(),
            pack_version: "1".into(),
            pack_digest: name.into(),
        };
        let a = provider("a");
        let b = provider("b");
        let mut known = base.clone();
        known.declaration_type_parameter_bounds = Some(vec![DeclarationTypeParameterBounds {
            parameter: "T".into(),
            bounds: Some(Vec::new()),
        }]);
        let mut unknown = base.clone();
        unknown.declaration_type_parameter_bounds = Some(vec![DeclarationTypeParameterBounds {
            parameter: "T".into(),
            bounds: None,
        }]);
        for sparse in [&base, &unknown] {
            for pair in [[(sparse, &a), (&known, &b)], [(&known, &b), (sparse, &a)]] {
                let joined = join_authored_owner_facts(&pair).unwrap();
                assert_eq!(joined.representative, b);
                let facts = pair.iter().map(|(fact, _)| *fact).collect::<Vec<_>>();
                let selected = brokk_bifrost_semantic_model::analyzer::semantic_model::authored_owner_representative(&facts, &mut || Ok::<_, std::convert::Infallible>(())).unwrap().unwrap();
                assert_eq!(
                    facts[selected].declaration_type_parameter_bounds,
                    known.declaration_type_parameter_bounds
                );
            }
        }
        // Compile both orders through the real pack boundary before composition.
        let compile_owner = |bindings: serde_json::Value| {
            use brokk_bifrost_semantic_model::analyzer::semantic_model::{
                AuthoredSemanticModelPack, CompiledPayload, CompilerOptions, DecodeLimits,
                compile_pack, decode_shard_for_manifest,
            };
            let mut owner = base.clone();
            owner.id = "type.example.owner".into();
            owner.declaration_type_parameter_bounds = Some(vec![DeclarationTypeParameterBounds {
                parameter: "T".into(),
                bounds: Some(vec![serde_json::from_value(serde_json::json!({
                    "subject": {"kind": "type_parameter", "name": "T"},
                    "bound": {"trait_type": {"kind": "named", "name": "example.Trait"}, "associated_types": bindings},
                    "maybe": false
                })).unwrap()]),
            }]);
            let pack: AuthoredSemanticModelPack = serde_json::from_value(serde_json::json!({
                "schema_version": 50, "pack_id": "test.bounds", "version": "1.0.0",
                "producer": {"name": "test", "version": "1.0.0"},
                "language": "rust", "ecosystem": "cargo", "compatibility": {},
                "provenance": {"source": "test"}, "license": "MIT", "completeness": "partial",
                "safety": {"generated_code_only": false, "review_required": false},
                "shards": [{"id": "bounds", "activation": [{"targets": [], "configurations": []}],
                    "payload": {"kind": "declaration_facts", "types": [owner], "members": [], "relations": []}}]
            })).unwrap();
            let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap();
            let shard = decode_shard_for_manifest(
                &compiled.manifest,
                &compiled.shards[0].descriptor,
                &compiled.shards[0].bytes,
                &DecodeLimits::default(),
            )
            .unwrap();
            let CompiledPayload::DeclarationFacts { types, .. } = shard.payload else {
                panic!("expected declarations")
            };
            types[0].clone()
        };
        let binding_a = serde_json::json!({"name":"A", "type":{"kind":"named", "name":"u8"}});
        let binding_b = serde_json::json!({"name":"B", "type":{"kind":"named", "name":"u32"}});
        let first = compile_owner(serde_json::json!([binding_a, binding_b]));
        let reversed = compile_owner(serde_json::json!([binding_b, binding_a]));
        assert_eq!(
            first.declaration_type_parameter_bounds,
            reversed.declaration_type_parameter_bounds
        );
        for pair in [
            [(&*first, &a), (&*reversed, &b)],
            [(&*reversed, &b), (&*first, &a)],
        ] {
            assert!(join_authored_owner_facts(&pair).is_ok());
        }
        let mut different = known.clone();
        different.declaration_type_parameter_bounds.as_mut().unwrap()[0].bounds = Some(vec![
            serde_json::from_value(serde_json::json!({
                "subject": {"kind": "type_parameter", "name": "T"},
                "bound": {"trait_type": {"kind": "named", "name": "core.marker.Sized"}, "associated_types": []},
                "maybe": true
            })).unwrap(),
        ]);
        for pair in [
            [(&known, &a), (&different, &b)],
            [(&different, &b), (&known, &a)],
        ] {
            assert_eq!(
                join_authored_owner_facts(&pair),
                Err(ModelIdentityConflictKind::ExactClaim)
            );
        }
        let mut complementary = base.clone();
        complementary.declaration_type_parameter_bounds =
            Some(vec![DeclarationTypeParameterBounds {
                parameter: "U".into(),
                bounds: Some(Vec::new()),
            }]);
        assert_eq!(
            join_authored_owner_facts(&[(&known, &a), (&complementary, &b)]),
            Err(ModelIdentityConflictKind::IncomparableOwner)
        );
    }

    impl CompositionReads for NoExternalTypes {
        fn all_type_records_with_id(
            &self,
            _id: &str,
        ) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>> {
            unreachable!("the fixture uses identical named types")
        }

        fn types_named(
            &self,
            _name: &str,
        ) -> ReadResult<Vec<ActivatedSemanticModelRecord<TypeFact>>> {
            unreachable!("the fixture uses identical named types")
        }

        fn all_member_records_with_id(
            &self,
            _id: &str,
        ) -> ReadResult<Vec<ActivatedSemanticModelRecord<MemberFact>>> {
            unreachable!("member correspondence does not read members")
        }

        fn procedure_summaries_for_member(
            &self,
            _key: ProcedureSummaryMemberKey<'_>,
        ) -> ReadResult<Vec<Arc<CompiledProcedureSummary>>> {
            unreachable!("member correspondence does not read summaries")
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16490: an additive class alias and ancestry from another provider must not erase either claim"
    )]
    fn authored_owner_metadata_join_is_symmetric_and_keeps_bases_open_on_conflict() {
        let original: TypeFact = serde_json::from_value(serde_json::json!({
            "id": "type.example.Owner", "name": "example.Owner",
            "type_kind": "class", "visibility": "public",
            "locator": {"kind": "artifact", "path": "example.pyi", "symbol": "example.Owner"}
        }))
        .unwrap();
        let mut enriched = original.clone();
        enriched.aliases.push("example.Alias".to_owned());
        enriched.runtime_bases = Some(vec![TypeRef::Named {
            name: "builtins.object".into(),
            arguments: Vec::new(),
            nullable: false,
        }]);
        let a = ModelProvider {
            pack_id: "a".into(),
            pack_version: "1".into(),
            pack_digest: "a".into(),
        };
        let b = ModelProvider {
            pack_id: "b".into(),
            pack_version: "1".into(),
            pack_digest: "b".into(),
        };
        // Exercise the same representative decision used by the full join.
        let forward = join_authored_owner_facts(&[(&original, &a), (&enriched, &b)]).unwrap();
        let reverse = join_authored_owner_facts(&[(&enriched, &b), (&original, &a)]).unwrap();
        assert_eq!(forward, reverse);
        assert_eq!(forward.representative, b);
        let equal = join_authored_owner_facts(&[(&original, &b), (&original, &a)]).unwrap();
        assert_eq!(equal.representative, a);
        let mut left_only = original.clone();
        left_only.is_abstract = true;
        let mut right_only = original.clone();
        right_only.is_sealed = true;
        for pair in [
            [(&left_only, &a), (&right_only, &b)],
            [(&right_only, &b), (&left_only, &a)],
        ] {
            assert_eq!(
                join_authored_owner_facts(&pair),
                Err(ModelIdentityConflictKind::IncomparableOwner)
            );
        }
        // A trait absence proof inspects the representative TypeFact's raw
        // aliases. The provider with more structure cannot hide a spelling
        // from its sparser contributor and turn that miss into a negative.
        let mut sparse_alias = original.clone();
        sparse_alias.aliases.push("example.SparseAlias".to_owned());
        for pair in [
            [(&sparse_alias, &a), (&enriched, &b)],
            [(&enriched, &b), (&sparse_alias, &a)],
        ] {
            assert_eq!(
                join_authored_owner_facts(&pair),
                Err(ModelIdentityConflictKind::IncomparableOwner)
            );
        }
        let mut incompatible = enriched.clone();
        incompatible.runtime_bases = Some(Vec::new());
        // Runtime bases are an attached contract, not raw declaration
        // identity. The metadata join records both claims; the contract
        // comparison refuses the merge.
        for (left, right) in [(&enriched, &incompatible), (&incompatible, &enriched)] {
            join_authored_owner_facts(&[(left, &a), (right, &b)])
                .expect("runtime bases are compared by the contract signature");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16490: authored member correspondence must not depend on provider order or treat an unknown parameter as a wildcard"
    )]
    fn authored_members_refuse_directional_wildcards_and_conflicting_identity() {
        let owner = class("example.Owner", "python");
        let signature = serde_json::from_value(serde_json::json!({
            "parameters": [{"type": {"kind": "named", "name": "builtins.str"}}],
            "returns": {"kind": "named", "name": "builtins.str"}
        }))
        .expect("test signature");
        let first = method(&owner, "member.example", "call", Some(signature));
        let mut untyped = first.clone();
        untyped.structured_signature.as_mut().unwrap().parameters[0].r#type = TypeRef::Unknown;
        let mut other_id = first.clone();
        other_id.id = "member.other".to_owned();
        let mut other_return = first.clone();
        other_return.structured_signature.as_mut().unwrap().returns = Some(TypeRef::Unknown);
        let mut generic_a = first.clone();
        generic_a.structured_signature.as_mut().unwrap().parameters[0].r#type = TypeRef::Array {
            element: Box::new(TypeRef::TypeParameter { name: "T".into() }),
        };
        let mut generic_b = generic_a.clone();
        generic_b.structured_signature.as_mut().unwrap().parameters[0].r#type = TypeRef::Array {
            element: Box::new(TypeRef::TypeParameter { name: "U".into() }),
        };
        let mut top_generic_a = first.clone();
        top_generic_a
            .structured_signature
            .as_mut()
            .unwrap()
            .parameters[0]
            .r#type = TypeRef::TypeParameter { name: "T".into() };
        let mut top_generic_b = top_generic_a.clone();
        top_generic_b
            .structured_signature
            .as_mut()
            .unwrap()
            .parameters[0]
            .r#type = TypeRef::TypeParameter { name: "U".into() };

        let locator = crate::analyzer::semantic_model::Locator::artifact("example.pyi", "call");
        let other_locator = crate::analyzer::semantic_model::Locator::artifact("other.pyi", "call");
        assert!(
            authored_members_correspond(&first, &first, &locator, &locator, &NoExternalTypes)
                .unwrap()
        );
        assert!(
            !authored_members_correspond(
                &first,
                &first,
                &locator,
                &other_locator,
                &NoExternalTypes
            )
            .unwrap()
        );
        for other in [&untyped, &other_id, &other_return] {
            assert!(
                !authored_members_correspond(&first, other, &locator, &locator, &NoExternalTypes)
                    .unwrap()
            );
            assert!(
                !authored_members_correspond(other, &first, &locator, &locator, &NoExternalTypes)
                    .unwrap()
            );
        }
        assert!(member_corresponds(&untyped, &first, &NoExternalTypes).unwrap());
        assert!(!member_corresponds(&first, &untyped, &NoExternalTypes).unwrap());
        assert!(
            !authored_members_correspond(
                &generic_a,
                &generic_b,
                &locator,
                &locator,
                &NoExternalTypes
            )
            .unwrap()
        );
        assert!(
            !authored_members_correspond(
                &generic_b,
                &generic_a,
                &locator,
                &locator,
                &NoExternalTypes
            )
            .unwrap()
        );
        for (left, right) in [
            (&top_generic_a, &top_generic_b),
            (&top_generic_b, &top_generic_a),
        ] {
            assert!(
                !authored_members_correspond(left, right, &locator, &locator, &NoExternalTypes)
                    .unwrap()
            );
        }
    }
}
