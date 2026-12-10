//! Receipt algebra for a request-local gap sweep. No ledger is written while
//! folding: Explained travels only when the finished receipt delivers reasons.
use super::{QueryReadReceipt, QueryReceiptReads, RetainedQueryReads};
use crate::analyzer::ReadKey;
use crate::analyzer::query_content::CapturedCompletion;
use brokk_bifrost_core::analyzer::memo_attribution::{
    CapturedMemoReads, ExecutionDependenceProvenance, ReadChannels,
};
use brokk_bifrost_core::hash::HashSet;
use std::sync::Arc;

#[derive(Default)]
struct Group {
    keys: HashSet<ReadKey>,
    channels: ReadChannels,
    completion: CapturedCompletion,
    runtime_cache_touched: bool,
}

/// Four groups: content, then request-local None, Explained, Unexplained.
/// First refusal metadata is selected before grouping, in logical-gap order.
#[derive(Default)]
pub(crate) struct GapSweepReceipts {
    groups: [Option<Group>; 4],
    firsts: Option<CapturedMemoReads<ReadKey>>,
}

impl GapSweepReceipts {
    pub(crate) fn push_content(
        &mut self,
        reads: &CapturedMemoReads<ReadKey>,
        completion: &CapturedCompletion,
    ) {
        self.push(0, reads, completion);
    }

    pub(crate) fn push_local(&mut self, receipt: &QueryReadReceipt) {
        let snapshot;
        let reads = match &receipt.reads {
            QueryReceiptReads::Retained(retained) => &retained.reads,
            QueryReceiptReads::Captured(captured) => {
                snapshot = CapturedMemoReads::flat(
                    captured.canonical_keys(),
                    captured.runtime_cache_touched(),
                    captured.channels(),
                    captured.first_refusal(),
                    captured.first_execution_refusal(),
                );
                &snapshot
            }
        };
        let index = match reads.channels.execution_provenance {
            ExecutionDependenceProvenance::None => 1,
            ExecutionDependenceProvenance::Explained => 2,
            ExecutionDependenceProvenance::Unexplained => 3,
        };
        self.push(index, reads, &receipt.completion);
    }

    fn push(
        &mut self,
        index: usize,
        reads: &CapturedMemoReads<ReadKey>,
        completion: &CapturedCompletion,
    ) {
        let firsts = self.firsts.get_or_insert_with(|| {
            CapturedMemoReads::flat(Arc::from([]), false, ReadChannels::default(), None, None)
        });
        if firsts.first_refusal.is_none() {
            firsts.first_refusal = reads.first_refusal.clone();
        }
        if firsts.first_execution_refusal.is_none() {
            firsts.first_execution_refusal = reads.first_execution_refusal.clone();
        }
        let group = self.groups[index].get_or_insert_with(Group::default);
        group.keys.extend(reads.materialize_keys().iter().cloned());
        group.completion.append_unfinalized(completion);
        group.runtime_cache_touched |= reads.runtime_cache_touched;
        let out = &mut group.channels;
        let input = reads.channels;
        out.unattributed_reads = out
            .unattributed_reads
            .saturating_add(input.unattributed_reads);
        out.execution_dependences = out
            .execution_dependences
            .saturating_add(input.execution_dependences);
        out.budget_dependences = out
            .budget_dependences
            .saturating_add(input.budget_dependences);
        out.request_pinned_dependences = out
            .request_pinned_dependences
            .saturating_add(input.request_pinned_dependences);
        out.refused_dependences = out
            .refused_dependences
            .saturating_add(input.refused_dependences);
        out.persistence_refusals = out
            .persistence_refusals
            .saturating_add(input.persistence_refusals);
        out.join_reuse_refusal(input);
        out.store_failed |= input.store_failed;
        out.explicit_verdict.join_in(input.explicit_verdict);
        out.verdict_causes |= input.verdict_causes;
        out.execution_provenance = if index == 0
            && out
                .unpinned_execution_dependences()
                .saturating_sub(out.refused_dependences)
                > 0
        {
            ExecutionDependenceProvenance::Unexplained
        } else {
            input.execution_provenance
        };
    }

    pub(crate) fn finish(self) -> Vec<QueryReadReceipt> {
        let Some(firsts) = self.firsts else {
            return Vec::new();
        };
        self.groups
            .into_iter()
            .flatten()
            .map(|mut group| {
                group.completion.finalize();
                let (keys, digest, _) = brokk_bifrost_store_api::read_ledger::retained_read_set(
                    group.keys.into_iter().collect(),
                );
                QueryReadReceipt {
                    incomplete: group.completion.reasons(),
                    completion: group.completion,
                    reads: QueryReceiptReads::Retained(Box::new(RetainedQueryReads {
                        digest,
                        reads: CapturedMemoReads::flat(
                            keys,
                            group.runtime_cache_touched,
                            group.channels,
                            firsts.first_refusal.clone(),
                            firsts.first_execution_refusal.clone(),
                        ),
                    })),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{AnalyzerQueryScope, IAnalyzer, MultiAnalyzer, QueryReadIncomplete};
    use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn grouped_receipts_equal_member_and_nonmember_replays(
            inputs in prop::collection::vec((any::<bool>(), 0u8..4, 0usize..5, 0usize..4), 0..40),
            advisory in any::<bool>(),
        ) {
            let analyzer = MultiAnalyzer::default();
            let mut groups = GapSweepReceipts::default();
            let mut originals = Vec::new();
            for (index, &(member, provenance, count, key)) in inputs.iter().enumerate() {
                let (_, mut receipt) = QueryReadReceipt::capture_deferred(&analyzer, || {
                    analyzer.record_query_incomplete(QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider([brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable,brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SourceUnavailable,brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::SourceMismatch,brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::StoreError][key]),
                        scope: QueryReadIncomplete::GLOBAL_STOP,
                    });
                });
                let channels = ReadChannels {
                    unattributed_reads: key,
                    execution_dependences: count,
                    budget_dependences: count / 3,
                    request_pinned_dependences: count / 3,
                    refused_dependences: 0,
                    store_failed: key == 3,
                    persistence_refusals: key,
                    reuse_refused: key > 0,
                    named_not_retained_reuse_only: key == 2,
                    execution_provenance: match provenance {
                        0 | 3 => ExecutionDependenceProvenance::None,
                        1 => ExecutionDependenceProvenance::Explained,
                        _ => ExecutionDependenceProvenance::Unexplained,
                    },
                    verdict_causes: 0,
                    explicit_verdict: if count > 0 {
                        ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
                    } else { ReuseVerdict::Content },
                };
                let reads = CapturedMemoReads::flat(Arc::from([ReadKey::PathAbsent {
                        language: brokk_bifrost_core::analyzer::Language::Rust,
                        rel_path: format!("{key}.rs").into(),
                    }]), key > 1, channels, (index % 3 == 1).then(|| brokk_bifrost_core::profiling::ReadRefusal {
                        kind: "sweep_property", reason: index.to_string(), origin: std::panic::Location::caller(),
                    }), (index % 2 == 1).then(|| brokk_bifrost_core::profiling::ReadRefusal {
                        kind: "sweep_execution_property", reason: index.to_string(), origin: std::panic::Location::caller(),
                    }));
                if provenance == 3 {
                    // A content group has only stable completion and no
                    // execution channels; the other groups test mixed origins.
                    receipt.completion = CapturedCompletion::default();
                }
                let mut reads = reads;
                if provenance == 3 {
                    reads.channels.execution_dependences = 0;
                    reads.channels.budget_dependences = 0;
                    reads.channels.request_pinned_dependences = 0;
                    reads.channels.explicit_verdict = ReuseVerdict::Content;
                }
                let (keys, digest, _) = brokk_bifrost_store_api::read_ledger::retained_read_set(reads.materialize_keys().to_vec());
                receipt.reads = QueryReceiptReads::Retained(Box::new(RetainedQueryReads {
                    digest, reads: CapturedMemoReads::flat(keys, reads.runtime_cache_touched, reads.channels, reads.first_refusal, reads.first_execution_refusal),
                }));
                if provenance == 3 {
                    let QueryReceiptReads::Retained(reads) = &receipt.reads else { unreachable!() };
                    groups.push_content(&reads.reads, &receipt.completion);
                } else { groups.push_local(&receipt); }
                originals.push((member, receipt));
            }
            let folded = groups.finish();
            let first_refusal = originals.iter().find_map(|(_, receipt)| match &receipt.reads {
                QueryReceiptReads::Retained(reads) => reads.reads.first_refusal.as_ref().map(|refusal| refusal.reason.clone()),
                _ => unreachable!(),
            });
            let first_execution = originals.iter().find_map(|(_, receipt)| match &receipt.reads {
                QueryReceiptReads::Retained(reads) => reads.reads.first_execution_refusal.as_ref().map(|refusal| refusal.reason.clone()),
                _ => unreachable!(),
            });
            for receipt in &folded {
                let QueryReceiptReads::Retained(reads) = &receipt.reads else { unreachable!() };
                prop_assert_eq!(reads.reads.first_refusal.as_ref().map(|refusal| &refusal.reason), first_refusal.as_ref());
                prop_assert_eq!(reads.reads.first_execution_refusal.as_ref().map(|refusal| &refusal.reason), first_execution.as_ref());
            }
            let (_, sequential) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _advisory = advisory.then(|| AnalyzerQueryScope::for_advisory_read(&analyzer));
                for (member, receipt) in &originals {
                    let _proof = member.then(|| AnalyzerQueryScope::capturing_proof_completion(&analyzer));
                    receipt.replay(&analyzer);
                }
            });
            let (_, grouped) = QueryReadReceipt::capture_deferred(&analyzer, || {
                let _advisory = advisory.then(|| AnalyzerQueryScope::for_advisory_read(&analyzer));
                for receipt in &folded { receipt.replay(&analyzer); }
            });
            let mut sequential_keys = sequential.captured_keys();
            sequential_keys.sort_unstable();
            let mut grouped_keys = grouped.captured_keys();
            grouped_keys.sort_unstable();
            prop_assert_eq!(sequential_keys, grouped_keys);
            prop_assert_eq!(sequential.channels(), grouped.channels());
            prop_assert_eq!(sequential.incomplete_reasons(), grouped.incomplete_reasons());
            let QueryReceiptReads::Captured(sequential) = &sequential.reads else { unreachable!() };
            let QueryReceiptReads::Captured(grouped) = &grouped.reads else { unreachable!() };
            prop_assert_eq!(sequential.first_refusal().map(|value| (value.kind, value.reason)), grouped.first_refusal().map(|value| (value.kind, value.reason)));
            prop_assert_eq!(sequential.first_execution_refusal().map(|value| (value.kind, value.reason)), grouped.first_execution_refusal().map(|value| (value.kind, value.reason)));
        }
    }
}
