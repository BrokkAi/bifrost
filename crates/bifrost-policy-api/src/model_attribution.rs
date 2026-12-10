//! Bounded model-attribution metadata for policy findings.

use crate::{RetainedSize, retained_extra};
use brokk_bifrost_flow_api::model_attribution::BoundedContributors;
use serde::{Deserialize, Serialize};
use std::mem::size_of;

/// The causal role of a selected approximate Rust model record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelAttributionRole {
    Source,
    Sink,
    Summary,
    Declaration,
    Store,
    ReadDependency,
}

/// One approximation-bearing record considered in a finding derivation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttributionContributor {
    pub role: ModelAttributionRole,
    pub pack_digest: String,
    pub record_id: String,
    pub built_from: String,
    pub resolved: String,
    pub direction: String,
    pub mismatch_kinds: Vec<String>,
    pub selection_rule_id: String,
    pub selection_rule_version: u32,
}

/// Bounded detail about an approximation whose marker cannot be dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAttribution {
    pub approximate: bool,
    pub contributors: Vec<ModelAttributionContributor>,
    pub contributors_complete: bool,
    pub omitted_at_least: u32,
}

impl ModelAttribution {
    pub fn from_full(contributors: Vec<ModelAttributionContributor>, cap: usize) -> Self {
        Self::from_bounded(BoundedContributors::from_full(contributors, cap))
    }

    pub fn from_bounded(bounded: BoundedContributors<ModelAttributionContributor>) -> Self {
        let contributors_complete = bounded.contributors_complete();
        let omitted_at_least = bounded.omitted_at_least().try_into().unwrap_or(u32::MAX);
        Self {
            approximate: bounded.approximate_contributed,
            contributors: bounded.contributors,
            contributors_complete,
            omitted_at_least,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.approximate || self.contributors.is_empty() && self.omitted_at_least == 0 {
            return Err("approximate attribution needs a marker and contributor evidence");
        }
        if self.contributors_complete == (self.omitted_at_least > 0) {
            return Err("model-attribution completeness disagrees with omitted lower bound");
        }
        if self.contributors.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("approximate contributors must be sorted and distinct");
        }
        for pair in self.contributors.windows(2) {
            if pair[0].role == pair[1].role
                && pair[0].pack_digest == pair[1].pack_digest
                && pair[0].record_id == pair[1].record_id
                && pair[0].built_from == pair[1].built_from
                && pair[0].resolved == pair[1].resolved
                && pair[0].direction == pair[1].direction
            {
                return Err("one approximate contributor key has conflicting selection reasons");
            }
        }
        for contributor in &self.contributors {
            if contributor.pack_digest.is_empty() || contributor.record_id.is_empty() {
                return Err("approximate contributor needs pack and record identity");
            }
            let built = semver::Version::parse(&contributor.built_from)
                .map_err(|_| "invalid built-from version in model attribution")?;
            let resolved = semver::Version::parse(&contributor.resolved)
                .map_err(|_| "invalid resolved version in model attribution")?;
            let expected = match built.cmp(&resolved) {
                std::cmp::Ordering::Less => "older_artifact",
                std::cmp::Ordering::Greater => "newer_artifact",
                std::cmp::Ordering::Equal => "same_version",
            };
            if contributor.direction != expected {
                return Err("model-attribution direction disagrees with artifact versions");
            }
            if contributor.selection_rule_id != "cargo-compatible-nearest"
                || contributor.selection_rule_version != 1
            {
                return Err("unsupported model-attribution selection rule");
            }
            if built != resolved && contributor.mismatch_kinds.is_empty() {
                return Err("model-attribution mismatch kinds cannot be empty");
            }
            if contributor
                .mismatch_kinds
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            {
                return Err("model-attribution mismatch kinds must be sorted and distinct");
            }
            if contributor.mismatch_kinds.iter().any(|kind| {
                !matches!(
                    kind.as_str(),
                    "version_nearby" | "feature_superset" | "format_converted"
                )
            }) {
                return Err("unknown model-attribution mismatch kind");
            }
        }
        Ok(())
    }

    pub fn merge(&self, other: &Self, cap: usize) -> Self {
        Self::from_bounded(self.as_bounded().merge(&other.as_bounded(), cap))
    }

    /// The same marker with every contributor shed into `omitted_at_least`.
    #[doc(hidden)]
    pub fn without_detail(&self) -> Self {
        // Build the empty list directly: truncating a merged list would keep
        // its allocation, which retained-size accounting counts.
        let total = self.contributors.len() as u64 + u64::from(self.omitted_at_least);
        Self {
            approximate: self.approximate,
            contributors: Vec::new(),
            contributors_complete: false,
            omitted_at_least: u32::try_from(total).unwrap_or(u32::MAX),
        }
    }

    pub fn as_bounded(&self) -> BoundedContributors<ModelAttributionContributor> {
        BoundedContributors {
            approximate_contributed: self.approximate,
            contributors: self.contributors.clone(),
            total_lower_bound: self
                .contributors
                .len()
                .saturating_add(self.omitted_at_least as usize),
            truncated: !self.contributors_complete,
        }
    }
}

impl RetainedSize for ModelAttributionContributor {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.pack_digest.capacity())
            .saturating_add(self.record_id.capacity())
            .saturating_add(self.built_from.capacity())
            .saturating_add(self.resolved.capacity())
            .saturating_add(self.direction.capacity())
            .saturating_add(self.mismatch_kinds.capacity() * size_of::<String>())
            .saturating_add(
                self.mismatch_kinds
                    .iter()
                    .map(String::capacity)
                    .sum::<usize>(),
            )
            .saturating_add(self.selection_rule_id.capacity())
    }
}

impl RetainedSize for ModelAttribution {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(retained_extra(&self.contributors))
    }
}
