//! Stable public policy finding identities.

use crate::{Sha256ValueError, parse_lower_sha256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingIdentityStability {
    Strong,
    Weak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyFindingId([u8; 32]);

pub type PolicyFindingIdParseError = Sha256ValueError;

impl PolicyFindingId {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// Rebuild an identity previously minted from an anchor.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
impl FromStr for PolicyFindingId {
    type Err = PolicyFindingIdParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_lower_sha256(value).map(Self)
    }
}
impl fmt::Display for PolicyFindingId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}
impl Serialize for PolicyFindingId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for PolicyFindingId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
