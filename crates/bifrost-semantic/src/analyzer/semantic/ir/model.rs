pub use brokk_bifrost_semantic_api::analyzer::semantic::ir::model::*;

pub trait ProcedureSemanticsPartsExt {
    fn logical_drops(&self) -> impl Iterator<Item = LogicalDropFact<'_>>;
}

impl ProcedureSemanticsPartsExt for ProcedureSemanticsParts {
    fn logical_drops(&self) -> impl Iterator<Item = LogicalDropFact<'_>> {
        super::artifact::logical_drops(&self.drops, &self.cleanup_chains)
    }
}

#[cfg(test)]
mod value_flow_hash_stability {
    use super::*;
    use crate::analyzer::semantic::ids::{AllocationId, MemoryLocationId};
    use std::hash::{Hash, Hasher};

    #[derive(Default)]
    struct HashBytes(Vec<Vec<u8>>);

    macro_rules! numeric_write {
        ($name:ident, $ty:ty) => {
            fn $name(&mut self, value: $ty) {
                self.write(&value.to_le_bytes());
            }
        };
    }

    impl Hasher for HashBytes {
        fn finish(&self) -> u64 {
            0
        }
        fn write(&mut self, bytes: &[u8]) {
            self.0.push(bytes.to_vec());
        }
        numeric_write!(write_u8, u8);
        numeric_write!(write_u16, u16);
        numeric_write!(write_u32, u32);
        numeric_write!(write_u64, u64);
        numeric_write!(write_u128, u128);
        numeric_write!(write_i8, i8);
        numeric_write!(write_i16, i16);
        numeric_write!(write_i32, i32);
        numeric_write!(write_i64, i64);
        numeric_write!(write_i128, i128);
        fn write_usize(&mut self, value: usize) {
            self.write_u64(u64::try_from(value).unwrap());
        }
        fn write_isize(&mut self, value: isize) {
            self.write_i64(i64::try_from(value).unwrap());
        }
    }

    #[test]
    fn encoded_hash_is_stable() {
        use crate::analyzer::semantic::ids::SemanticDigestHasher;
        let kinds = [
            ValueFlowKind::Local,
            ValueFlowKind::OwnershipUnknown,
            ValueFlowKind::Transfer(ValueTransfer {
                kind: TransferKind::Copy,
                operation: TransferOperation::None,
            }),
            ValueFlowKind::BackingStore {
                offset: BackingStoreOffset::Zero,
            },
            ValueFlowKind::IntegerOffset {
                offset: SignedIntegerMagnitude::new(false, 3),
            },
            ValueFlowKind::BackingStoreAlternative {
                offset: BackingStoreOffset::Zero,
                allocation: AllocationId::new(2),
            },
            ValueFlowKind::Parameter,
            ValueFlowKind::Receiver,
            ValueFlowKind::Return,
            ValueFlowKind::IndexedReturn { ordinal: 2 },
            ValueFlowKind::ReferenceBoxing,
            ValueFlowKind::ReferenceUnboxing,
            ValueFlowKind::LanguageDefined,
            ValueFlowKind::ByValueCapture,
            ValueFlowKind::AddressOf,
            ValueFlowKind::MemoryLoad {
                location: MemoryLocationId::new(2),
            },
        ];
        let mut actual = String::new();
        for kind in kinds {
            let mut bytes = HashBytes::default();
            kind.hash(&mut bytes);
            let encoded = bytes
                .0
                .iter()
                .map(|chunk| {
                    chunk
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("/");
            let mut digest =
                SemanticDigestHasher::new(b"bifrost-value-flow-kind-hash-stability-v1");
            kind.hash(&mut digest);
            actual.push_str(&format!(
                "{} {} {}\n",
                kind.label(),
                encoded,
                digest.finish_digest()
            ));
        }
        assert_eq!(
            actual,
            include_str!("../../../../tests/fixtures/value-flow-kind-hash-v1.txt")
        );
    }
}
