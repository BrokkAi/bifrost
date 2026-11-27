//! Payload fixtures and region accounting checks for the System allocator oracle.
use super::super::rust_crates::derivation::{SummaryDigest, TopologyDigest};
use super::RetainedHeap;
use brokk_bifrost_core::allocation_size::counting::check_region as check;
use std::mem::size_of;

fn witness() -> super::RustForeignWitness {
    use super::super::rust_crates::derivation::foreign_capture::LookupKey;
    let mut keys = Vec::with_capacity(13);
    keys.extend((0..11).map(|i| LookupKey::Name {
        unit_key: [2; 32],
        module_path: format!("crate::module{i}"),
        namespace: "value".into(),
        name: "item".repeat(7),
    }));
    super::RustForeignWitness {
        keys,
        key_digests: vec![[1; 32]; 11],
        digest: [2; 32],
    }
}

fn arena() -> super::ForeignEvidenceArena {
    use super::super::rust_crates::derivation::foreign_capture::{
        ForeignEvidenceArena, Reader, WitnessEvidence,
    };
    let w = witness();
    ForeignEvidenceArena::build(&[WitnessEvidence {
        reader: Reader::SurfaceLookup,
        unit_key: [2; 32],
        keys: w.keys,
        key_digests: w.key_digests,
        digest: w.digest,
    }])
    .unwrap()
    .0
}
fn frontier() -> super::RustContentFrontier {
    super::RustContentFrontier {
        workspace: super::super::WorkspaceId("workspace-fixture".repeat(3)),
        generation: super::super::GenerationId::from_persisted(0),
        raw_input: [3; 32],
        content_key: TopologyDigest([4; 32]),
        publication_context: None,
        evidence: super::RustEvidenceKey {
            consumer: [1; 32],
            content: TopologyDigest([4; 32]),
            evidence: [5; 32],
        },
        identities: vec![([1; 32], Some(SummaryDigest([2; 32]))); 7],
        availability: vec![
            (
                [1; 32],
                super::super::rust_crates::derivation::TopologyAvailability::Present,
                super::super::unit_summaries::ReadKind::ClosureBindings
            );
            7
        ],
        readers: vec![
            (
                [1; 32],
                super::super::rust_crates::derivation::foreign_capture::Reader::SurfaceLookup,
                [2; 32]
            );
            7
        ],
    }
}
// Called only by the CountingSystem integration binary. Each tuple records
// requested bytes, malloc_usable_size, and the fallback allowance independently.
fn audit_allocation(output: &mut Vec<(usize, usize, usize)>, pointer: *const u8, requested: usize) {
    if requested == 0 {
        return;
    }
    unsafe extern "C" {
        fn malloc_usable_size(pointer: *const std::ffi::c_void) -> usize;
    }
    // SAFETY: each pointer is a live buffer allocated by the test binary's System allocator.
    let usable = unsafe { malloc_usable_size(pointer.cast()) };
    output.push((
        requested,
        usable,
        brokk_bifrost_core::allocation_size::allocation_size(requested),
    ));
}

pub fn run() {
    // This validates the fallback against actual System size classes, not an
    // assumption that requested capacity equals usable allocator storage.
    for bytes in (1..=1024).chain([2047, 2048, 2049, 4095, 4096, 4097, 16383, 16384, 16385]) {
        let before = brokk_bifrost_core::allocation_size::counting::live_usable_bytes();
        let buffer = std::hint::black_box(Vec::<u8>::with_capacity(bytes));
        let usable = brokk_bifrost_core::allocation_size::counting::live_usable_bytes() - before;
        assert!(
            usable
                <= brokk_bifrost_core::allocation_size::fallback_allocation_size(buffer.capacity())
                    as i64
        );
        drop(buffer);
    }
    assert_eq!(brokk_bifrost_core::allocation_size::allocation_size(0), 0);
    check("store.rust-frontier-evidence.transient", witness);
    let value = arena();
    let mut allocations = Vec::new();
    value.visit_allocations_for_test(|pointer, requested| {
        audit_allocation(&mut allocations, pointer, requested)
    });
    println!(
        "FOREIGN_ARENA_ALLOCATION_AUDIT inline={} buffers={allocations:?}",
        size_of::<super::ForeignEvidenceArena>()
    );
    drop(value);
    let value = frontier();
    let mut allocations = Vec::new();
    for (pointer, requested) in [
        (value.workspace.0.as_ptr(), value.workspace.0.capacity()),
        (
            value.identities.as_ptr().cast(),
            value.identities.capacity() * size_of::<([u8; 32], Option<[u8; 32]>)>(),
        ),
        (
            value.availability.as_ptr().cast(),
            value.availability.capacity()
                * size_of::<(
                    [u8; 32],
                    super::super::rust_crates::derivation::TopologyAvailability,
                    super::super::unit_summaries::ReadKind,
                )>(),
        ),
        (
            value.readers.as_ptr().cast(),
            value.readers.capacity()
                * size_of::<(
                    [u8; 32],
                    super::super::rust_crates::derivation::foreign_capture::Reader,
                    [u8; 32],
                )>(),
        ),
    ] {
        audit_allocation(&mut allocations, pointer, requested);
    }
    println!(
        "FOREIGN_FRONTIER_ALLOCATION_AUDIT inline={} buffers={allocations:?}",
        size_of::<super::RustContentFrontier>()
    );
    drop(value);
    check("store.rust-frontier-evidence", arena);
    check("store.rust-content-frontiers", frontier);
    check("store.python-binding-rows", || {
        use super::super::python_binding_rows::{BindingSlot, PythonBindingRows};
        let mut rows = PythonBindingRows::default();
        rows.slots = (0..12)
            .map(|i| BindingSlot {
                slot: i,
                scope: 0,
                name: format!("binding_{i}"),
                whole_scope: false,
            })
            .collect();
        rows
    });
    check(
        "store.rust-macro-include-overlays",
        super::super::resolution_operation::allocation_test_macro_overlay,
    );
    check(
        "store.selected-macro-inputs",
        super::super::resolution_operation::allocation_test_selected_macro_inputs,
    );
    brokk_bifrost_rust::lexical_scope::check_allocated_lexical_regions();
    brokk_bifrost_rust::cache::check_allocated_fact_regions();
    // semantic.complete_artifact is deliberately excluded: its payload remains
    // an aggregate row model, converted with the refusing artifact paths later.
    let mut raw = RetainedHeap::default();
    raw.add(size_of::<Vec<u64>>() + size_of::<String>());
    raw.vec(&Vec::<u64>::with_capacity(7));
    raw.add_allocation(4);
    #[cfg(target_pointer_width = "64")]
    assert_eq!(raw.total(), 108, "master refusing census byte pin");
}
