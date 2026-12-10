#![cfg(all(feature = "test-support", target_os = "linux"))]

use brokk_bifrost_core::allocation_size::counting::{
    CountingSystem, live_jemalloc_bytes, live_usable_bytes,
};
use brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector;
use brokk_bifrost_core::analyzer::structural::admission::{AdmissionFrame, StructuralAdmission};
use brokk_bifrost_core::analyzer::structural::callable::CallSiteContext;
use brokk_bifrost_core::analyzer::structural::collector::{
    StructuralFactCollector, StructuralFactCollectorStop,
};
use brokk_bifrost_core::analyzer::structural::spec::{
    CompiledKinds, EmbeddedSyntaxForest, StructuralSpec,
};
use brokk_bifrost_core::analyzer::tree_walk::ParentIndex;
use brokk_bifrost_core::execution_memory_budget::{MemoryBudgetExceeded, MemoryBudgetScope};

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

#[derive(Default)]
struct Owner {
    live: usize,
    peak: usize,
    limit: usize,
}

impl StructuralAdmission for Owner {
    fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
        let Some(total) = self.live.checked_add(bytes).filter(|&n| n <= self.limit) else {
            return Err(MemoryBudgetExceeded {
                scope: MemoryBudgetScope::Request,
                attempted_bytes: bytes,
                live_bytes: self.live,
                capacity_bytes: self.limit,
            });
        };
        self.live = total;
        self.peak = self.peak.max(total);
        Ok(())
    }

    fn release(&mut self, bytes: usize) {
        self.live -= bytes;
    }
}

#[test]
fn parent_index_admits_its_table_and_refuses_before_growth() {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .unwrap();
    let source = format!("fn f() {{ {} }}", "let x = 1; ".repeat(400));
    let tree = parser.parse(&source, None).unwrap();
    let root = tree
        .root_node()
        .named_child(0)
        .unwrap()
        .child_by_field_name("body")
        .unwrap();

    let mut refused = Owner {
        limit: 0,
        ..Owner::default()
    };
    {
        let mut index = ParentIndex::unindexed();
        let mut frame = AdmissionFrame::new(&mut refused);
        assert!(index.try_record_children(root, &mut frame).is_err());
        assert!(!index.contains(root.child(0).unwrap()));
    }
    assert_eq!(refused.live, 0);

    let mut owner = Owner {
        limit: usize::MAX,
        ..Owner::default()
    };
    let usable_before = live_usable_bytes();
    let jemalloc_before = live_jemalloc_bytes();
    {
        let mut frame = AdmissionFrame::new(&mut owner);
        let index = ParentIndex::try_new(root, &mut frame).unwrap();
        let usable = live_usable_bytes() - usable_before;
        let jemalloc = live_jemalloc_bytes() - jemalloc_before;
        // Drop the index before the guard, as required by its owner contract.
        assert!(index.contains(root.child(0).unwrap()));
        drop(index);
        drop(frame);
        assert!(usable > 0 && jemalloc > 0);
        assert!((usable as usize) <= owner.peak);
        assert!((jemalloc as usize) <= owner.peak);
    }
    assert_eq!(owner.live, 0);

    let spec = &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC;
    let grammar = tree_sitter_rust::LANGUAGE.into();
    let forest =
        EmbeddedSyntaxForest::parse(spec, tree.root_node(), &source, usize::MAX, None).unwrap();
    let kinds = CompiledKinds::compile(&grammar, spec.kind_table());
    let context = CallSiteContext::default();
    let mut owner = Owner {
        limit: usize::MAX,
        ..Owner::default()
    };
    let usable_before = live_usable_bytes();
    let jemalloc_before = live_jemalloc_bytes();
    let (usable, jemalloc) = {
        let mut frame = AdmissionFrame::new(&mut owner);
        let mut facts =
            PrimarySourceFactCollector::try_new_with_admission(&source, &mut frame).unwrap();
        forest
            .try_register_occurrences_with_admission(&mut facts, None, &mut frame)
            .unwrap();
        let mut collector = StructuralFactCollector::new(
            spec,
            &source,
            &context,
            ParentIndex::unindexed(),
            usize::MAX,
            None,
        )
        .with_admission(&mut frame);
        collector
            .collect_syntax(tree.root_node(), None, &forest, &kinds, &mut facts)
            .unwrap();
        let rows = collector.finish(tree.root_node()).unwrap();
        let usable = live_usable_bytes() - usable_before;
        let jemalloc = live_jemalloc_bytes() - jemalloc_before;
        assert!(rows.work_item_count() > 0);
        drop(rows);
        drop(facts);
        (usable, jemalloc)
    };
    assert_eq!(owner.live, 0);
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        (usable as usize) <= owner.peak,
        "usable={usable} peak={}",
        owner.peak
    );
    assert!(
        (jemalloc as usize) <= owner.peak,
        "jemalloc={jemalloc} peak={}",
        owner.peak
    );

    let mut owner = Owner {
        limit: 256,
        ..Owner::default()
    };
    {
        let mut frame = AdmissionFrame::new(&mut owner);
        let mut facts =
            PrimarySourceFactCollector::try_new_with_admission(&source, &mut frame).unwrap();
        let mut collector = StructuralFactCollector::new(
            spec,
            &source,
            &context,
            ParentIndex::unindexed(),
            usize::MAX,
            None,
        )
        .with_admission(&mut frame);
        assert!(matches!(
            collector.collect_syntax(tree.root_node(), None, &forest, &kinds, &mut facts),
            Err(StructuralFactCollectorStop::Memory(_))
        ));
    }
    assert_eq!(owner.live, 0);
}
