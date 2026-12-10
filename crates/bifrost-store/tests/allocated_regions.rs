#![cfg(all(feature = "test-support", target_os = "linux"))]
mod standalone_host;

use brokk_bifrost_test_macros::hardwon;
#[global_allocator]
static ALLOCATOR: brokk_bifrost_core::allocation_size::counting::CountingSystem =
    brokk_bifrost_core::allocation_size::counting::CountingSystem;

#[test]
#[hardwon("#12817: retained allocations exceeded the budget charge")]
fn allocated_regions_cover_live_system_allocations() {
    brokk_bifrost_store::analyzer::store::cache_budget::allocation_tests::run();
    locator_allocations_are_covered();
}

fn locator_allocations_are_covered() {
    use brokk_bifrost_core::allocation_size::counting::live_usable_bytes;
    use brokk_bifrost_store::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, SemanticLanguage,
        SemanticLocator, SemanticRole, SourceAnchor, SourcePosition, SourceSpan, WorkspaceMountId,
        WorkspaceRelativePath,
    };
    use std::hash::{DefaultHasher, Hash, Hasher};

    let make = || {
        let point = SourcePosition::new(0, 0, 0);
        let anchor = SourceAnchor::new(SourceSpan::new(point, point).unwrap(), 0);
        SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"locator-accounting"),
            WorkspaceRelativePath::new("src/example.rs").unwrap(),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            DeclarationLocator::new(vec![
                DeclarationSegment::named(DeclarationSegmentKind::File, "example", anchor, 0)
                    .unwrap(),
            ])
            .unwrap(),
            SemanticRole::Procedure,
            anchor,
        )
    };
    let before = live_usable_bytes();
    let unique = make();
    let usable = live_usable_bytes() - before;
    assert!(unique.retained_heap_bytes() >= usable as usize);
    let shared = unique.clone();
    drop(unique);
    assert!(shared.retained_heap_bytes() >= (live_usable_bytes() - before) as usize);
    let other = make();
    assert_eq!(shared, other);
    assert_eq!(shared.cmp(&other), std::cmp::Ordering::Equal);
    let hash = |locator: &SemanticLocator| {
        let mut hasher = DefaultHasher::new();
        locator.hash(&mut hasher);
        hasher.finish()
    };
    assert_eq!(hash(&shared), hash(&other));

    let mut remounted = shared.clone();
    let old_anchor = shared.declaration().segments()[0].anchor();
    let point = SourcePosition::new(1, 0, 1);
    let new_anchor = SourceAnchor::new(SourceSpan::new(point, point).unwrap(), 0);
    remounted.remount_file_declaration(old_anchor, new_anchor);
    assert_eq!(shared.declaration().segments()[0].anchor(), old_anchor);
    assert_eq!(remounted.declaration().segments()[0].anchor(), new_anchor);

    // A dispatch family can retain many independently created locators.
    let mut family = Vec::with_capacity(8);
    let before_family = live_usable_bytes();
    for _ in 0..8 {
        family.push(make());
    }
    let family_usable = live_usable_bytes() - before_family;
    let family_charge: usize = family
        .iter()
        .map(SemanticLocator::retained_heap_bytes)
        .sum();
    assert!(family_charge >= family_usable as usize);

    // A retained finding can hold two locators sharing the same backing.
    let before_finding = live_usable_bytes();
    let entry = make();
    let meeting = entry.clone();
    let finding_usable = live_usable_bytes() - before_finding;
    let finding_charge = entry.retained_heap_bytes() + meeting.retained_heap_bytes();
    assert!(finding_charge >= finding_usable as usize);

    let before_declaration = live_usable_bytes();
    let declaration = DeclarationLocator::new(vec![
        DeclarationSegment::named(DeclarationSegmentKind::Function, "nested", old_anchor, 0)
            .unwrap(),
    ])
    .unwrap();
    let declaration_usable = live_usable_bytes() - before_declaration;
    assert!(declaration.retained_heap_bytes() >= declaration_usable as usize);
}
