//! #16578 S3: member reads through a generic impl's `self.value`.
//!
//! These tests exercise the Rust lowering and the native typed resolution
//! operation together through the parsed-fixture service.
//!
//! A single module holds the trait, the struct, the impl and the impl-only
//! macro. An impl-only macro in that module keeps the bound *method* lookup
//! open, because it could add an inherent method to a concrete receiver; that
//! fail-closed rule is not this slice's to relax. The substitution itself is
//! still observable: the field read's projected value must be the bound trait
//! the impl's formal names, not the struct's unbounded formal.

use crate::resolution::fact_lowering::{LoweredSemanticRole, LoweringGapOrigin};
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionGapKind, ResolutionIdentifierRole, ResolutionNamespace,
};
use brokk_bifrost_test_macros::hardwon;

use super::fixture_support::*;
use super::*;

/// The trait, the struct, the impl and the impl-only macro share one module.
/// The macro cannot declare a field, so the own-field reads are settled; it can
/// add methods and `Deref` impls, so a missing field and a method lookup stay
/// open. The item macro's module declares a module item, so it keeps even its
/// own-field read open.
const GENERIC_IMPL_SELF: &str = r#"pub trait RetainedBytes { fn retained_bytes(&self) -> usize; }
pub trait Measured { fn measured(&self) -> usize; }
pub struct Concrete;
impl RetainedBytes for Concrete { fn retained_bytes(&self) -> usize { 0 } }
pub struct Certified<V, A> { pub value: V, pub fill_authority: A }
macro_rules! bookkeeping {
    ($target:ty) => {
        impl $target { fn bookkeeping_probe(&self) -> usize { 0 } }
    };
}
bookkeeping!(Concrete);
impl<V: RetainedBytes, A: RetainedBytes> RetainedBytes for Certified<V, A> {
    fn retained_bytes(&self) -> usize {
        self.value.retained_bytes() + self.fill_authority.retained_bytes()
    }
}
impl<V: RetainedBytes, A: RetainedBytes> Certified<V, A> {
    pub fn method_probe(&self) -> usize { self.some_method() }
    pub fn missing_field_probe(&self) -> usize { self.missing }
}
pub fn concrete(c: Certified<Concrete, Concrete>) -> usize { c.value.retained_bytes() }
pub mod unbounded {
    use super::*;
    impl<V> Measured for Certified<V, Concrete> {
        fn measured(&self) -> usize { self.value.retained_bytes() }
    }
}
pub mod items_open {
    use super::*;
    pub struct Inner<V> { pub value: V }
    macro_rules! extra_items { () => { pub mod extra {} }; }
    extra_items!();
    pub fn probe(inner: &Inner<Concrete>) -> usize { inner.value.retained_bytes() }
}
"#;

fn reference_at(fixture: &ParsedRustFixture, marker: &str, name: &str) -> SemanticId {
    let position = fixture
        .source
        .find(marker)
        .unwrap_or_else(|| panic!("fixture lacks marker {marker:?}"))
        + marker
            .find(name)
            .unwrap_or_else(|| panic!("marker {marker:?} lacks {name:?}"));
    // A field read is a Value reference, a call is a Callable one and a type
    // is a Type one.
    let site = [
        ResolutionNamespace::Callable,
        ResolutionNamespace::Value,
        ResolutionNamespace::Type,
    ]
    .into_iter()
    .find_map(|namespace| {
        fixture.facts.identifiers.iter().find_map(|identifier| {
            (identifier.role == ResolutionIdentifierRole::Reference
                && identifier.namespace == namespace
                && fixture.facts.sites[identifier.site.index()].start_byte == position)
                .then_some(identifier.site)
        })
    })
    .unwrap_or_else(|| panic!("no reference at byte {position}"));
    lowered_semantic_at(&fixture.lexical, site, LoweredSemanticRole::Reference)
}

fn resolve(fixture: &ParsedRustFixture, marker: &str, name: &str) -> FactResolutionAnswer {
    let reference = reference_at(fixture, marker, name);
    fixture
        .service
        .resolve_reference(reference, &CancellationToken::new())
        .expect("the parsed fixture resolves every reference")
}

fn gap_reasons(
    fixture: &ParsedRustFixture,
    kind: ResolutionGapKind,
) -> Vec<ResolutionIncompleteReason> {
    fixture
        .lexical
        .gaps()
        .iter()
        .filter(|gap| gap.origin() == LoweringGapOrigin::Extracted(kind))
        .map(|gap| ResolutionIncompleteReason::UnsupportedSemantic(gap.reason_semantic()))
        .collect()
}

/// The one value a field read projects, when it is exactly one runtime value.
fn singleton_type_identity(answer: &FactResolutionAnswer) -> Option<SemanticId> {
    let [frontier] = answer.projected_frontiers.as_ref() else {
        return None;
    };
    let [ResolutionSlotValue::Runtime { ty, .. }] = frontier.possible_values() else {
        return None;
    };
    (ty.indirection() == 0 && ty.reference_indirection() == 0).then_some(ty.identity())
}

#[test]
#[hardwon(
    "#16578: self.value.retained_bytes() in a generic impl did not substitute the impl's bounded V for the struct's formal"
)]
fn generic_impl_self_field_read_substitutes_the_impls_bounded_formal() {
    let fixture = parsed_rust_fixture(GENERIC_IMPL_SELF, b"generic-impl-self-positive");
    let retained_bytes = definition_after(&fixture, "pub trait RetainedBytes", "RetainedBytes");
    let concrete = definition_after(&fixture, "pub struct Concrete", "Concrete");
    let field = definition_after(&fixture, "pub struct Certified", "value");

    // Inside the generic impl the own field read is complete: the impl-only
    // macro cannot shadow a field the struct declares.
    let field_read = resolve(&fixture, "self.value.retained_bytes()", "value");
    assert_eq!(field_read.binding().targets(), &[field]);
    assert_eq!(
        field_read.binding().completion(),
        &ResolutionCompletion::Complete,
        "own field read completion: {:?}",
        field_read.binding().completion()
    );
    // The field's projected value is the impl's bound `V`, whose identity is
    // the trait: the struct's unbounded formal and its `InferredType` gap are
    // gone.
    assert_eq!(
        singleton_type_identity(&field_read),
        Some(retained_bytes),
        "field value frontiers: {:?}",
        field_read.projected_frontiers
    );
    // The concrete receiver's written arguments substitute `Concrete`.
    let concrete_read = resolve(&fixture, "c.value.retained_bytes()", "value");
    assert_eq!(
        singleton_type_identity(&concrete_read),
        Some(concrete),
        "concrete field value frontiers: {:?}",
        concrete_read.projected_frontiers
    );
    assert_eq!(
        concrete_read.binding().completion(),
        &ResolutionCompletion::Complete
    );
}

#[test]
#[hardwon(
    "#16578: an unbounded generic impl's self field read kept the declared struct formal instead of staying open with inferred_type"
)]
fn unbounded_generic_impl_self_field_read_stays_open() {
    let source = r#"pub trait RetainedBytes { fn retained_bytes(&self) -> usize; }
pub trait Measured { fn measured(&self) -> usize; }
pub struct Concrete;
impl RetainedBytes for Concrete { fn retained_bytes(&self) -> usize { 0 } }
pub struct Certified<V, A> { pub value: V, pub fill_authority: A }
impl<V> Measured for Certified<V, Concrete> {
    fn measured(&self) -> usize { self.value.retained_bytes() }
}
"#;
    let fixture = parsed_rust_fixture(source, b"generic-impl-self-unbounded");
    let retained_bytes = definition_after(&fixture, "pub trait RetainedBytes", "retained_bytes");
    let answer = resolve(&fixture, "self.value.retained_bytes()", "retained_bytes");
    assert!(
        !answer.binding().targets().contains(&retained_bytes),
        "an unbounded formal cannot prove retained_bytes: {:?}",
        answer.binding().targets()
    );
    let inferred = gap_reasons(&fixture, ResolutionGapKind::InferredType);
    assert!(
        !inferred.is_empty(),
        "the unbounded formal carries an InferredType gap"
    );
    assert!(
        inferred
            .iter()
            .any(|reason| answer.binding().completion().contains_reason(*reason)),
        "completion keeps the unbounded formal's reason: {:?}",
        answer.binding().completion()
    );
}

#[test]
#[hardwon(
    "#16578: an impl-only macro kept own-field reads open, while missing fields, methods and item macros kept their own reasons"
)]
fn impl_only_macro_exempts_only_an_own_field_read() {
    let fixture = parsed_rust_fixture(GENERIC_IMPL_SELF, b"generic-impl-self-macro");
    let impl_macro = gap_reasons(&fixture, ResolutionGapKind::UnexpandedImplMacro);
    let item_macro = gap_reasons(&fixture, ResolutionGapKind::UnexpandedItemMacro);
    assert!(!impl_macro.is_empty(), "the fixture declares an impl macro");
    assert!(!item_macro.is_empty(), "the fixture declares an item macro");

    let own_field = resolve(&fixture, "self.value.retained_bytes()", "value");
    assert_eq!(
        own_field.binding().completion(),
        &ResolutionCompletion::Complete,
        "the impl-only macro cannot shadow an own field"
    );

    let missing = resolve(&fixture, "self.missing", "missing");
    assert!(missing.binding().targets().is_empty());
    assert!(
        impl_macro
            .iter()
            .any(|reason| missing.binding().completion().contains_reason(*reason)),
        "a missing field stays open: {:?}",
        missing.binding().completion()
    );

    let method = resolve(&fixture, "self.some_method()", "some_method");
    assert!(
        impl_macro
            .iter()
            .any(|reason| method.binding().completion().contains_reason(*reason)),
        "a method lookup stays open: {:?}",
        method.binding().completion()
    );

    let item_macro_field = resolve(&fixture, "inner.value.retained_bytes()", "value");
    assert!(
        item_macro.iter().any(|reason| item_macro_field
            .binding()
            .completion()
            .contains_reason(*reason)),
        "an item macro keeps an own-field read open: {:?}",
        item_macro_field.binding().completion()
    );
}
