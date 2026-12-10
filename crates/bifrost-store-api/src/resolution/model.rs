//! Immutable algebra values for compositional name resolution.

use std::collections::BTreeSet;

use std::fmt;

use std::hash::Hash;

use brokk_bifrost_core::analyzer::canonical_hash::write_lower_hex;

use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
use brokk_bifrost_core::analyzer::structural::resolution::CandidateOutcome;
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
use brokk_bifrost_core::analyzer::structural::resolution::ResolutionCompletionKind;
use brokk_bifrost_core::analyzer::structural::resolution::ResolutionCompletionReasonKind;
use brokk_bifrost_core::analyzer::structural::resolution::ResolutionWitnessKind;

use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_core::hash::set_with_capacity;

use super::completion_reasons::CompletionReasonUnion;
use super::completion_reasons::CompletionReasons;

use super::never_cancelled;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum BindingOrigin {
    LocalOrInherited,
    ExplicitImport,
    WildcardImport,
    SameCompilationUnitPackage,
    OtherCompilationUnitPackage,
    SingleTypeImport,
    OnDemandImport,
    SamePackage,
    StarImport,
    RootPackage,
    DefaultImport,
}

/// Which of the four spaces one runtime identity's payload lives in, read
/// from the identity's own top three bits.
///
/// A runtime identity used to be a 32-byte digest whose first eight bytes were
/// its mount's prefix, so "which space is this" was a byte compare against a
/// reserved prefix. It is a number now and the kind bits say it directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum ResolutionIdentityKind {
    /// One blob's own identity: a mount ordinal and a catalog position.
    Local = 0,
    /// One interned shared name. `SemanticId` only.
    Shared = 1,
    /// A number one operation minted for itself and drops with itself.
    Operation = 2,
    /// `BindingNodeId` only, payload zero: the universal root boundary.
    Reserved = 3,
}

impl ResolutionIdentityKind {
    fn from_bits(bits: u64) -> Self {
        match bits {
            0 => Self::Local,
            1 => Self::Shared,
            2 => Self::Operation,
            3 => Self::Reserved,
            other => panic!("a runtime identity kind is one of four values: {other}"),
        }
    }
}

/// The bit the kind starts at; everything below it is the payload.
const IDENTITY_KIND_SHIFT: u32 = 61;
const IDENTITY_PAYLOAD_MASK: u64 = (1 << IDENTITY_KIND_SHIFT) - 1;

/// The bit a `Local` identity's mount ordinal starts at; everything below it
/// is the catalog position that is the identity's storage-local key.
const LOCAL_ORDINAL_SHIFT: u32 = 32;
const LOCAL_KEY_MASK: u64 = (1 << LOCAL_ORDINAL_SHIFT) - 1;

/// One past the highest mount ordinal a `Local` identity can name.
///
/// `SelectedResolutionMountOrdinal` is a `u32` and tract selects about 900
/// persisted mounts, so 29 bits is four orders of magnitude of headroom. What
/// it buys is the 32 bits below it for the catalog position, which is the
/// range `MountedIdentities::new` already asserts a blob's catalog fits.
#[doc(hidden)]
pub const MOUNT_ORDINAL_LIMIT: u32 = 1 << 29;

/// The ordinal a lowering mints its identities under, before its artifact is
/// mounted anywhere.
///
/// A lowered artifact's catalog positions are known only after `finish`, and
/// the ordinal it will be mounted at only when a selection mounts it, so the
/// lowering mints under this value and the mount splices its own ordinal in.
/// `MountRebaser::register_mount` asserts no mount takes it, so an unmounted
/// identity that escapes is a panic rather than an identity attributed to the
/// wrong blob.
#[doc(hidden)]
pub const UNMOUNTED_ORDINAL: u32 = MOUNT_ORDINAL_LIMIT - 1;

/// The first `Operation` payload that belongs to a selected context rather
/// than to the operation that reads it.
///
/// Both mint `Operation` identities from a digest-to-number table, and the two
/// tables cannot share a numbering: a selected context is built before any
/// operation exists and may be attached to more than one operation over a
/// retained selection, so an operation's counter and a context's counter both
/// start at zero and would hand the same number to two different structures.
/// Bit 60 of the payload is what separates them, which leaves each side 2^60
/// distinct identities. An operation's number is asserted below this base
/// where it is minted, a context's is asserted below it and then offset by it,
/// and `SelectedResolutionContextSet` asserts at attachment that nothing it
/// carries lands in the operation's half.
#[doc(hidden)]
pub const CONTEXT_OPERATION_BASE: u64 = 1 << 60;

// Fixture aliases occupy a separate test-only range so real query aliases
// cannot accidentally claim their content in the demand-local registry.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const FIXTURE_OPERATION_BASE: u64 = 1 << 59;

macro_rules! numeric_id {
    ($name:ident, $mounted_visibility:vis, $operation_number_visibility:vis, $fixture_visibility:vis, $coordinate_visibility:vis, $key_visibility:vis) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u64);

        impl $name {
            fn of_kind(kind: ResolutionIdentityKind, payload: u64) -> Self {
                assert!(
                    payload <= IDENTITY_PAYLOAD_MASK,
                    "a runtime identity payload fits the 61 bits milestone 4's layout \
                     gives it: {payload}"
                );
                Self(((kind as u64) << IDENTITY_KIND_SHIFT) | payload)
            }

            #[doc(hidden)] pub fn kind(self) -> ResolutionIdentityKind {
                ResolutionIdentityKind::from_bits(self.0 >> IDENTITY_KIND_SHIFT)
            }

            const fn payload(self) -> u64 {
                self.0 & IDENTITY_PAYLOAD_MASK
            }

            /// One identity a blob owns, at a mount ordinal and the catalog
            /// position that is its storage-local key.
            #[doc(hidden)]
            $mounted_visibility fn local(ordinal: u32, local_key: u32) -> Self {
                assert!(
                    ordinal < MOUNT_ORDINAL_LIMIT,
                    "a mount ordinal fits the 29 bits milestone 4's layout gives it: \
                     {ordinal}"
                );
                Self::of_kind(
                    ResolutionIdentityKind::Local,
                    (u64::from(ordinal) << LOCAL_ORDINAL_SHIFT) | u64::from(local_key),
                )
            }

            /// The mount this identity belongs to, or `None` when it belongs
            /// to no file.
            #[doc(hidden)]
            $coordinate_visibility fn ordinal(self) -> Option<u32> {
                match self.kind() {
                    ResolutionIdentityKind::Local => Some(
                        u32::try_from(self.payload() >> LOCAL_ORDINAL_SHIFT)
                            .expect("a 29-bit mount ordinal fits u32"),
                    ),
                    _ => None,
                }
            }

            /// The catalog position this identity occupies in its mount, or
            /// `None` when it belongs to no file.
            #[doc(hidden)]
            $key_visibility fn local_key(self) -> Option<u32> {
                match self.kind() {
                    ResolutionIdentityKind::Local => Some(
                        u32::try_from(self.payload() & LOCAL_KEY_MASK)
                            .expect("a 32-bit catalog position fits u32"),
                    ),
                    _ => None,
                }
            }

            /// This identity mounted at another ordinal.
            ///
            /// An interior is produced under [`UNMOUNTED_ORDINAL`] and shared
            /// by every mounting of that content, so the mount's own ordinal
            /// is spliced where a value crosses from the interior to the
            /// engine.
            #[doc(hidden)] pub fn at_ordinal(self, ordinal: u32) -> Self {
                let local_key = self
                    .local_key()
                    .unwrap_or_else(|| panic!("only an identity a blob owns is mounted: {self}"));
                Self::local(ordinal, local_key)
            }

            /// One number this operation minted for itself.
            #[doc(hidden)]
            $mounted_visibility fn operation_local(number: u64) -> Self {
                assert!(
                    number < CONTEXT_OPERATION_BASE,
                    "an operation's own identity number is below the selected \
                     context's range: {number}"
                );
                Self::of_kind(ResolutionIdentityKind::Operation, number)
            }

            /// One number a selected context minted, in the half of the
            /// `Operation` space that no operation can reach.
            #[doc(hidden)]
            $operation_number_visibility fn context_local(number: u64) -> Self {
                assert!(
                    number < CONTEXT_OPERATION_BASE,
                    "a selected context's identity number fits its half of the \
                     operation space: {number}"
                );
                Self::of_kind(
                    ResolutionIdentityKind::Operation,
                    number | CONTEXT_OPERATION_BASE,
                )
            }

            /// Whether this identity was minted by a selected context rather
            /// than by the operation reading it.
            #[doc(hidden)] pub fn is_context_local(self) -> bool {
                matches!(self.kind(), ResolutionIdentityKind::Operation)
                    && self.payload() >= CONTEXT_OPERATION_BASE
            }

            /// The number this identity carries when an operation or a context
            /// minted it.
            #[doc(hidden)]
            $operation_number_visibility fn operation_local_number(self) -> Option<u64> {
                matches!(self.kind(), ResolutionIdentityKind::Operation).then(|| self.payload())
            }

            #[cfg(any(test, feature = "test-support"))]
            #[doc(hidden)] pub fn from_raw_for_test(raw: u64) -> Self { Self(raw) }

            #[doc(hidden)]
            pub const fn get(self) -> u64 {
                self.0
            }

            /// One identity for a fixture, minted from a label.
            ///
            /// Production has no `hash_bytes` left: an identity is a catalog
            /// position, an interned shared name, or a number its operation
            /// minted. A fixture has neither a catalog nor an operation, so it
            /// takes its number from a table that lives for the test binary,
            /// in the `Operation` kind, which is exactly what "belongs to no
            /// file" means in this layout. It is deterministic within a
            /// process, two labels cannot collide, and each fixture's
            /// `b"alpha"` stays readable where a bare counter would not.
            #[cfg(any(test, feature = "test-support"))]
            #[doc(hidden)]
            $fixture_visibility fn for_test(label: impl AsRef<[u8]>) -> Self {
                Self::operation_local(FIXTURE_OPERATION_BASE | test_label_number(label.as_ref()))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.kind() {
                    ResolutionIdentityKind::Local => write!(
                        formatter,
                        "{}#{}:{}",
                        stringify!($name),
                        self.payload() >> LOCAL_ORDINAL_SHIFT,
                        self.payload() & LOCAL_KEY_MASK
                    ),
                    ResolutionIdentityKind::Shared => {
                        write!(formatter, "{}#shared:{}", stringify!($name), self.payload())
                    }
                    ResolutionIdentityKind::Operation => {
                        write!(formatter, "{}#op:{}", stringify!($name), self.payload())
                    }
                    ResolutionIdentityKind::Reserved => {
                        write!(
                            formatter,
                            "{}#reserved:{}",
                            stringify!($name),
                            self.payload()
                        )
                    }
                }
            }
        }
    };
}

/// One number per distinct fixture label, for the whole test binary.
///
/// Shared by the four runtime identities and by `BindingFragmentId`: they are
/// different types, so one label naming one number in each of them is what a
/// fixture wants, and a fixture that needs two distinct values writes two
/// labels.
#[cfg(any(test, feature = "test-support"))]
fn test_label_table() -> &'static std::sync::Mutex<HashMap<Vec<u8>, u64>> {
    static LABELS: std::sync::OnceLock<std::sync::Mutex<HashMap<Vec<u8>, u64>>> =
        std::sync::OnceLock::new();
    LABELS.get_or_init(|| std::sync::Mutex::new(HashMap::default()))
}

#[cfg(any(test, feature = "test-support"))]
fn test_label_number(label: &[u8]) -> u64 {
    let mut labels = test_label_table()
        .lock()
        .expect("the fixture label table is not poisoned");
    let next =
        u64::try_from(labels.len()).expect("a test binary mints fewer labels than u64 holds");
    *labels.entry(label.to_vec()).or_insert(next)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn fixture_label_digest(number: u64) -> Option<[u8; 32]> {
    let labels = test_label_table()
        .lock()
        .expect("the fixture label table is not poisoned");
    let (label, _) = labels.iter().find(|(_, value)| **value == number)?;
    Some(
        brokk_bifrost_core::analyzer::canonical_hash::hash_domain_bytes(
            b"bifrost-resolution-fixture-label:v1",
            label,
        ),
    )
}

numeric_id!(BindingNodeId, pub, pub, pub, pub, pub);
numeric_id!(PartialPathId, pub, pub, pub, pub, pub);
numeric_id!(SemanticId, pub, pub, pub, pub, pub);
numeric_id!(StackVariableId, pub, pub, pub, pub, pub);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn fixture_number_label(number: u64) -> [u8; 8] {
    number.to_be_bytes()
}

/// One derivation key: the canonical digest of how a value was derived.
///
/// This is not an identity and it is deliberately not one of the five. It
/// names no mount, no row and no catalog entry, and nothing ever looks one up
/// or writes one down; it exists so that two derivations of the same thing can
/// be recognised as the same derivation, and it is only ever compared with
/// other keys of its own kind. `SeededPartialPath` already said so in its own
/// words: its key is "never looked up in, hydrated from, or persisted to the
/// fragment source".
///
/// It keeps the whole digest. Three sites used to fold one of these into a
/// `PartialPathId`, which was identity-by-hashing -- the thing milestone 4
/// removes -- and truncating the digest into the sixty-one payload bits would
/// have been the same mistake in a smaller space. A value that is a content
/// key is a content key, with its own type, and then no part of the identity
/// layout has to make room for it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivationKey([u8; 32]);

impl DerivationKey {
    #[doc(hidden)]
    pub const fn new(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Debug for DerivationKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "derivation#")?;
        write_lower_hex(&self.0, formatter)
    }
}

impl fmt::Display for DerivationKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

/// One mounted binding fragment, which is its mount ordinal and nothing else.
///
/// It used to be a content digest whose first eight bytes every identity
/// mounted on it carried. The ordinal is inside the identity now, so this
/// names the mount directly; the mount's content digest stays in the mount
/// record, which is what the selection fingerprint and
/// `selected_resolution_mounts` read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindingFragmentId(u32);

impl BindingFragmentId {
    #[doc(hidden)]
    pub fn at_ordinal(ordinal: u32) -> Self {
        assert!(
            ordinal < MOUNT_ORDINAL_LIMIT,
            "a mount ordinal fits the 29 bits milestone 4's layout gives it: {ordinal}"
        );
        Self(ordinal)
    }

    /// The fragment a lowering mints under before its artifact is mounted.
    #[doc(hidden)]
    pub const fn unmounted() -> Self {
        Self(UNMOUNTED_ORDINAL)
    }

    /// One mount ordinal for a fixture, minted from a label. See
    /// `SemanticId::for_test`.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_test(label: impl AsRef<[u8]>) -> Self {
        let ordinal = u32::try_from(test_label_number(label.as_ref()))
            .expect("a test binary mints fewer labels than u32 holds");
        assert!(
            ordinal < UNMOUNTED_ORDINAL,
            "a fixture's mount ordinal stays below the unmounted one: {ordinal}"
        );
        Self(ordinal)
    }

    #[doc(hidden)]
    pub const fn ordinal(self) -> u32 {
        self.0
    }
}

impl fmt::Display for BindingFragmentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "fragment#{}", self.0)
    }
}

/// One shared name's id.
///
/// A shared name (a lookup recipe, an intrinsic type) belongs to no file, so
/// its identity is an integer interned once per store rather than a digest
/// recomputed per blob. Ids below [`SharedNameId::PER_REQUEST_BASE`] are
/// `resolution_identities.id`; ids at or above it were minted for one request
/// or one preparation, for a name the store has not interned, and are dropped
/// with it. One bit test tells them apart, so nothing consults a table to know
/// whether an id is a store fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedNameId(u32);

impl SharedNameId {
    /// The first id that names no `resolution_identities` row.
    #[doc(hidden)]
    pub const PER_REQUEST_BASE: u32 = 1 << 31;

    /// One `resolution_identities.id`, as the writer minted it.
    #[doc(hidden)]
    pub fn interned(id: i64) -> Self {
        let id = u32::try_from(id)
            .unwrap_or_else(|_| panic!("an interned shared name id fits u32: {id}"));
        assert!(
            id < Self::PER_REQUEST_BASE,
            "an interned shared name id is below the per-request base: {id}"
        );
        Self(id)
    }

    /// One id for a name the store has not interned, minted by the request or
    /// the preparation that met it and dropped with it.
    #[doc(hidden)]
    pub fn per_request(ordinal: u32) -> Self {
        let id = ordinal
            .checked_add(Self::PER_REQUEST_BASE)
            .unwrap_or_else(|| panic!("a per-request shared name ordinal fits u32: {ordinal}"));
        Self(id)
    }

    #[doc(hidden)]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Whether this id is a `resolution_identities` row and may therefore be
    /// written or compared across requests.
    #[doc(hidden)]
    pub const fn is_interned(self) -> bool {
        self.0 < Self::PER_REQUEST_BASE
    }
}

impl fmt::Display for SharedNameId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "shared#{}", self.0)
    }
}

pub type StackVariable = StackVariableId;

impl BindingNodeId {
    /// The canonical key for the one mount-independent root boundary.
    #[doc(hidden)]
    pub const UNIVERSAL_ROOT_BOUNDARY_KEY: i64 = 0;

    /// The one mount-independent root boundary shared by every selected
    /// resolution fragment.
    ///
    /// Persistent interiors refer to this node through boundary key zero. It
    /// is deliberately outside every fragment-local identity space, so equal
    /// content mounted at different workspace paths still meets at the same
    /// universal boundary. That is what the `Reserved` kind is for, and it is
    /// the only value in it.
    #[doc(hidden)]
    pub fn universal_root() -> Self {
        Self::of_kind(
            ResolutionIdentityKind::Reserved,
            u64::try_from(Self::UNIVERSAL_ROOT_BOUNDARY_KEY)
                .expect("the universal root boundary key is zero"),
        )
    }
}

impl SemanticId {
    /// Whether this operation identity was minted by the selected operation
    /// rather than by a selected context.
    #[doc(hidden)]
    pub fn is_operation_local(self) -> bool {
        self.operation_local_number().is_some() && !self.is_context_local()
    }

    /// One shared name as the runtime semantic every mount meets it by.
    #[doc(hidden)]
    pub fn shared_name(id: SharedNameId) -> Self {
        Self::of_kind(ResolutionIdentityKind::Shared, u64::from(id.get()))
    }

    /// The shared name this runtime semantic carries, or `None` when it is not
    /// a shared name.
    #[doc(hidden)]
    pub fn shared_name_id(self) -> Option<SharedNameId> {
        matches!(self.kind(), ResolutionIdentityKind::Shared).then(|| {
            SharedNameId(u32::try_from(self.payload()).expect("a shared name id fits u32"))
        })
    }
}

/// One alpha renaming in progress.
///
/// A renamed variable has to be distinct from every variable in the path it is
/// about to be composed with, and from every other variable in its own path.
/// Numbering from one past that path's highest operation-local variable gives
/// both at once: the two sides' operation-local numbers cannot meet, and a
/// fragment-local variable is a different kind of value, so it cannot be
/// mistaken for one either.
///
/// This is why the composition no longer carries a renaming identity. That
/// identity was a SHA-256 of the derivation chain, one per composition step
/// plus one per variable renamed, and it existed only to give a rename its own
/// namespace. A namespace computed from the path it is composing against is
/// the same guarantee without the hash, and the renaming's value never entered
/// a termination test: the cycle certifier keys on a stack effect whose
/// variables `AlphaNormalizer` has already renumbered from zero.
#[derive(Debug)]
struct AlphaRenaming {
    next: u64,
    /// The variables this rename has already numbered, scanned linearly.
    ///
    /// A path holds a handful of distinct stack variables, so the scan is
    /// shorter than a hash of the key would be and it allocates nothing until
    /// the first variable is renamed. This is the hot inner loop of
    /// composition and a map here was measurably worse than the SHA-256 it
    /// replaced.
    assigned: Vec<(StackVariableId, StackVariableId)>,
}

impl AlphaRenaming {
    /// A renaming whose numbers are fresh against `other`.
    fn after(other: &PartialPath) -> Self {
        Self {
            next: other.variable_ceiling,
            assigned: Vec::new(),
        }
    }

    fn rename(&mut self, variable: StackVariableId) -> StackVariableId {
        if let Some(&(_, renamed)) = self.assigned.iter().find(|(known, _)| *known == variable) {
            return renamed;
        }
        let renamed = StackVariableId::operation_local(self.next);
        self.next = self
            .next
            .checked_add(1)
            .expect("an alpha renaming mints fewer variables than u64 holds");
        self.assigned.push((variable, renamed));
        renamed
    }
}

/// Effective namespaces for one Go definition, plus whether a structured Go
/// member relation identifies it as a member outside lexical shadowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoDefinitionNamespaces {
    #[doc(hidden)]
    pub bits: u8,
    go_member: bool,
}

impl GoDefinitionNamespaces {
    pub const fn from_bits(bits: u8) -> Self {
        assert!(
            bits > 0 && bits <= 15,
            "Go lexical namespaces use Type=1, Value=2, Callable=4, Package=8"
        );
        Self {
            bits,
            go_member: false,
        }
    }

    /// Namespaces retained by a Go member's lookup binder. A member does not
    /// become a lexical blocker when the requested namespace does not match.
    pub const fn member(bits: u8) -> Self {
        let mut namespaces = Self::from_bits(bits);
        namespaces.go_member = true;
        namespaces
    }

    pub const fn bits(self) -> u8 {
        self.bits
    }

    pub const fn includes_package(self) -> bool {
        self.bits & 8 != 0
    }

    #[doc(hidden)]
    pub const fn is_go_member(self) -> bool {
        self.go_member
    }

    #[doc(hidden)]
    pub fn admits(
        self,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        package_qualifier: bool,
    ) -> bool {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        assert!(!package_qualifier || namespace == ResolutionNamespace::TypeOrValue);
        assert!(
            matches!(
                namespace,
                ResolutionNamespace::Type
                    | ResolutionNamespace::Value
                    | ResolutionNamespace::Callable
                    | ResolutionNamespace::TypeOrValue
            ),
            "unsupported Go spelling namespace: {namespace:?}"
        );
        (package_qualifier && self.includes_package())
            || [
                (ResolutionNamespace::Type, 1),
                (ResolutionNamespace::Value, 2),
                (ResolutionNamespace::Callable, 4),
            ]
            .into_iter()
            .any(|(actual, bit)| {
                self.bits & bit != 0
                    && classify_binding_namespace(namespace, actual)
                        == BindingCandidateAdmission::Target
            })
    }
}

/// Whether a completed lexical binding is admissible for the requested namespace.
/// A blocker retains its real declaration identity and participates in precedence,
/// but cannot be published as an affirmative resolution target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingCandidateAdmission {
    Target,
    WrongNamespaceBlocker,
}

/// Combined spelling demands admit either concrete namespace. A mismatched
/// declaration remains a precedence blocker rather than disappearing.
#[doc(hidden)]
pub fn classify_binding_namespace(
    requested: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    actual: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
) -> BindingCandidateAdmission {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    if requested == actual
        || (requested == ResolutionNamespace::TypeOrValue
            && matches!(
                actual,
                ResolutionNamespace::Type | ResolutionNamespace::Value
            ))
    {
        BindingCandidateAdmission::Target
    } else {
        BindingCandidateAdmission::WrongNamespaceBlocker
    }
}

/// Namespace admission shared by the full engine and keyed lexical shortcuts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoBindingClassification {
    Admitted(BindingCandidateAdmission),
    Ignored,
    MissingAuthority,
}

#[doc(hidden)]
pub fn classify_go_binding(
    requested: Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace>,
    package_qualifier: bool,
    namespaces: Option<GoDefinitionNamespaces>,
) -> GoBindingClassification {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    assert!(!package_qualifier || requested == Some(ResolutionNamespace::TypeOrValue));
    if let (Some(requested), Some(namespaces)) = (requested, namespaces)
        && namespaces.is_go_member()
        && !namespaces.admits(requested, package_qualifier)
    {
        return GoBindingClassification::Ignored;
    }
    let admission = match requested {
        None => BindingCandidateAdmission::Target,
        Some(requested) => match namespaces {
            Some(namespaces) if namespaces.admits(requested, package_qualifier) => {
                BindingCandidateAdmission::Target
            }
            Some(_) => BindingCandidateAdmission::WrongNamespaceBlocker,
            None => return GoBindingClassification::MissingAuthority,
        },
    };
    GoBindingClassification::Admitted(admission)
}

/// The stack effect or semantic endpoint represented by one graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingNodeKind {
    Root,
    Scope,
    PushSymbol(SemanticId),
    PopSymbol(SemanticId),
    /// Push a symbol together with the scope stack at traversal time.
    PushScopedSymbol(SemanticId),
    PopScopedSymbol(SemanticId),
    DropScopes,
    JumpToScope(BindingNodeId),
    Reference(SemanticId),
    Definition(SemanticId),
}

/// A top-first fixed stack prefix followed by an optional remainder variable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StackPattern<T> {
    #[doc(hidden)]
    pub fixed: Box<[T]>,
    #[doc(hidden)]
    pub tail: Option<StackVariableId>,
}

impl<T> StackPattern<T> {
    pub fn new(fixed: impl Into<Box<[T]>>, tail: Option<StackVariableId>) -> Self {
        Self {
            fixed: fixed.into(),
            tail,
        }
    }

    pub fn closed(fixed: impl Into<Box<[T]>>) -> Self {
        Self::new(fixed, None)
    }

    pub fn open(fixed: impl Into<Box<[T]>>, tail: StackVariableId) -> Self {
        Self::new(fixed, Some(tail))
    }

    pub fn fixed(&self) -> &[T] {
        &self.fixed
    }

    pub const fn tail(&self) -> Option<StackVariableId> {
        self.tail
    }
}

#[cfg(test)]
impl<T: Clone> StackPattern<T> {
    fn alpha_renamed(&self, renaming: &mut AlphaRenaming) -> Self {
        Self {
            fixed: self.fixed.clone(),
            tail: self.tail.map(|variable| renaming.rename(variable)),
        }
    }
}

/// One symbol-stack cell. Scoped symbols carry the partial scope stack that
/// was current when the symbol was pushed.
///
/// Keeping the attached scopes in the algebra is essential: two occurrences
/// of the same textual symbol are not interchangeable when they close over
/// different lexical scopes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartialScopedSymbol {
    #[doc(hidden)]
    pub symbol: SemanticId,
    #[doc(hidden)]
    pub scopes: Option<StackPattern<BindingNodeId>>,
}

impl PartialScopedSymbol {
    pub const fn unscoped(symbol: SemanticId) -> Self {
        Self {
            symbol,
            scopes: None,
        }
    }

    pub fn scoped(symbol: SemanticId, scopes: StackPattern<BindingNodeId>) -> Self {
        Self {
            symbol,
            scopes: Some(scopes),
        }
    }

    pub const fn symbol(&self) -> SemanticId {
        self.symbol
    }

    pub fn scopes(&self) -> Option<&StackPattern<BindingNodeId>> {
        self.scopes.as_ref()
    }
}

pub type SymbolStackPattern = StackPattern<PartialScopedSymbol>;
pub type ScopeStackPattern = StackPattern<BindingNodeId>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackUnificationError {
    FixedCellMismatch { index: usize },
    ClosedStackLengthMismatch,
    RecursiveVariableBinding(StackVariableId),
}

impl fmt::Display for StackUnificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FixedCellMismatch { index } => {
                write!(formatter, "stack cells differ at index {index}")
            }
            Self::ClosedStackLengthMismatch => {
                formatter.write_str("a closed stack cannot absorb the remaining cells")
            }
            Self::RecursiveVariableBinding(variable) => {
                write!(formatter, "stack variable {variable} would contain itself")
            }
        }
    }
}

impl std::error::Error for StackUnificationError {}

/// One finite substitution produced by unifying stack patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackSubstitution<T> {
    bindings: HashMap<StackVariableId, StackPattern<T>>,
}

impl<T> Default for StackSubstitution<T> {
    fn default() -> Self {
        Self {
            bindings: HashMap::default(),
        }
    }
}

impl<T> StackSubstitution<T> {
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    pub fn binding(&self, variable: StackVariableId) -> Option<&StackPattern<T>> {
        self.bindings.get(&variable)
    }
}

impl<T: Clone + Eq> StackSubstitution<T> {
    /// Add one equality to an existing substitution. Applying existing
    /// bindings first is what makes repeated occurrences of a tail variable
    /// constrain, rather than overwrite, its earlier binding.
    fn unify_patterns_with_poll<P, C>(
        &mut self,
        left: &StackPattern<T>,
        right: &StackPattern<T>,
        clone_cell: &mut C,
        cancelled: &mut P,
    ) -> Option<Result<(), StackUnificationError>>
    where
        P: FnMut() -> bool,
        C: FnMut(&T, &mut P) -> Option<T>,
    {
        let left = match self.apply_with_poll(left, clone_cell, cancelled)? {
            Ok(left) => left,
            Err(error) => return Some(Err(error)),
        };
        let right = match self.apply_with_poll(right, clone_cell, cancelled)? {
            Ok(right) => right,
            Err(error) => return Some(Err(error)),
        };
        let shared = left.fixed.len().min(right.fixed.len());
        for index in 0..shared {
            if cancelled() {
                return None;
            }
            if left.fixed[index] != right.fixed[index] {
                return Some(Err(StackUnificationError::FixedCellMismatch { index }));
            }
        }

        let left_remainder = &left.fixed[shared..];
        let right_remainder = &right.fixed[shared..];
        debug_assert!(left_remainder.is_empty() || right_remainder.is_empty());

        match (left_remainder.is_empty(), right_remainder.is_empty()) {
            (true, true) => match (left.tail, right.tail) {
                (None, None) => {}
                (Some(variable), None) | (None, Some(variable)) => {
                    if let Err(error) = self.bind(variable, StackPattern::closed(Vec::new())) {
                        return Some(Err(error));
                    }
                }
                (Some(left_variable), Some(right_variable)) if left_variable != right_variable => {
                    if let Err(error) = self.bind(
                        left_variable,
                        StackPattern::open(Vec::new(), right_variable),
                    ) {
                        return Some(Err(error));
                    }
                }
                (Some(_), Some(_)) => {}
            },
            (true, false) => {
                let Some(variable) = left.tail else {
                    return Some(Err(StackUnificationError::ClosedStackLengthMismatch));
                };
                let fixed = clone_cells_with_poll(right_remainder, clone_cell, cancelled)?;
                if let Err(error) = self.bind(variable, StackPattern::new(fixed, right.tail)) {
                    return Some(Err(error));
                }
            }
            (false, true) => {
                let Some(variable) = right.tail else {
                    return Some(Err(StackUnificationError::ClosedStackLengthMismatch));
                };
                let fixed = clone_cells_with_poll(left_remainder, clone_cell, cancelled)?;
                if let Err(error) = self.bind(variable, StackPattern::new(fixed, left.tail)) {
                    return Some(Err(error));
                }
            }
            (false, false) => unreachable!("one fixed prefix must end first"),
        }
        Some(Ok(()))
    }
}

impl<T: Clone> StackSubstitution<T> {
    fn bind(
        &mut self,
        variable: StackVariableId,
        pattern: StackPattern<T>,
    ) -> Result<(), StackUnificationError> {
        if pattern.tail == Some(variable) {
            if pattern.fixed.is_empty() {
                return Ok(());
            }
            return Err(StackUnificationError::RecursiveVariableBinding(variable));
        }
        self.bindings.insert(variable, pattern);
        Ok(())
    }

    fn apply_with_poll<P, C>(
        &self,
        pattern: &StackPattern<T>,
        clone_cell: &mut C,
        cancelled: &mut P,
    ) -> Option<Result<StackPattern<T>, StackUnificationError>>
    where
        P: FnMut() -> bool,
        C: FnMut(&T, &mut P) -> Option<T>,
    {
        let mut fixed = clone_cells_with_poll(&pattern.fixed, clone_cell, cancelled)?;
        let mut tail = pattern.tail;
        let mut visited = HashSet::default();
        while let Some(variable) = tail {
            if cancelled() {
                return None;
            }
            let Some(binding) = self.bindings.get(&variable) else {
                break;
            };
            if !visited.insert(variable) {
                return Some(Err(StackUnificationError::RecursiveVariableBinding(
                    variable,
                )));
            }
            fixed.extend(clone_cells_with_poll(
                &binding.fixed,
                clone_cell,
                cancelled,
            )?);
            tail = binding.tail;
        }
        Some(Ok(StackPattern::new(fixed, tail)))
    }
}

fn apply_scope_stack_with_poll<P>(
    substitution: &StackSubstitution<BindingNodeId>,
    pattern: &ScopeStackPattern,
    cancelled: &mut P,
) -> Option<Result<ScopeStackPattern, StackUnificationError>>
where
    P: FnMut() -> bool,
{
    let mut clone_node = |node: &BindingNodeId, cancelled: &mut P| (!cancelled()).then_some(*node);
    substitution.apply_with_poll(pattern, &mut clone_node, cancelled)
}

fn clone_cells_with_poll<T, P, C>(
    values: &[T],
    clone_cell: &mut C,
    cancelled: &mut P,
) -> Option<Vec<T>>
where
    P: FnMut() -> bool + ?Sized,
    C: FnMut(&T, &mut P) -> Option<T>,
{
    let mut cloned = Vec::with_capacity(values.len());
    for value in values {
        cloned.push(clone_cell(value, cancelled)?);
    }
    Some(cloned)
}

fn clone_scope_stack_with_poll<P>(
    pattern: &ScopeStackPattern,
    cancelled: &mut P,
) -> Option<ScopeStackPattern>
where
    P: FnMut() -> bool,
{
    let mut clone_node = |node: &BindingNodeId, cancelled: &mut P| (!cancelled()).then_some(*node);
    let fixed = clone_cells_with_poll(&pattern.fixed, &mut clone_node, cancelled)?;
    if cancelled() {
        return None;
    }
    Some(StackPattern::new(fixed, pattern.tail))
}

fn alpha_rename_scope_stack_with_poll<P>(
    pattern: &ScopeStackPattern,
    renaming: &mut AlphaRenaming,
    cancelled: &mut P,
) -> Option<ScopeStackPattern>
where
    P: FnMut() -> bool,
{
    let mut cloned = clone_scope_stack_with_poll(pattern, cancelled)?;
    cloned.tail = cloned.tail.map(|variable| renaming.rename(variable));
    Some(cloned)
}

fn clone_scoped_symbol_with_poll<P>(
    symbol: &PartialScopedSymbol,
    cancelled: &mut P,
) -> Option<PartialScopedSymbol>
where
    P: FnMut() -> bool,
{
    transform_scoped_symbol_with_poll(symbol, cancelled, |scopes, cancelled| {
        clone_scope_stack_with_poll(scopes, cancelled)
    })
}

fn alpha_rename_scoped_symbol_with_poll<P>(
    symbol: &PartialScopedSymbol,
    renaming: &mut AlphaRenaming,
    cancelled: &mut P,
) -> Option<PartialScopedSymbol>
where
    P: FnMut() -> bool,
{
    transform_scoped_symbol_with_poll(symbol, cancelled, |scopes, cancelled| {
        alpha_rename_scope_stack_with_poll(scopes, renaming, cancelled)
    })
}

fn transform_scoped_symbol_with_poll<P, F>(
    symbol: &PartialScopedSymbol,
    cancelled: &mut P,
    transform_scopes: F,
) -> Option<PartialScopedSymbol>
where
    P: FnMut() -> bool,
    F: FnOnce(&ScopeStackPattern, &mut P) -> Option<ScopeStackPattern>,
{
    if cancelled() {
        return None;
    }
    Some(PartialScopedSymbol {
        symbol: symbol.symbol,
        scopes: match &symbol.scopes {
            Some(scopes) => Some(transform_scopes(scopes, cancelled)?),
            None => None,
        },
    })
}

fn alpha_rename_symbol_stack_with_poll<P>(
    pattern: &SymbolStackPattern,
    renaming: &mut AlphaRenaming,
    cancelled: &mut P,
) -> Option<SymbolStackPattern>
where
    P: FnMut() -> bool,
{
    let fixed = {
        let mut rename_symbol = |symbol: &PartialScopedSymbol, cancelled: &mut P| {
            alpha_rename_scoped_symbol_with_poll(symbol, renaming, cancelled)
        };
        clone_cells_with_poll(&pattern.fixed, &mut rename_symbol, cancelled)?
    };
    if cancelled() {
        return None;
    }
    Some(StackPattern::new(
        fixed,
        pattern.tail.map(|variable| renaming.rename(variable)),
    ))
}

fn clone_symbol_stack_with_poll<P>(
    pattern: &SymbolStackPattern,
    cancelled: &mut P,
) -> Option<SymbolStackPattern>
where
    P: FnMut() -> bool,
{
    let mut clone_symbol = |symbol: &PartialScopedSymbol, cancelled: &mut P| {
        clone_scoped_symbol_with_poll(symbol, cancelled)
    };
    let fixed = clone_cells_with_poll(&pattern.fixed, &mut clone_symbol, cancelled)?;
    if cancelled() {
        return None;
    }
    Some(StackPattern::new(fixed, pattern.tail))
}

fn apply_symbol_stack_with_poll<P>(
    symbols: &StackSubstitution<PartialScopedSymbol>,
    scopes: &StackSubstitution<BindingNodeId>,
    pattern: &SymbolStackPattern,
    cancelled: &mut P,
) -> Option<Result<SymbolStackPattern, StackUnificationError>>
where
    P: FnMut() -> bool,
{
    let mut clone_symbol = |symbol: &PartialScopedSymbol, cancelled: &mut P| {
        clone_scoped_symbol_with_poll(symbol, cancelled)
    };
    let outer = match symbols.apply_with_poll(pattern, &mut clone_symbol, cancelled)? {
        Ok(outer) => outer,
        Err(error) => return Some(Err(error)),
    };
    let mut fixed = Vec::with_capacity(outer.fixed.len());
    for symbol in outer.fixed.iter() {
        if cancelled() {
            return None;
        }
        let substituted_scopes = match &symbol.scopes {
            Some(pattern) => match apply_scope_stack_with_poll(scopes, pattern, cancelled)? {
                Ok(scopes) => Some(scopes),
                Err(error) => return Some(Err(error)),
            },
            None => None,
        };
        fixed.push(PartialScopedSymbol {
            symbol: symbol.symbol,
            scopes: substituted_scopes,
        });
    }
    Some(Ok(StackPattern::new(fixed, outer.tail)))
}

fn poll_symbol_stack_application_with_poll<P>(
    pattern: &SymbolStackPattern,
    cancelled: &mut P,
) -> Option<()>
where
    P: FnMut() -> bool,
{
    // Preserve point-work accounting from the former empty-substitution
    // application while keeping the stack borrowed and avoiding its temporary
    // symbol and scope vectors.
    for symbol in &pattern.fixed {
        if cancelled() {
            return None;
        }
        if let Some(scopes) = &symbol.scopes {
            for _ in &scopes.fixed {
                if cancelled() {
                    return None;
                }
            }
            if cancelled() {
                return None;
            }
        }
    }
    if pattern.tail.is_some() && cancelled() {
        return None;
    }
    for symbol in &pattern.fixed {
        if cancelled() {
            return None;
        }
        if let Some(scopes) = &symbol.scopes {
            for _ in &scopes.fixed {
                if cancelled() {
                    return None;
                }
            }
            if scopes.tail.is_some() && cancelled() {
                return None;
            }
        }
    }
    Some(())
}

fn unify_symbol_stacks_with_poll<P>(
    symbols: &mut StackSubstitution<PartialScopedSymbol>,
    scopes: &mut StackSubstitution<BindingNodeId>,
    left: &SymbolStackPattern,
    right: &SymbolStackPattern,
    cancelled: &mut P,
) -> Option<Result<(), StackUnificationError>>
where
    P: FnMut() -> bool,
{
    // This helper is only called with substitutions freshly created by
    // `unify_middle_endpoints_with_poll`. Keep both input stacks borrowed until
    // a variable tail actually has to be bound.
    assert!(symbols.is_empty() && scopes.is_empty());
    poll_symbol_stack_application_with_poll(left, cancelled)?;
    poll_symbol_stack_application_with_poll(right, cancelled)?;
    let shared = left.fixed.len().min(right.fixed.len());
    for index in 0..shared {
        if cancelled() {
            return None;
        }
        let left_symbol = &left.fixed[index];
        let right_symbol = &right.fixed[index];
        if left_symbol.symbol != right_symbol.symbol {
            return Some(Err(StackUnificationError::FixedCellMismatch { index }));
        }
        match (&left_symbol.scopes, &right_symbol.scopes) {
            (None, None) => {}
            (Some(left_scopes), Some(right_scopes)) => {
                let mut clone_node =
                    |node: &BindingNodeId, cancelled: &mut P| (!cancelled()).then_some(*node);
                match scopes.unify_patterns_with_poll(
                    left_scopes,
                    right_scopes,
                    &mut clone_node,
                    cancelled,
                )? {
                    Ok(()) => {}
                    Err(_) => {
                        return Some(Err(StackUnificationError::FixedCellMismatch { index }));
                    }
                }
            }
            (None, Some(_)) | (Some(_), None) => {
                return Some(Err(StackUnificationError::FixedCellMismatch { index }));
            }
        }
    }

    let left_remainder = &left.fixed[shared..];
    let right_remainder = &right.fixed[shared..];
    debug_assert!(left_remainder.is_empty() || right_remainder.is_empty());
    match (left_remainder.is_empty(), right_remainder.is_empty()) {
        (true, true) => match (left.tail, right.tail) {
            (None, None) => {}
            (Some(variable), None) | (None, Some(variable)) => {
                if let Err(error) = symbols.bind(variable, StackPattern::closed(Vec::new())) {
                    return Some(Err(error));
                }
            }
            (Some(left_variable), Some(right_variable)) if left_variable != right_variable => {
                if let Err(error) = symbols.bind(
                    left_variable,
                    StackPattern::open(Vec::new(), right_variable),
                ) {
                    return Some(Err(error));
                }
            }
            (Some(_), Some(_)) => {}
        },
        (true, false) => {
            let Some(variable) = left.tail else {
                return Some(Err(StackUnificationError::ClosedStackLengthMismatch));
            };
            let mut clone_symbol = |symbol: &PartialScopedSymbol, cancelled: &mut P| {
                clone_scoped_symbol_with_poll(symbol, cancelled)
            };
            let fixed = clone_cells_with_poll(right_remainder, &mut clone_symbol, cancelled)?;
            if let Err(error) = symbols.bind(variable, StackPattern::new(fixed, right.tail)) {
                return Some(Err(error));
            }
        }
        (false, true) => {
            let Some(variable) = right.tail else {
                return Some(Err(StackUnificationError::ClosedStackLengthMismatch));
            };
            let mut clone_symbol = |symbol: &PartialScopedSymbol, cancelled: &mut P| {
                clone_scoped_symbol_with_poll(symbol, cancelled)
            };
            let fixed = clone_cells_with_poll(left_remainder, &mut clone_symbol, cancelled)?;
            if let Err(error) = symbols.bind(variable, StackPattern::new(fixed, left.tail)) {
                return Some(Err(error));
            }
        }
        (false, false) => unreachable!("one fixed prefix must end first"),
    }
    Some(Ok(()))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointSignature {
    #[doc(hidden)]
    pub node: BindingNodeId,
    #[doc(hidden)]
    pub symbols: SymbolStackPattern,
    #[doc(hidden)]
    pub scopes: ScopeStackPattern,
}

impl EndpointSignature {
    pub fn new(
        node: BindingNodeId,
        symbols: StackPattern<SemanticId>,
        scopes: ScopeStackPattern,
    ) -> Self {
        Self::new_scoped(
            node,
            StackPattern::new(
                symbols
                    .fixed
                    .iter()
                    .copied()
                    .map(PartialScopedSymbol::unscoped)
                    .collect::<Vec<_>>(),
                symbols.tail,
            ),
            scopes,
        )
    }

    pub fn new_scoped(
        node: BindingNodeId,
        symbols: SymbolStackPattern,
        scopes: ScopeStackPattern,
    ) -> Self {
        Self {
            node,
            symbols,
            scopes,
        }
    }

    pub const fn node(&self) -> BindingNodeId {
        self.node
    }

    pub fn symbols(&self) -> &SymbolStackPattern {
        &self.symbols
    }

    #[doc(hidden)]
    pub fn first_fixed_symbol(&self) -> Option<&PartialScopedSymbol> {
        self.symbols.fixed().first()
    }

    pub fn scopes(&self) -> &ScopeStackPattern {
        &self.scopes
    }

    #[doc(hidden)]
    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        Some(Self::new_scoped(
            self.node,
            clone_symbol_stack_with_poll(&self.symbols, cancelled)?,
            clone_scope_stack_with_poll(&self.scopes, cancelled)?,
        ))
    }

    #[doc(hidden)]
    pub fn equals_with_poll<P>(&self, other: &Self, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool,
    {
        if self.node != other.node
            || self.symbols.tail != other.symbols.tail
            || self.symbols.fixed.len() != other.symbols.fixed.len()
            || self.scopes.tail != other.scopes.tail
            || self.scopes.fixed.len() != other.scopes.fixed.len()
        {
            return Some(false);
        }
        if !symbol_stack_cells_equal_with_poll(
            &self.symbols.fixed,
            &other.symbols.fixed,
            cancelled,
            |left, right, cancelled| {
                if left.symbol != right.symbol {
                    return Some(false);
                }
                match (left.scopes.as_ref(), right.scopes.as_ref()) {
                    (None, None) => Some(true),
                    (Some(left), Some(right)) => {
                        scope_patterns_equal_with_poll(left, right, cancelled)
                    }
                    (None, Some(_)) | (Some(_), None) => Some(false),
                }
            },
        )? {
            return Some(false);
        }
        scope_patterns_equal_with_poll(&self.scopes, &other.scopes, cancelled)
    }

    /// Test the exact middle-endpoint join used by path concatenation without
    /// materializing either outer endpoint or semantic evidence.
    #[doc(hidden)]
    pub fn can_concatenate_with_poll<P>(
        &self,
        next: &Self,
        cancelled: &mut P,
    ) -> Option<Result<(), PathCompositionError>>
    where
        P: FnMut() -> bool,
    {
        let renamed_next = if next.holds_a_variable() {
            let mut renaming = AlphaRenaming {
                next: self.operation_local_variable_ceiling(),
                assigned: Vec::new(),
            };
            Some(next.alpha_renamed_with_poll(&mut renaming, cancelled)?)
        } else {
            None
        };
        let next = renamed_next.as_ref().unwrap_or(next);
        match unify_middle_endpoints_with_poll(self, next, cancelled)? {
            Ok(_) => Some(Ok(())),
            Err(error) => Some(Err(error)),
        }
    }

    fn alpha_renamed_with_poll<P>(
        &self,
        renaming: &mut AlphaRenaming,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        Some(Self::new_scoped(
            self.node,
            alpha_rename_symbol_stack_with_poll(&self.symbols, renaming, cancelled)?,
            alpha_rename_scope_stack_with_poll(&self.scopes, renaming, cancelled)?,
        ))
    }

    /// Whether this endpoint holds any stack variable at all.
    fn holds_a_variable(&self) -> bool {
        self.symbols.tail().is_some()
            || self.scopes.tail().is_some()
            || self.symbols.fixed().iter().any(|symbol| {
                symbol
                    .scopes
                    .as_ref()
                    .is_some_and(|scopes| scopes.tail().is_some())
            })
    }

    /// One past the highest operation-local variable number this endpoint
    /// holds, which is where a renaming composing against it may start.
    ///
    /// A variable a *selected context* minted is skipped, and must be: its
    /// number is offset by [`CONTEXT_OPERATION_BASE`], so counting it would
    /// raise the ceiling past that base and the next rename would assert. It
    /// is also unnecessary. The two halves of the `Operation` range are
    /// disjoint by bit 60, so a renamed variable numbered in the operation's
    /// half cannot equal a context's however high the context has counted.
    /// That disjointness is what the base is for, and this is the one place
    /// that would otherwise have to know both numberings at once.
    fn operation_local_variable_ceiling(&self) -> u64 {
        let mut ceiling = 0;
        let mut raise = |variable: Option<StackVariableId>| {
            if let Some(number) = variable
                .filter(|variable| !variable.is_context_local())
                .and_then(StackVariableId::operation_local_number)
            {
                ceiling = ceiling.max(
                    number
                        .checked_add(1)
                        .expect("an operation-local variable number is below u64::MAX"),
                );
            }
        };
        raise(self.symbols.tail());
        raise(self.scopes.tail());
        for symbol in self.symbols.fixed() {
            if let Some(scopes) = &symbol.scopes {
                raise(scopes.tail());
            }
        }
        ceiling
    }

    fn substituted_with_poll<P>(
        &self,
        symbols: &StackSubstitution<PartialScopedSymbol>,
        scopes: &StackSubstitution<BindingNodeId>,
        cancelled: &mut P,
    ) -> Option<Result<Self, StackUnificationError>>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        let symbols = match apply_symbol_stack_with_poll(symbols, scopes, &self.symbols, cancelled)?
        {
            Ok(symbols) => symbols,
            Err(error) => return Some(Err(error)),
        };
        let scopes = match apply_scope_stack_with_poll(scopes, &self.scopes, cancelled)? {
            Ok(scopes) => scopes,
            Err(error) => return Some(Err(error)),
        };
        Some(Ok(Self::new_scoped(self.node, symbols, scopes)))
    }
}

fn scope_patterns_equal_with_poll<P>(
    left: &ScopeStackPattern,
    right: &ScopeStackPattern,
    cancelled: &mut P,
) -> Option<bool>
where
    P: FnMut() -> bool,
{
    stack_patterns_equal_with_poll(&left.fixed, left.tail, &right.fixed, right.tail, cancelled)
}

fn stack_patterns_equal_with_poll<T, Tail, P>(
    left_fixed: &[T],
    left_tail: Option<Tail>,
    right_fixed: &[T],
    right_tail: Option<Tail>,
    cancelled: &mut P,
) -> Option<bool>
where
    T: PartialEq,
    Tail: PartialEq,
    P: FnMut() -> bool,
{
    if left_tail != right_tail || left_fixed.len() != right_fixed.len() {
        return Some(false);
    }
    for (left, right) in left_fixed.iter().zip(right_fixed.iter()) {
        if cancelled() {
            return None;
        }
        if left != right {
            return Some(false);
        }
    }
    Some(true)
}

fn symbol_stack_cells_equal_with_poll<Left, Right, P, Equal>(
    left: &[Left],
    right: &[Right],
    cancelled: &mut P,
    mut equal: Equal,
) -> Option<bool>
where
    P: FnMut() -> bool,
    Equal: FnMut(&Left, &Right, &mut P) -> Option<bool>,
{
    if left.len() != right.len() {
        return Some(false);
    }
    for (left, right) in left.iter().zip(right.iter()) {
        if cancelled() {
            return None;
        }
        if !equal(left, right, cancelled)? {
            return Some(false);
        }
    }
    Some(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrecedenceStep {
    pub tier: PrecedenceTier,
    pub ordinal: u32,
    pub semantic: SemanticId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WitnessStep {
    Node(BindingNodeId),
    Candidate {
        semantic: SemanticId,
        outcome: CandidateOutcome,
    },
    Boundary {
        semantic: SemanticId,
        status: BoundaryStatus,
    },
}

impl WitnessStep {
    pub const fn kind(self) -> ResolutionWitnessKind {
        match self {
            Self::Node(_) => ResolutionWitnessKind::Node,
            Self::Candidate { .. } => ResolutionWitnessKind::Candidate,
            Self::Boundary { .. } => ResolutionWitnessKind::Boundary,
        }
    }
}

/// Rust's structured reason for crossing an unindexed standard-library root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RustOpenBoundaryProvenance {
    pub kind: RustOpenBoundaryKind,
    pub krate: RustStandardCrate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RustOpenBoundaryKind {
    StdPrelude,
    ExternPrelude,
    AbsoluteStandard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RustStandardCrate {
    Std,
    Core,
    Alloc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionIncompleteReason {
    Cancelled,
    CyclicExpansion(PartialPathId),
    /// One demanded root could not be answered because the finite dependency
    /// graph between root evaluations and endpoint relations closed a cycle.
    ///
    /// This is operation-local evidence, like `Cancelled`. The scheduler
    /// publishes no relation for a cyclic component, so no candidate path and
    /// no persisted coverage row can carry it; it exists so a site whose
    /// prefix depends on itself returns an honest incomplete answer named for
    /// its cause instead of an anonymous unsupported one.
    CyclicPrefixDependency(SemanticId),
    /// Candidate precedence does not induce a strict order: the traces form a
    /// cycle, or the language itself refuses to order candidates at one
    /// precedence (Rust's E0034, two in-scope traits a type implements that
    /// both supply the called member). The engine preserves every candidate
    /// rather than manufacturing an empty answer, but cannot call that
    /// conservative ambiguity exact.
    InconsistentPrecedence(SemanticId),
    OpenBoundary {
        semantic: SemanticId,
        status: BoundaryStatus,
        provenance: Option<RustOpenBoundaryProvenance>,
    },
    UnsupportedSemantic(SemanticId),
    /// One candidate blob's receiver analysis stopped on its declared budget.
    ///
    /// This is operation-local evidence, like `Cancelled` and
    /// `CyclicPrefixDependency`. A budget is a property of the request that
    /// declared it, not of the blob, so no candidate path and no persisted
    /// coverage row can carry it; it exists so a reverse site whose
    /// confirmation ran out of steps says which definition it was confirming
    /// and why it stopped, instead of borrowing `UnsupportedSemantic` from the
    /// unknown-activation and type-bound-receiver paths and becoming
    /// indistinguishable from them.
    ReceiverBudgetExhausted(SemanticId),
    /// The request's non-cancelling soft deadline stopped reverse confirmation.
    ///
    /// This is operation-local evidence. The request may publish already
    /// confirmed blobs, but no persisted completion row can carry the budget
    /// of the request that produced it.
    TimeBudgetExceeded(SemanticId),
    /// One route left a Rust file that no Cargo target's module tree reaches.
    ///
    /// Such a file is published as its own `detached` crate topology whose
    /// `crate` root holds that file and nothing else, so every `crate::`,
    /// `self::` and `super::` route out of it is answered by a module tree
    /// Cargo never described. A route that dies there has not proved an
    /// absence; it has run out of the only crate the file was given. The
    /// reason names the fragment so a consumer can say which file it is
    /// about, and it is deliberately not an `OpenBoundary`: nothing crossed
    /// out of the workspace, the workspace failed to mount a file that is in
    /// it.
    ///
    /// This is operation-local evidence, like `Cancelled`. The crate route
    /// mints it from one selection's live crate rows; no lowered artifact
    /// carries it and no persisted completion-reason kind names it.
    UnmountedFile {
        fragment: BindingFragmentId,
    },
    /// A Python value's only incompleteness is that its receiver may be a
    /// subclass of the nominal owner (`ResolutionValueObligation::ReceiverSubclass`).
    ///
    /// Every consumer treats it as `UnsupportedSemantic`: dispatch and member
    /// lookup stay open. Only the Python type adapter may report a nominal
    /// type answer as complete when this is the sole reason, because the
    /// nominal identity of `cls` or `self` is exact even when lookup is not.
    /// It is appended last so the derived order and hash of the other reasons
    /// do not move.
    ReceiverSubclassObligation(SemanticId),
    /// A stored Rust gap reason this reader does not understand. This is
    /// reader-local evidence, never a lowered or persisted completion kind.
    /// Append it so existing reason ordering and hashes remain unchanged.
    Unclassified(SemanticId),
    /// Selected overlay edges can introduce module ownership outside the
    /// persisted placements. Request-local only; never a persisted reason.
    OverlayFrontierUnknown(SemanticId),
    /// The target declaration is inactive under the selected Rust `#[cfg(...)]`
    /// configuration. Request-local only; never a persisted reason.
    InactiveCfgTarget(SemanticId),
    /// A query read of a stored gap, preserving its producer provenance.
    /// This annotation has no persisted completion encoding.
    /// Order `origin` before `semantic` so derived `Ord` groups distinct gap
    /// origins deterministically regardless of file-batch-dependent semantic
    /// ordinals.
    StoredGap {
        origin: brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin,
        semantic: SemanticId,
    },
    /// A Rust reverse candidate has no selected compiling crate. Request-local.
    RustUnownedReverseCaller(SemanticId),
    /// Provider inventory changed during this request; never reusable.
    ProviderPublicationChanged(SemanticId),
}

impl ResolutionIncompleteReason {
    /// Classify persisted and freshly lowered coverage gaps by their origin.
    pub fn from_coverage_gap(
        semantic: SemanticId,
        origin: brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin,
    ) -> Self {
        match origin.completion_reason() {
            (ResolutionCompletionReasonKind::OpenBoundary, Some(status)) => Self::OpenBoundary {
                semantic,
                status,
                provenance: None,
            },
            (ResolutionCompletionReasonKind::UnsupportedSemantic, None) => {
                Self::UnsupportedSemantic(semantic)
            }
            other => panic!("invalid gap completion classification: {other:?}"),
        }
    }

    /// Preserve the provenance of a lowered or stored gap at a read boundary.
    pub const fn stored_gap(
        semantic: SemanticId,
        origin: brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin,
    ) -> Self {
        Self::StoredGap { semantic, origin }
    }

    /// Cancelled, CyclicPrefixDependency, ReceiverBudgetExhausted and
    /// TimeBudgetExceeded are not reusable across reads. This is not every
    /// operation-local, non-persistable reason: UnmountedFile is another.
    #[doc(hidden)]
    pub fn is_execution_stop(&self) -> bool {
        matches!(
            self,
            Self::Cancelled
                | Self::CyclicPrefixDependency(_)
                | Self::ReceiverBudgetExhausted(_)
                | Self::TimeBudgetExceeded(_)
                | Self::Unclassified(_)
                | Self::ProviderPublicationChanged(_)
        )
    }

    /// The persisted kind, if this reason is durable rather than request-local.
    pub fn durable_kind(&self) -> Option<ResolutionCompletionReasonKind> {
        match self {
            Self::CyclicExpansion(_) => Some(ResolutionCompletionReasonKind::CyclicExpansion),
            Self::InconsistentPrecedence(_) => {
                Some(ResolutionCompletionReasonKind::InconsistentPrecedence)
            }
            Self::OpenBoundary { .. } => Some(ResolutionCompletionReasonKind::OpenBoundary),
            Self::UnsupportedSemantic(_) => {
                Some(ResolutionCompletionReasonKind::UnsupportedSemantic)
            }
            Self::StoredGap { .. }
            | Self::OverlayFrontierUnknown(_)
            | Self::InactiveCfgTarget(_)
            | Self::Unclassified(_)
            | Self::ProviderPublicationChanged(_)
            | Self::Cancelled
            | Self::CyclicPrefixDependency(_)
            | Self::ReceiverBudgetExhausted(_)
            | Self::TimeBudgetExceeded(_)
            | Self::UnmountedFile { .. }
            | Self::RustUnownedReverseCaller(_)
            | Self::ReceiverSubclassObligation(_) => None,
        }
    }

    pub fn kind(self) -> ResolutionCompletionReasonKind {
        self.durable_kind().unwrap_or_else(|| {
            panic!("request-local completion reason has no persisted kind: {self:?}")
        })
    }
}

pub type CompletionReason = ResolutionIncompleteReason;

/// Render completion evidence by caller-supplied, in-memory identity keys.
/// The Go import caller supplies selected-context content for every reason.
#[doc(hidden)]
pub fn content_ordered_completion_debug(
    completion: &ResolutionCompletion,
    mut content: impl FnMut(super::ResolutionIdentityDigestKey) -> [u8; 32],
) -> String {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return "Complete".to_owned();
    };
    let mut rendered = Vec::with_capacity(reasons.len());
    for reason in reasons.iter() {
        let (kind, identity, status) = match reason {
            ResolutionIncompleteReason::ProviderPublicationChanged(semantic) => {
                (14, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::RustUnownedReverseCaller(semantic) => {
                (13, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::Cancelled => (0_u8, None, ""),
            ResolutionIncompleteReason::CyclicExpansion(path) => (1, Some((*path).into()), ""),
            ResolutionIncompleteReason::CyclicPrefixDependency(semantic) => {
                (2, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::InconsistentPrecedence(semantic) => {
                (3, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::OpenBoundary {
                semantic, status, ..
            } => (4, Some((*semantic).into()), status.label()),
            ResolutionIncompleteReason::StoredGap { semantic, .. }
            | ResolutionIncompleteReason::UnsupportedSemantic(semantic) => {
                (5, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic) => {
                (6, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::TimeBudgetExceeded(semantic) => {
                (7, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::UnmountedFile { fragment } => {
                (8, Some((*fragment).into()), "")
            }
            ResolutionIncompleteReason::ReceiverSubclassObligation(semantic) => {
                (9, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::OverlayFrontierUnknown(semantic) => {
                (11, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::InactiveCfgTarget(semantic) => {
                (12, Some((*semantic).into()), "")
            }
            ResolutionIncompleteReason::Unclassified(semantic) => {
                (10, Some((*semantic).into()), "")
            }
        };
        let digest = identity.map(&mut content).unwrap_or([0; 32]);
        let label = match kind {
            0 => "Cancelled",
            1 => "CyclicExpansion",
            2 => "CyclicPrefixDependency",
            3 => "InconsistentPrecedence",
            4 => "OpenBoundary",
            5 => "UnsupportedSemantic",
            6 => "ReceiverBudgetExhausted",
            7 => "TimeBudgetExceeded",
            8 => "UnmountedFile",
            9 => "ReceiverSubclassObligation",
            10 => "Unclassified",
            11 => "OverlayFrontierUnknown",
            12 => "InactiveCfgTarget",
            13 => "RustUnownedReverseCaller",
            14 => "ProviderPublicationChanged",
            _ => unreachable!(),
        };
        let mut value = String::new();
        if identity.is_some() {
            use std::fmt::Write as _;
            for byte in digest {
                write!(value, "{byte:02x}").expect("writing to String cannot fail");
            }
            if !status.is_empty() {
                value.push(':');
                value.push_str(status);
            }
            value = format!("{label}({value})");
        } else {
            value.push_str(label);
        }
        rendered.push(((kind, digest, status), value));
    }
    rendered.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    format!(
        "Incomplete([{}])",
        rendered
            .into_iter()
            .map(|(_, value)| value)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[derive(Debug, Clone)]
pub enum ResolutionCompletion {
    Complete,
    Incomplete(CompletionReasons),
}

/// Canonical evidence union for source readers.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct ResolutionCompletionAccumulator {
    reasons: ExactCompletionAccumulator,
}

impl ResolutionCompletionAccumulator {
    #[doc(hidden)]
    pub fn include(&mut self, completion: &ResolutionCompletion) {
        self.reasons
            .include(completion, &mut never_cancelled)
            .expect("non-cancellable source evidence union cannot abort");
    }

    #[doc(hidden)]
    pub fn finish(self) -> ResolutionCompletion {
        self.reasons
            .finish(&mut never_cancelled)
            .expect("non-cancellable source evidence publication cannot abort")
    }
}

/// Cancellable request-local canonical evidence union.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct ExactCompletionAccumulator {
    #[doc(hidden)]
    pub state: Option<CompletionReasonUnion>,
}

impl ExactCompletionAccumulator {
    #[doc(hidden)]
    pub fn include<P>(&mut self, completion: &ResolutionCompletion, cancelled: &mut P) -> Option<()>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        let ResolutionCompletion::Incomplete(incoming) = completion else {
            return Some(());
        };
        if let Some(reasons) = &mut self.state {
            reasons.include_with_poll(incoming, cancelled)
        } else {
            self.state = Some(CompletionReasonUnion::from_shared_with_poll(
                incoming, cancelled,
            )?);
            Some(())
        }
    }

    #[doc(hidden)]
    pub fn include_reason<P>(
        &mut self,
        reason: ResolutionIncompleteReason,
        cancelled: &mut P,
    ) -> Option<()>
    where
        P: FnMut() -> bool,
    {
        if let Some(reasons) = &mut self.state {
            reasons.include_reason_with_poll(reason, cancelled)
        } else {
            self.include(&ResolutionCompletion::incomplete([reason]), cancelled)
        }
    }

    #[doc(hidden)]
    pub fn finish<P>(self, cancelled: &mut P) -> Option<ResolutionCompletion>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        match self.state {
            None => Some(ResolutionCompletion::Complete),
            Some(reasons) => reasons
                .finish_with_poll(cancelled)
                .map(ResolutionCompletion::Incomplete),
        }
    }
}

impl ResolutionCompletion {
    #[doc(hidden)]
    pub fn with_reason_with_poll<P>(
        &self,
        reason: ResolutionIncompleteReason,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        match self {
            Self::Complete => Some(Self::incomplete([reason])),
            Self::Incomplete(reasons) => {
                let mut union = CompletionReasonUnion::from_shared_with_poll(reasons, cancelled)?;
                union.include_reason_with_poll(reason, cancelled)?;
                union.finish_with_poll(cancelled).map(Self::Incomplete)
            }
        }
    }

    pub const fn kind(&self) -> ResolutionCompletionKind {
        match self {
            Self::Complete => ResolutionCompletionKind::Complete,
            Self::Incomplete(_) => ResolutionCompletionKind::Incomplete,
        }
    }

    pub fn incomplete(reasons: impl IntoIterator<Item = ResolutionIncompleteReason>) -> Self {
        Self::Incomplete(CompletionReasons::from_reasons(reasons))
    }

    /// Classify unsupported semantics that name stored gaps by their origins.
    /// Keep typed provenance for unsupported gaps. `origins` is sorted by
    /// semantic identity; a semantic with no entry keeps its bare form.
    ///
    /// This is the one place a `StoredGap` is made. Gap readers use canonical
    /// reasons; consumers attach origins to remaining unsupported semantics
    /// at their output boundary.
    pub fn with_gap_origins(
        &self,
        origins: &[(
            SemanticId,
            brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOrigin,
        )],
    ) -> Self {
        match self {
            Self::Complete => Self::Complete,
            Self::Incomplete(reasons) => Self::incomplete(reasons.iter().map(|reason| {
                match reason {
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic) => origins
                        .binary_search_by_key(semantic, |(identity, _)| *identity)
                        .map_or(
                            *reason,
                            |index| match ResolutionIncompleteReason::from_coverage_gap(
                                *semantic,
                                origins[index].1,
                            ) {
                                ResolutionIncompleteReason::UnsupportedSemantic(_) => {
                                    ResolutionIncompleteReason::stored_gap(
                                        *semantic,
                                        origins[index].1,
                                    )
                                }
                                boundary => boundary,
                            },
                        ),
                    _ => *reason,
                }
            })),
        }
    }

    /// Reduce a batch with exactly the semantics of folding `combine` from
    /// `Complete`. Cancellation abandons the unpublished query-local union.
    pub fn combine_all_with_poll<'a>(
        completions: impl IntoIterator<Item = &'a Self>,
        cancelled: &mut impl FnMut() -> bool,
    ) -> Option<Self> {
        let mut union = ExactCompletionAccumulator::default();
        for completion in completions {
            union.include(completion, cancelled)?;
        }
        union.finish(cancelled)
    }

    pub fn combine(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Complete, Self::Complete) => Self::Complete,
            (Self::Incomplete(reasons), Self::Complete)
            | (Self::Complete, Self::Incomplete(reasons)) => Self::Incomplete(reasons.clone()),
            (Self::Incomplete(left), Self::Incomplete(right)) => {
                Self::Incomplete(left.union(right))
            }
        }
    }

    #[doc(hidden)]
    pub fn without_reasons_with_poll<P>(
        &self,
        reasons: &[ResolutionIncompleteReason],
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        if cancelled() {
            return None;
        }
        match self {
            Self::Complete => Some(Self::Complete),
            Self::Incomplete(current) => {
                let filtered =
                    current.without_reasons_with_poll(reasons.iter().copied(), cancelled)?;
                if cancelled() {
                    return None;
                }
                Some(filtered.map_or(Self::Complete, Self::Incomplete))
            }
        }
    }

    #[doc(hidden)]
    pub fn contains_reason(&self, reason: ResolutionIncompleteReason) -> bool {
        matches!(self, Self::Incomplete(reasons) if reasons.contains(&reason))
    }

    pub fn has_reason(&self, predicate: impl FnMut(&ResolutionIncompleteReason) -> bool) -> bool {
        matches!(self, Self::Incomplete(reasons) if reasons.iter().any(predicate))
    }

    /// Rebuild already-canonical reasons without sorting them again.
    ///
    /// Query-local fixed-point checkpoints copy potentially large completion
    /// values under cooperative cancellation. Re-running `sort_unstable`
    /// after that bounded copy would create an uninterruptible interval, so
    /// this crate-private seam validates strict canonical order while polling
    /// and then preserves it verbatim.
    #[doc(hidden)]
    pub fn from_canonical_reasons(
        reasons: Box<[ResolutionIncompleteReason]>,
        mut cancelled: impl FnMut() -> bool,
    ) -> Option<Self> {
        assert!(
            !reasons.is_empty(),
            "incomplete resolution requires a reason"
        );
        for pair in reasons.windows(2) {
            if cancelled() {
                return None;
            }
            assert!(
                pair[0] < pair[1],
                "canonical incomplete reasons must be strictly sorted and deduplicated"
            );
        }
        Some(Self::Incomplete(
            CompletionReasons::from_canonical_box_with_poll(reasons, &mut cancelled)?,
        ))
    }
}

impl PartialEq for ResolutionCompletion {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Complete, Self::Complete) => true,
            (Self::Incomplete(left), Self::Incomplete(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for ResolutionCompletion {}

impl PartialOrd for ResolutionCompletion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ResolutionCompletion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Complete, Self::Complete) => std::cmp::Ordering::Equal,
            (Self::Complete, Self::Incomplete(_)) => std::cmp::Ordering::Less,
            (Self::Incomplete(_), Self::Complete) => std::cmp::Ordering::Greater,
            (Self::Incomplete(left), Self::Incomplete(right)) => left.cmp(right),
        }
    }
}

impl std::hash::Hash for ResolutionCompletion {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Complete => 0_u8.hash(state),
            Self::Incomplete(reasons) => {
                1_u8.hash(state);
                reasons.hash(state);
            }
        }
    }
}

/// A language-neutral type identity plus its pointer/reference indirection.
///
/// Indirection is explicit rather than folded into `identity`: Go method-set
/// and addressability rules need to distinguish `T`, `*T`, and `**T`, while
/// Java and other reference-only languages can use zero.
///
/// `unwrap_indirection` counts the outermost contiguous layers of
/// `indirection` that a verified `Option` or `Result` contributed, so an
/// unwrap transfer can tell a payload layer from a raw-pointer or reference
/// layer. It is query-local evidence: it is never persisted, and it is zero
/// for every value that did not pass through a verified wrapper payload.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolutionTypeRef {
    #[doc(hidden)]
    pub identity: SemanticId,
    #[doc(hidden)]
    pub indirection: u32,
    #[doc(hidden)]
    pub reference_indirection: u32,
    #[doc(hidden)]
    pub unwrap_indirection: u32,
}

impl std::fmt::Debug for ResolutionTypeRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("ResolutionTypeRef");
        s.field("identity", &self.identity)
            .field("indirection", &self.indirection)
            .field("reference_indirection", &self.reference_indirection);
        if self.unwrap_indirection != 0 {
            s.field("unwrap_indirection", &self.unwrap_indirection);
        }
        s.finish()
    }
}

// Keep the pre-unwrap hash input byte-identical for values without a verified
// wrapper layer. Deriving Hash would append a zero to every existing key.
impl Hash for ResolutionTypeRef {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity.hash(state);
        self.indirection.hash(state);
        self.reference_indirection.hash(state);
        if self.unwrap_indirection != 0 {
            b"resolution-unwrap-indirection".hash(state);
            self.unwrap_indirection.hash(state);
        }
    }
}

impl ResolutionTypeRef {
    pub const fn new(identity: SemanticId, indirection: u32) -> Self {
        Self::new_with_indirections(identity, indirection, 0, 0)
    }

    pub const fn new_with_reference_indirection(
        identity: SemanticId,
        indirection: u32,
        reference_indirection: u32,
    ) -> Self {
        Self::new_with_indirections(identity, indirection, reference_indirection, 0)
    }

    pub const fn new_with_indirections(
        identity: SemanticId,
        indirection: u32,
        reference_indirection: u32,
        unwrap_indirection: u32,
    ) -> Self {
        assert!(
            reference_indirection <= indirection,
            "reference indirection must not exceed total indirection"
        );
        debug_assert!(
            reference_indirection as u64 + unwrap_indirection as u64 <= indirection as u64,
            "reference and unwrap indirection must not exceed total indirection"
        );
        Self {
            identity,
            indirection,
            reference_indirection,
            unwrap_indirection,
        }
    }

    pub const fn identity(self) -> SemanticId {
        self.identity
    }

    pub const fn indirection(self) -> u32 {
        self.indirection
    }

    pub const fn reference_indirection(self) -> u32 {
        self.reference_indirection
    }

    /// The outermost contiguous verified `Option`/`Result` layers.
    pub const fn unwrap_indirection(self) -> u32 {
        self.unwrap_indirection
    }

    pub const fn has_only_reference_indirection(self) -> bool {
        self.indirection > 0 && self.reference_indirection == self.indirection
    }
}

/// Query-local evidence that a nominal value cannot establish completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionValueObligation {
    /// The receiver may be a subclass of the nominal owner and change lookup.
    ReceiverSubclass,
}

impl ResolutionValueObligation {
    /// The incompleteness a frontier slot carries while one of its values has
    /// this obligation. A new obligation kind names its reason here; only the
    /// receiver-subclass obligation has a typed reason, which lets the Python
    /// type adapter tell it from every other unsupported semantic.
    const fn incomplete_reason(self, slot: SemanticId) -> ResolutionIncompleteReason {
        match self {
            Self::ReceiverSubclass => ResolutionIncompleteReason::ReceiverSubclassObligation(slot),
        }
    }
}

/// One value alternative at the binding/type-flow frontier.
///
/// Type objects participate in static-member and constructor lookup. Runtime
/// values participate in instance-member lookup and retain addressability for
/// languages whose method sets or implicit addressing depend on it. Obligations
/// describe the value's evidence, independently of its nominal type identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResolutionSlotValue {
    TypeObject(ResolutionTypeRef, Option<ResolutionValueObligation>),
    Runtime {
        ty: ResolutionTypeRef,
        addressable: bool,
        obligation: Option<ResolutionValueObligation>,
    },
}

// Keep the pre-obligation hash input byte-identical for ordinary values.
// Deriving Hash would append Option::None to every existing key.
impl Hash for ResolutionSlotValue {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        self.ty().hash(state);
        if let Self::Runtime { addressable, .. } = self {
            addressable.hash(state);
        }
        if let Some(obligation) = self.obligation() {
            b"resolution-value-obligation".hash(state);
            obligation.hash(state);
        }
    }
}

impl ResolutionSlotValue {
    pub const fn type_object(ty: ResolutionTypeRef) -> Self {
        Self::TypeObject(ty, None)
    }

    pub const fn runtime(ty: ResolutionTypeRef, addressable: bool) -> Self {
        Self::Runtime {
            ty,
            addressable,
            obligation: None,
        }
    }

    /// Materialize the nominal owner as a non-addressable runtime instance.
    #[doc(hidden)]
    pub const fn constructed_instance(self) -> Self {
        Self::runtime(self.ty(), false).inherit_obligation(self)
    }

    pub const fn ty(self) -> ResolutionTypeRef {
        match self {
            Self::TypeObject(ty, _) | Self::Runtime { ty, .. } => ty,
        }
    }

    pub const fn addressable(self) -> Option<bool> {
        match self {
            Self::TypeObject(_, _) => None,
            Self::Runtime { addressable, .. } => Some(addressable),
        }
    }

    pub const fn obligation(self) -> Option<ResolutionValueObligation> {
        match self {
            Self::TypeObject(_, obligation) | Self::Runtime { obligation, .. } => obligation,
        }
    }

    pub const fn with_receiver_subclass_obligation(self) -> Self {
        self.with_obligation(Some(ResolutionValueObligation::ReceiverSubclass))
    }

    /// Carry the source value's obligations through a category or type projection.
    pub const fn inherit_obligation(self, source: Self) -> Self {
        self.with_obligation(match self.obligation() {
            Some(obligation) => Some(obligation),
            None => source.obligation(),
        })
    }

    const fn with_obligation(self, obligation: Option<ResolutionValueObligation>) -> Self {
        match self {
            Self::TypeObject(ty, _) => Self::TypeObject(ty, obligation),
            Self::Runtime {
                ty, addressable, ..
            } => Self::Runtime {
                ty,
                addressable,
                obligation,
            },
        }
    }
}

impl std::fmt::Debug for ResolutionSlotValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::TypeObject(ty, None) => f.debug_tuple("TypeObject").field(&ty).finish(),
            Self::TypeObject(ty, Some(obligation)) => f
                .debug_tuple("TypeObject")
                .field(&ty)
                .field(&obligation)
                .finish(),
            Self::Runtime {
                ty,
                addressable,
                obligation,
            } => {
                let mut value = f.debug_struct("Runtime");
                value.field("ty", &ty).field("addressable", &addressable);
                if let Some(obligation) = obligation {
                    value.field("obligation", &obligation);
                }
                value.finish()
            }
        }
    }
}

/// Explicit category transform applied while a value crosses a typed slot.
///
/// Category changes are facts, not engine guesses derived from a transfer's
/// prose role. For example, declared type syntax yields a type object, while
/// the declaration's value slot holds runtime values of that type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeTransferValueTransform {
    Preserve,
    ToRuntime { addressable: bool },
    ToNoValue,
    TypeObjectOnly,
    AddressableRuntimeOnly,
    AddressableOperandOnly,
    RuntimeOnly,
    StaticTypeObject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum TypeTransferApplication {
    Value(ResolutionSlotValue),
    NoValue,
    IndirectionOutOfRange,
}

/// How a transfer changes `ResolutionTypeRef::unwrap_indirection`, which
/// counts the outermost verified `Option`/`Result` layers of a value.
///
/// A layer change of a pointer or reference never reaches under a remaining
/// verified layer: wrapping hides the layers beneath it, and stripping from
/// beneath one is unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum UnwrapAdjustment {
    /// Remove this many verified layers (zero for an ordinary transfer), then
    /// apply the rule's remaining layer delta.
    Peel(u32),
    /// Project a wrapper head's payload. The rule's deltas are the sum of its
    /// own, the written argument's `argument_indirection_delta` and the head's
    /// `head_indirection_delta`. A positive head delta adds verified layers; a
    /// zero head delta (a transparent smart pointer) hides the payload's.
    WrapperPayload {
        argument_indirection_delta: i64,
        head_indirection_delta: i64,
    },
}

impl UnwrapAdjustment {
    /// A pointer or reference layer change leaves the verified layers alone
    /// when it is zero, hides them when it wraps and cannot strip beneath them.
    fn layer(unwrap: u32, indirection_delta: i64) -> Option<u32> {
        match indirection_delta.cmp(&0) {
            std::cmp::Ordering::Greater => Some(0),
            std::cmp::Ordering::Equal => Some(unwrap),
            std::cmp::Ordering::Less => (unwrap == 0).then_some(0),
        }
    }

    fn apply(
        self,
        unwrap: u32,
        rule_indirection_delta: i64,
        rule_reference_indirection_delta: i64,
    ) -> Option<u32> {
        match self {
            Self::Peel(layers) => {
                let remaining = unwrap.checked_sub(layers)?;
                let layer_delta = rule_indirection_delta.checked_add(i64::from(layers))?;
                // Swapping a pointer layer for a reference layer (or back) is
                // a change beneath any verified layer that remains.
                if layer_delta == 0 && rule_reference_indirection_delta != 0 && remaining > 0 {
                    return None;
                }
                Self::layer(remaining, layer_delta)
            }
            Self::WrapperPayload {
                argument_indirection_delta,
                head_indirection_delta,
            } => {
                let own_delta = rule_indirection_delta
                    .checked_sub(argument_indirection_delta)?
                    .checked_sub(head_indirection_delta)?;
                let argument = Self::layer(unwrap, argument_indirection_delta)?;
                let head = match head_indirection_delta.cmp(&0) {
                    std::cmp::Ordering::Greater => {
                        argument.checked_add(u32::try_from(head_indirection_delta).ok()?)?
                    }
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Less => Self::layer(argument, head_indirection_delta)?,
                };
                Self::layer(head, own_delta)
            }
        }
    }
}

/// One immutable file-local rule that copies values between typed slots.
///
/// A rule deliberately stores no output values. Its output is a pure function
/// of the values supplied by the operation: category/addressability changes
/// are explicit in `value_transform`, while pointer/reference indirection is
/// adjusted with checked arithmetic. `semantic` is both the stable identity of
/// the rule and the evidence attached to an unrepresentable adjustment.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeTransferRule {
    #[doc(hidden)]
    pub semantic: SemanticId,
    #[doc(hidden)]
    pub target_slot: SemanticId,
    #[doc(hidden)]
    pub indirection_delta: i64,
    #[doc(hidden)]
    pub reference_indirection_delta: i64,
    #[doc(hidden)]
    pub value_transform: TypeTransferValueTransform,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
}

impl TypeTransferRule {
    pub const MIN_INDIRECTION_DELTA: i64 = -(u32::MAX as i64);
    pub const MAX_INDIRECTION_DELTA: i64 = u32::MAX as i64;

    pub fn new(
        semantic: SemanticId,
        target_slot: SemanticId,
        indirection_delta: i64,
        value_transform: TypeTransferValueTransform,
        completion: ResolutionCompletion,
    ) -> Self {
        Self::new_with_reference_indirection(
            semantic,
            target_slot,
            indirection_delta,
            0,
            value_transform,
            completion,
        )
    }

    pub fn new_with_reference_indirection(
        semantic: SemanticId,
        target_slot: SemanticId,
        indirection_delta: i64,
        reference_indirection_delta: i64,
        value_transform: TypeTransferValueTransform,
        completion: ResolutionCompletion,
    ) -> Self {
        for (name, delta) in [
            ("indirection", indirection_delta),
            ("reference indirection", reference_indirection_delta),
        ] {
            assert!(
                (Self::MIN_INDIRECTION_DELTA..=Self::MAX_INDIRECTION_DELTA).contains(&delta),
                "type-transfer {name} delta {delta} is outside the representable u32 range"
            );
        }
        assert!(
            value_transform != TypeTransferValueTransform::ToNoValue
                || (indirection_delta == 0 && reference_indirection_delta == 0),
            "a no-value transfer must not carry a meaningless indirection delta"
        );
        Self {
            semantic,
            target_slot,
            indirection_delta,
            reference_indirection_delta,
            value_transform,
            completion,
        }
    }

    pub const fn semantic(&self) -> SemanticId {
        self.semantic
    }

    pub const fn target_slot(&self) -> SemanticId {
        self.target_slot
    }

    pub const fn indirection_delta(&self) -> i64 {
        self.indirection_delta
    }

    pub const fn reference_indirection_delta(&self) -> i64 {
        self.reference_indirection_delta
    }

    pub const fn value_transform(&self) -> TypeTransferValueTransform {
        self.value_transform
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub fn apply(&self, value: ResolutionSlotValue) -> TypeTransferApplication {
        self.apply_with_unwrap(value, UnwrapAdjustment::Peel(0))
    }

    /// Apply the rule, adjusting the value's verified-wrapper layers as
    /// `unwrap` says. A layer count that cannot be adjusted is out of range.
    #[doc(hidden)]
    pub fn apply_with_unwrap(
        &self,
        value: ResolutionSlotValue,
        unwrap: UnwrapAdjustment,
    ) -> TypeTransferApplication {
        if matches!(
            (self.value_transform, value),
            (TypeTransferValueTransform::ToNoValue, _)
                | (
                    TypeTransferValueTransform::TypeObjectOnly,
                    ResolutionSlotValue::Runtime { .. }
                )
                | (
                    TypeTransferValueTransform::AddressableRuntimeOnly
                        | TypeTransferValueTransform::AddressableOperandOnly
                        | TypeTransferValueTransform::RuntimeOnly
                        | TypeTransferValueTransform::StaticTypeObject,
                    ResolutionSlotValue::TypeObject(_, _)
                )
        ) || matches!(
            (self.value_transform, value),
            (
                TypeTransferValueTransform::AddressableOperandOnly,
                ResolutionSlotValue::Runtime {
                    addressable: false,
                    ..
                }
            )
        ) {
            return TypeTransferApplication::NoValue;
        }
        let ty = value.ty();
        let Some(indirection) = i64::from(ty.indirection()).checked_add(self.indirection_delta)
        else {
            return TypeTransferApplication::IndirectionOutOfRange;
        };
        let Ok(indirection) = u32::try_from(indirection) else {
            return TypeTransferApplication::IndirectionOutOfRange;
        };
        let Some(reference_indirection) =
            i64::from(ty.reference_indirection()).checked_add(self.reference_indirection_delta)
        else {
            return TypeTransferApplication::IndirectionOutOfRange;
        };
        let Ok(reference_indirection) = u32::try_from(reference_indirection) else {
            return TypeTransferApplication::IndirectionOutOfRange;
        };
        let Some(unwrap_indirection) = unwrap.apply(
            ty.unwrap_indirection(),
            self.indirection_delta,
            self.reference_indirection_delta,
        ) else {
            return TypeTransferApplication::IndirectionOutOfRange;
        };
        if u64::from(reference_indirection) + u64::from(unwrap_indirection) > u64::from(indirection)
        {
            return TypeTransferApplication::IndirectionOutOfRange;
        }
        let adjusted = ResolutionTypeRef::new_with_indirections(
            ty.identity(),
            indirection,
            reference_indirection,
            unwrap_indirection,
        );
        TypeTransferApplication::Value(
            (match self.value_transform {
                TypeTransferValueTransform::Preserve => match value {
                    ResolutionSlotValue::TypeObject(_, _) => {
                        ResolutionSlotValue::type_object(adjusted)
                    }
                    ResolutionSlotValue::Runtime { addressable, .. } => {
                        ResolutionSlotValue::runtime(adjusted, addressable)
                    }
                },
                TypeTransferValueTransform::ToRuntime { addressable } => {
                    ResolutionSlotValue::runtime(adjusted, addressable)
                }
                TypeTransferValueTransform::TypeObjectOnly
                | TypeTransferValueTransform::StaticTypeObject => {
                    ResolutionSlotValue::type_object(adjusted)
                }
                TypeTransferValueTransform::AddressableRuntimeOnly => {
                    ResolutionSlotValue::runtime(adjusted, true)
                }
                TypeTransferValueTransform::AddressableOperandOnly
                | TypeTransferValueTransform::RuntimeOnly => {
                    ResolutionSlotValue::runtime(adjusted, false)
                }
                TypeTransferValueTransform::ToNoValue => {
                    unreachable!("no-value transfers return before type adjustment")
                }
            })
            .inherit_obligation(value),
        )
    }
}

/// The value alternatives at one point where binding hands work to type flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedFrontierState {
    /// Evaluation-local edge evidence; excluded from published frontier hashes.
    #[doc(hidden)]
    pub declared_type_edges: std::collections::BTreeMap<SemanticId, ResolutionCompletion>,
    #[doc(hidden)]
    pub unindexed_external: Box<[UnindexedExternalFrontier]>,
    #[doc(hidden)]
    pub slot: SemanticId,
    #[doc(hidden)]
    pub possible_values: Box<[ResolutionSlotValue]>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
}

impl TypedFrontierState {
    pub fn new(
        slot: SemanticId,
        possible_values: impl Into<Box<[ResolutionSlotValue]>>,
        completion: ResolutionCompletion,
    ) -> Self {
        let mut possible_values = possible_values.into().into_vec();
        possible_values.sort_unstable();
        possible_values.dedup();
        let completion = value_obligation_completion(slot, &possible_values, completion);
        Self {
            slot,
            unindexed_external: Box::new([]),
            declared_type_edges: Default::default(),
            possible_values: possible_values.into_boxed_slice(),
            completion,
        }
    }

    #[doc(hidden)]
    pub fn unindexed_external(&self) -> &[UnindexedExternalFrontier] {
        &self.unindexed_external
    }

    #[doc(hidden)]
    pub fn with_unindexed_external(
        mut self,
        values: impl IntoIterator<Item = UnindexedExternalFrontier>,
    ) -> Self {
        let mut values = values.into_iter().collect::<Vec<_>>();
        values.sort_unstable();
        values.dedup();
        self.unindexed_external = values.into_boxed_slice();
        self
    }

    pub const fn slot(&self) -> SemanticId {
        self.slot
    }

    pub fn possible_values(&self) -> &[ResolutionSlotValue] {
        &self.possible_values
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub fn into_parts(self) -> (SemanticId, Box<[ResolutionSlotValue]>, ResolutionCompletion) {
        (self.slot, self.possible_values, self.completion)
    }

    #[doc(hidden)]
    pub fn with_completion(mut self, completion: ResolutionCompletion) -> Self {
        self.completion = value_obligation_completion(self.slot, &self.possible_values, completion);
        self
    }

    /// Rebuild an already-canonical frontier without sorting its values again.
    #[doc(hidden)]
    pub fn from_canonical_parts(
        slot: SemanticId,
        possible_values: Box<[ResolutionSlotValue]>,
        completion: ResolutionCompletion,
        mut cancelled: impl FnMut() -> bool,
    ) -> Option<Self> {
        for pair in possible_values.windows(2) {
            if cancelled() {
                return None;
            }
            assert!(
                pair[0] < pair[1],
                "canonical frontier values must be strictly sorted and deduplicated"
            );
        }
        Some(Self {
            slot,
            completion: value_obligation_completion(slot, &possible_values, completion),
            possible_values,
            unindexed_external: Box::new([]),
            declared_type_edges: Default::default(),
        })
    }
}

// Edge evidence belongs to the fixed point, not to persisted answer identity.
impl std::hash::Hash for TypedFrontierState {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.unindexed_external, state);
        std::hash::Hash::hash(&self.slot, state);
        std::hash::Hash::hash(&self.possible_values, state);
        std::hash::Hash::hash(&self.completion, state);
    }
}

fn value_obligation_completion(
    slot: SemanticId,
    values: &[ResolutionSlotValue],
    completion: ResolutionCompletion,
) -> ResolutionCompletion {
    let reasons = values
        .iter()
        .filter_map(|value| value.obligation())
        .map(|obligation| obligation.incomplete_reason(slot))
        .collect::<BTreeSet<_>>();
    if reasons.is_empty() {
        completion
    } else {
        completion.combine(&ResolutionCompletion::incomplete(reasons))
    }
}

/// A request-local external frontier with no selected source declarations or
/// nominal type. Package identity and name may still be authoritative.
/// A member lookup is a structured recipe, not an inventory row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct UnindexedExternalFrontier {
    #[doc(hidden)]
    pub provider_path: std::sync::Arc<str>,
    /// Provider identity is independent of source member coverage.
    #[doc(hidden)]
    pub provider_package_id: Option<i64>,
    #[doc(hidden)]
    pub member: Option<(BindingFragmentId, SemanticId)>,
}

/// A selection's rejected routes are shared by its candidate witnesses so a
/// refinement can remove a candidate without losing operation-local evidence.
#[doc(hidden)]
pub type NativeDefeatedImports = std::sync::Arc<[(SemanticId, PrecedenceTier, Box<[SemanticId]>)]>;

/// Trace evidence owned by one native selection operation. This is never
/// serialized into a fragment or retained independently of its answer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct NativeSelectionProvenance {
    #[doc(hidden)]
    pub tier: Option<PrecedenceTier>,
    #[doc(hidden)]
    pub import_route: Option<Box<(SemanticId, Box<[SemanticId]>)>>,
    /// An ordered-out root route is still an import binder, not a declaration.
    #[doc(hidden)]
    pub defeated_imports: NativeDefeatedImports,
    #[doc(hidden)]
    pub rejection_coverage: bool,
}

/// The selected Cargo topology of a Rust export bridge. The sentinel represents
/// conflicting proofs of the same physical endpoint in several topologies.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[doc(hidden)]
pub struct RustRouteTopology(std::num::NonZeroI64);

impl RustRouteTopology {
    #[doc(hidden)]
    pub fn exact(topology: i64) -> Self {
        assert!(topology > 0);
        Self(std::num::NonZeroI64::new(topology).expect("a topology is positive"))
    }

    #[doc(hidden)]
    pub fn combine(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            Self(std::num::NonZeroI64::MIN)
        }
    }

    #[doc(hidden)]
    pub fn encoded(self) -> i64 {
        self.0.get()
    }

    #[doc(hidden)]
    pub fn from_encoded(topology: i64) -> Self {
        if topology == i64::MIN {
            Self(std::num::NonZeroI64::MIN)
        } else {
            Self::exact(topology)
        }
    }
}

/// Stable evidence for one selected or rejected semantic candidate.
/// Query-only trace annotations do not participate in semantic identity.
#[derive(Clone)]
pub struct ResolutionWitness {
    #[doc(hidden)]
    pub reference: SemanticId,
    #[doc(hidden)]
    pub target: SemanticId,
    #[doc(hidden)]
    pub steps: Box<[WitnessStep]>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    native_provenance: Option<Box<NativeSelectionProvenance>>,
    #[doc(hidden)]
    pub rust_route_topology: Option<RustRouteTopology>,
}

impl std::fmt::Debug for ResolutionWitness {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("ResolutionWitness")
            .field("reference", &self.reference)
            .field("target", &self.target)
            .field("steps", &self.steps)
            .field("completion", &self.completion)
            .field("native_provenance", &self.native_provenance)
            .finish()
    }
}

impl PartialEq for ResolutionWitness {
    fn eq(&self, other: &Self) -> bool {
        self.reference == other.reference
            && self.target == other.target
            && self.steps == other.steps
            && self.completion == other.completion
            && self.rust_route_topology == other.rust_route_topology
    }
}

impl Eq for ResolutionWitness {}

impl Ord for ResolutionWitness {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.reference
            .cmp(&other.reference)
            .then_with(|| self.target.cmp(&other.target))
            .then_with(|| self.steps.cmp(&other.steps))
            .then_with(|| self.completion.cmp(&other.completion))
            .then_with(|| self.rust_route_topology.cmp(&other.rust_route_topology))
    }
}

impl PartialOrd for ResolutionWitness {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::hash::Hash for ResolutionWitness {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.reference.hash(state);
        self.target.hash(state);
        self.steps.hash(state);
        self.completion.hash(state);
        if let Some(route) = self.rust_route_topology {
            route.hash(state);
        }
    }
}

impl ResolutionWitness {
    pub fn new(
        reference: SemanticId,
        target: SemanticId,
        steps: impl Into<Box<[WitnessStep]>>,
        completion: ResolutionCompletion,
    ) -> Self {
        Self {
            reference,
            target,
            steps: steps.into(),
            completion,
            native_provenance: None,
            rust_route_topology: None,
        }
    }

    #[doc(hidden)]
    pub fn native_provenance(&self) -> Option<&NativeSelectionProvenance> {
        self.native_provenance.as_deref()
    }

    #[doc(hidden)]
    pub fn with_native_provenance(
        mut self,
        provenance: Option<Box<NativeSelectionProvenance>>,
    ) -> Self {
        self.native_provenance = provenance;
        self
    }

    #[doc(hidden)]
    pub fn with_rust_route_topology(mut self, topology: Option<RustRouteTopology>) -> Self {
        self.rust_route_topology = topology;
        self
    }

    pub const fn reference(&self) -> SemanticId {
        self.reference
    }

    pub const fn target(&self) -> SemanticId {
        self.target
    }

    pub fn steps(&self) -> &[WitnessStep] {
        &self.steps
    }

    /// The final outcome for this witness's target, excluding prefix lookups.
    #[doc(hidden)]
    pub fn candidate_outcome(&self) -> Option<CandidateOutcome> {
        self.steps.iter().rev().find_map(|step| match step {
            WitnessStep::Candidate { semantic, outcome } if *semantic == self.target => {
                Some(*outcome)
            }
            _ => None,
        })
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub fn into_parts(
        self,
    ) -> (
        SemanticId,
        SemanticId,
        Box<[WitnessStep]>,
        ResolutionCompletion,
        Option<Box<NativeSelectionProvenance>>,
    ) {
        (
            self.reference,
            self.target,
            self.steps,
            self.completion,
            self.native_provenance,
        )
    }
}

/// One alternative in a fully ordered lexical lookup. This records graph
/// structure, not language access equivalence or a complete type identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum LookupAlternative {
    Target(SemanticId),
    Unresolved {
        endpoint: EndpointSignature,
        completion: ResolutionCompletion,
    },
}

impl LookupAlternative {
    fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        Some(match self {
            Self::Target(target) => Self::Target(*target),
            Self::Unresolved {
                endpoint,
                completion,
            } => Self::Unresolved {
                endpoint: endpoint.clone_with_poll(cancelled)?,
                completion: clone_completion_with_poll(completion, cancelled)?,
            },
        })
    }
}

/// Labels locate surviving paths; equal labels do not merge occurrences.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum LexicalChoiceSurvivor {
    Target(SemanticId),
    Terminal(EndpointSignature),
}

type LexicalChoiceEntry = (LexicalChoiceSurvivor, Box<[LexicalChoiceRecord]>);

/// Provenance of lexical alternatives in an answer. Unknown contains only
/// failure atoms minted by the constructor, never copied provider evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum LexicalChoiceCoverage {
    Known(Box<[LexicalChoiceEntry]>),
    /// Known-side marker: the lexical search found no source binding and the
    /// listed crate roots are declared by an active semantic-model pack (#13601).
    /// It protects no lexical records. Only the Rust external-root classifier
    /// constructs it; the pack layer is the only reader that derives targets.
    PackDeclared(Box<[Box<str>]>),
    Unknown(Box<[ResolutionIncompleteReason]>),
}

/// One point-resolution result. Ambiguity is a complete multi-target answer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolutionAnswer {
    #[doc(hidden)]
    pub targets: Box<[SemanticId]>,
    #[doc(hidden)]
    pub witnesses: Box<[ResolutionWitness]>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    // Query-owned ordered alternatives, strongest first. Transformations that
    // rebuild an answer must re-prove this structure; `new` deliberately omits it.
    lookup_decision: Option<Box<[LookupAlternative]>>,
    #[doc(hidden)]
    pub lexical_choice_coverage: LexicalChoiceCoverage,
}

#[cfg(any(test, feature = "test-support"))]
type LexicalChoiceTestRecord = (
    PartialPathId,
    ResolutionIncompleteReason,
    u32,
    Vec<PrecedenceStep>,
);

impl ResolutionAnswer {
    /// Structural payload bytes, excluding shared completion reasons and
    /// allocator overhead. Shared answers are charged once per caller entry.
    #[doc(hidden)]
    pub fn structural_bytes(&self) -> usize {
        let Self {
            targets,
            witnesses,
            completion: _,
            lookup_decision,
            lexical_choice_coverage,
        } = self;
        let mut bytes =
            size_of_val(self) + size_of_val(targets.as_ref()) + size_of_val(witnesses.as_ref());
        let mut charged_imports = HashSet::default();
        for witness in witnesses {
            bytes += size_of_val(witness.steps());
            if let Some(provenance) = witness.native_provenance() {
                bytes += size_of_val(provenance);
                if let Some(route) = &provenance.import_route {
                    bytes += size_of_val(route.as_ref()) + size_of_val(route.1.as_ref());
                }
                if charged_imports.insert(std::sync::Arc::as_ptr(&provenance.defeated_imports)) {
                    bytes += size_of_val(provenance.defeated_imports.as_ref());
                    for (_, _, route) in provenance.defeated_imports.iter() {
                        bytes += size_of_val(route.as_ref());
                    }
                }
            }
        }
        if let Some(decision) = lookup_decision {
            bytes += size_of_val(decision.as_ref());
            for alternative in decision {
                if let LookupAlternative::Unresolved { endpoint, .. } = alternative {
                    bytes += size_of_val(endpoint.symbols.fixed());
                    bytes += size_of_val(endpoint.scopes.fixed());
                    for symbol in endpoint.symbols.fixed() {
                        if let Some(scopes) = symbol.scopes() {
                            bytes += size_of_val(scopes.fixed());
                        }
                    }
                }
            }
        }
        if let LexicalChoiceCoverage::Known(paths) = lexical_choice_coverage {
            bytes += size_of_val(paths.as_ref());
            for (key, records) in paths.iter() {
                if let LexicalChoiceSurvivor::Terminal(endpoint) = key {
                    bytes += size_of_val(endpoint.symbols.fixed())
                        + size_of_val(endpoint.scopes.fixed());
                }
                bytes += size_of_val(records.as_ref());
                for record in records.iter() {
                    bytes += size_of_val(record.precedence.as_ref());
                }
            }
        }
        if let LexicalChoiceCoverage::Unknown(reasons) = lexical_choice_coverage {
            bytes += size_of_val(reasons.as_ref());
        }
        if let LexicalChoiceCoverage::PackDeclared(roots) = lexical_choice_coverage {
            bytes +=
                size_of_val(roots.as_ref()) + roots.iter().map(|root| root.len()).sum::<usize>();
        }
        bytes
    }

    pub fn new(
        targets: impl Into<Box<[SemanticId]>>,
        witnesses: impl Into<Box<[ResolutionWitness]>>,
        completion: ResolutionCompletion,
    ) -> Self {
        let targets: Box<[SemanticId]> = targets.into();
        debug_assert_eq!(
            targets.iter().copied().collect::<BTreeSet<_>>().len(),
            targets.len(),
            "resolution answer targets must be unique: {targets:?}",
        );
        Self {
            targets,
            witnesses: witnesses.into(),
            completion,
            lookup_decision: None,
            lexical_choice_coverage: LexicalChoiceCoverage::Unknown(Box::new([])),
        }
    }

    #[doc(hidden)]
    pub fn with_lookup_decision(mut self, decision: Box<[LookupAlternative]>) -> Self {
        self.lookup_decision = Some(decision);
        self
    }

    #[doc(hidden)]
    pub fn with_lexical_choice_coverage(mut self, coverage: LexicalChoiceCoverage) -> Self {
        self.lexical_choice_coverage = coverage;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn lexical_choices_for_test(&self) -> Option<&[LexicalChoiceEntry]> {
        match &self.lexical_choice_coverage {
            LexicalChoiceCoverage::Known(paths) => Some(paths),
            LexicalChoiceCoverage::PackDeclared(_) | LexicalChoiceCoverage::Unknown(_) => None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn lexical_choice_sequences_for_test(&self) -> Option<Vec<Vec<LexicalChoiceTestRecord>>> {
        self.lexical_choices_for_test().map(|paths| {
            paths
                .iter()
                .map(|(_, records)| {
                    records
                        .iter()
                        .map(|record| {
                            (
                                record.source_path,
                                record.reason,
                                record.segment_position,
                                record.precedence.to_vec(),
                            )
                        })
                        .collect()
                })
                .collect()
        })
    }

    #[doc(hidden)]
    pub fn with_unresolved_lookup_endpoints_for_test(
        mut self,
        endpoints: Vec<EndpointSignature>,
    ) -> Self {
        self.lookup_decision = Some(
            endpoints
                .into_iter()
                .map(|endpoint| LookupAlternative::Unresolved {
                    endpoint,
                    completion: self.completion.clone(),
                })
                .collect(),
        );
        self
    }

    #[doc(hidden)]
    pub fn lookup_decision(&self) -> Option<&[LookupAlternative]> {
        self.lookup_decision.as_deref()
    }

    /// Exact unresolved lexical terminals, separate from inherited completion
    /// causes. A language must still prove a terminal's structured root owner.
    #[doc(hidden)]
    pub fn unresolved_lookup_endpoints(&self) -> Option<impl Iterator<Item = &EndpointSignature>> {
        Some(
            self.lookup_decision
                .as_deref()?
                .iter()
                .filter_map(|alternative| match alternative {
                    LookupAlternative::Unresolved { endpoint, .. } => Some(endpoint),
                    LookupAlternative::Target(_) => None,
                }),
        )
    }

    #[doc(hidden)]
    pub fn lookup_decisions_equal_with_poll(
        &self,
        other: &Self,
        cancelled: &mut impl FnMut() -> bool,
    ) -> Option<bool> {
        let (left, right) = match (&self.lookup_decision, &other.lookup_decision) {
            (None, None) => return Some(true),
            (Some(left), Some(right)) if left.len() == right.len() => (left, right),
            _ => return Some(false),
        };
        for (left, right) in left.iter().zip(right.iter()) {
            if cancelled() {
                return None;
            }
            let equal = match (left, right) {
                (LookupAlternative::Target(left), LookupAlternative::Target(right)) => {
                    left == right
                }
                (
                    LookupAlternative::Unresolved {
                        endpoint: left,
                        completion: left_completion,
                    },
                    LookupAlternative::Unresolved {
                        endpoint: right,
                        completion: right_completion,
                    },
                ) => {
                    left.equals_with_poll(right, cancelled)?
                        && completion_values_equal_with_poll(
                            left_completion,
                            right_completion,
                            cancelled,
                        )?
                }
                _ => false,
            };
            if !equal {
                return Some(false);
            }
        }
        Some(true)
    }

    #[doc(hidden)]
    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        let targets = clone_copy_slice_with_poll(&self.targets, cancelled)?;
        let mut witnesses = Vec::with_capacity(self.witnesses.len());
        for witness in &self.witnesses {
            if cancelled() {
                return None;
            }
            witnesses.push(
                ResolutionWitness::new(
                    witness.reference(),
                    witness.target(),
                    clone_copy_slice_with_poll(witness.steps(), cancelled)?,
                    clone_completion_with_poll(witness.completion(), cancelled)?,
                )
                .with_native_provenance(witness.native_provenance.clone())
                .with_rust_route_topology(witness.rust_route_topology),
            );
        }
        let lookup_decision = match &self.lookup_decision {
            Some(decision) => {
                let mut cloned = Vec::with_capacity(decision.len());
                for alternative in decision {
                    cloned.push(alternative.clone_with_poll(cancelled)?);
                }
                Some(cloned.into_boxed_slice())
            }
            None => None,
        };
        let lexical_choice_coverage = match &self.lexical_choice_coverage {
            LexicalChoiceCoverage::Known(paths) => {
                let mut cloned = Vec::with_capacity(paths.len());
                for (key, path) in paths.iter() {
                    if cancelled() {
                        return None;
                    }
                    let key = match key {
                        LexicalChoiceSurvivor::Target(target) => {
                            LexicalChoiceSurvivor::Target(*target)
                        }
                        LexicalChoiceSurvivor::Terminal(endpoint) => {
                            LexicalChoiceSurvivor::Terminal(endpoint.clone_with_poll(cancelled)?)
                        }
                    };
                    let mut records = Vec::with_capacity(path.len());
                    for record in path.iter() {
                        if cancelled() {
                            return None;
                        }
                        records.push(record.clone());
                    }
                    cloned.push((key, records.into_boxed_slice()));
                }
                LexicalChoiceCoverage::Known(cloned.into_boxed_slice())
            }
            LexicalChoiceCoverage::PackDeclared(roots) => {
                LexicalChoiceCoverage::PackDeclared(roots.clone())
            }
            LexicalChoiceCoverage::Unknown(reasons) => LexicalChoiceCoverage::Unknown(
                clone_copy_slice_with_poll(reasons, cancelled)?.into_boxed_slice(),
            ),
        };
        Some(Self {
            targets: targets.into_boxed_slice(),
            witnesses: witnesses.into_boxed_slice(),
            completion: clone_completion_with_poll(&self.completion, cancelled)?,
            lookup_decision,
            lexical_choice_coverage,
        })
    }

    pub fn targets(&self) -> &[SemanticId] {
        &self.targets
    }

    pub fn witnesses(&self) -> &[ResolutionWitness] {
        &self.witnesses
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub fn into_parts(
        self,
    ) -> (
        Box<[SemanticId]>,
        Box<[ResolutionWitness]>,
        ResolutionCompletion,
    ) {
        (self.targets, self.witnesses, self.completion)
    }
}

/// Exact, hashable alpha-normal form of a path's endpoint stack behavior.
/// Variable ordinals preserve aliasing across both endpoints. Symbol-tail and
/// scope-tail variables occupy separate namespaces because they are unified
/// by separate substitutions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct StackEffectAlphaKey {
    start: AlphaEndpointKey,
    end: AlphaEndpointKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct AlphaEndpointKey {
    node: BindingNodeId,
    symbols: AlphaSymbolStackKey,
    scopes: AlphaStackKey<BindingNodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AlphaSymbolStackKey {
    fixed: Box<[AlphaScopedSymbolKey]>,
    tail: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AlphaScopedSymbolKey {
    symbol: SemanticId,
    scopes: Option<AlphaStackKey<BindingNodeId>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AlphaStackKey<T> {
    fixed: Box<[T]>,
    tail: Option<u32>,
}

impl StackEffectAlphaKey {
    #[doc(hidden)]
    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        Some(Self {
            start: clone_alpha_endpoint_with_poll(&self.start, cancelled)?,
            end: clone_alpha_endpoint_with_poll(&self.end, cancelled)?,
        })
    }

    #[doc(hidden)]
    pub fn equals_with_poll<P>(&self, other: &Self, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool,
    {
        Some(
            alpha_endpoints_equal_with_poll(&self.start, &other.start, cancelled)?
                && alpha_endpoints_equal_with_poll(&self.end, &other.end, cancelled)?,
        )
    }
}

fn clone_alpha_endpoint_with_poll<P>(
    endpoint: &AlphaEndpointKey,
    cancelled: &mut P,
) -> Option<AlphaEndpointKey>
where
    P: FnMut() -> bool,
{
    let mut symbols = Vec::with_capacity(endpoint.symbols.fixed.len());
    for symbol in endpoint.symbols.fixed.iter() {
        if cancelled() {
            return None;
        }
        symbols.push(AlphaScopedSymbolKey {
            symbol: symbol.symbol,
            scopes: match symbol.scopes.as_ref() {
                Some(scopes) => Some(clone_alpha_scope_stack_with_poll(scopes, cancelled)?),
                None => None,
            },
        });
    }
    Some(AlphaEndpointKey {
        node: endpoint.node,
        symbols: AlphaSymbolStackKey {
            fixed: symbols.into_boxed_slice(),
            tail: endpoint.symbols.tail,
        },
        scopes: clone_alpha_scope_stack_with_poll(&endpoint.scopes, cancelled)?,
    })
}

fn clone_alpha_scope_stack_with_poll<P>(
    stack: &AlphaStackKey<BindingNodeId>,
    cancelled: &mut P,
) -> Option<AlphaStackKey<BindingNodeId>>
where
    P: FnMut() -> bool,
{
    Some(AlphaStackKey {
        fixed: clone_copy_slice_with_poll(&stack.fixed, cancelled)?.into_boxed_slice(),
        tail: stack.tail,
    })
}

fn alpha_endpoints_equal_with_poll<P>(
    left: &AlphaEndpointKey,
    right: &AlphaEndpointKey,
    cancelled: &mut P,
) -> Option<bool>
where
    P: FnMut() -> bool,
{
    if left.node != right.node
        || left.symbols.tail != right.symbols.tail
        || left.symbols.fixed.len() != right.symbols.fixed.len()
    {
        return Some(false);
    }
    if !symbol_stack_cells_equal_with_poll(
        &left.symbols.fixed,
        &right.symbols.fixed,
        cancelled,
        |left, right, cancelled| {
            if left.symbol != right.symbol {
                return Some(false);
            }
            match (left.scopes.as_ref(), right.scopes.as_ref()) {
                (None, None) => Some(true),
                (Some(left), Some(right)) => {
                    alpha_scope_stacks_equal_with_poll(left, right, cancelled)
                }
                (None, Some(_)) | (Some(_), None) => Some(false),
            }
        },
    )? {
        return Some(false);
    }
    alpha_scope_stacks_equal_with_poll(&left.scopes, &right.scopes, cancelled)
}

fn alpha_scope_stacks_equal_with_poll<P>(
    left: &AlphaStackKey<BindingNodeId>,
    right: &AlphaStackKey<BindingNodeId>,
    cancelled: &mut P,
) -> Option<bool>
where
    P: FnMut() -> bool,
{
    stack_patterns_equal_with_poll(&left.fixed, left.tail, &right.fixed, right.tail, cancelled)
}

/// An operation-local endpoint key. Binder ordinals describe relationships
/// within this structure, rather than the allocator's runtime numbers.
#[doc(hidden)]
pub fn endpoint_alpha_key_with_poll<P>(
    endpoint: &EndpointSignature,
    cancelled: &mut P,
) -> Option<AlphaEndpointKey>
where
    P: FnMut() -> bool,
{
    AlphaNormalizer::default().endpoint_with_poll(endpoint, cancelled)
}

#[derive(Default)]
struct AlphaNormalizer {
    symbol_variables: HashMap<StackVariableId, u32>,
    scope_variables: HashMap<StackVariableId, u32>,
}

impl AlphaNormalizer {
    fn symbol_variable(&mut self, variable: StackVariableId) -> u32 {
        alpha_variable_ordinal(&mut self.symbol_variables, variable)
    }

    fn scope_variable(&mut self, variable: StackVariableId) -> u32 {
        alpha_variable_ordinal(&mut self.scope_variables, variable)
    }

    fn scope_stack_with_poll<P>(
        &mut self,
        pattern: &ScopeStackPattern,
        cancelled: &mut P,
    ) -> Option<AlphaStackKey<BindingNodeId>>
    where
        P: FnMut() -> bool,
    {
        Some(AlphaStackKey {
            fixed: clone_copy_slice_with_poll(&pattern.fixed, cancelled)?.into_boxed_slice(),
            tail: pattern.tail.map(|variable| self.scope_variable(variable)),
        })
    }

    fn symbol_stack_with_poll<P>(
        &mut self,
        pattern: &SymbolStackPattern,
        cancelled: &mut P,
    ) -> Option<AlphaSymbolStackKey>
    where
        P: FnMut() -> bool,
    {
        let mut fixed = Vec::with_capacity(pattern.fixed.len());
        for cell in pattern.fixed.iter() {
            if cancelled() {
                return None;
            }
            fixed.push(AlphaScopedSymbolKey {
                symbol: cell.symbol,
                scopes: match cell.scopes.as_ref() {
                    Some(scopes) => Some(self.scope_stack_with_poll(scopes, cancelled)?),
                    None => None,
                },
            });
        }
        Some(AlphaSymbolStackKey {
            fixed: fixed.into_boxed_slice(),
            tail: pattern.tail.map(|variable| self.symbol_variable(variable)),
        })
    }

    fn endpoint_with_poll<P>(
        &mut self,
        endpoint: &EndpointSignature,
        cancelled: &mut P,
    ) -> Option<AlphaEndpointKey>
    where
        P: FnMut() -> bool,
    {
        Some(AlphaEndpointKey {
            node: endpoint.node,
            symbols: self.symbol_stack_with_poll(&endpoint.symbols, cancelled)?,
            scopes: self.scope_stack_with_poll(&endpoint.scopes, cancelled)?,
        })
    }
}

fn alpha_variable_ordinal(
    variables: &mut HashMap<StackVariableId, u32>,
    variable: StackVariableId,
) -> u32 {
    let next = variables.len() as u32;
    *variables.entry(variable).or_insert(next)
}

/// One unresolved lexical choice contributed by a particular lowered source row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct LexicalChoiceRecord {
    pub source_fragment: BindingFragmentId,
    pub source_path: PartialPathId,
    pub reason: ResolutionIncompleteReason,
    pub owner: BindingNodeId,
    pub precedence: Box<[PrecedenceStep]>,
    pub segment_position: u32,
}

#[derive(Clone)]
pub struct PartialPath {
    #[doc(hidden)]
    pub start: EndpointSignature,
    #[doc(hidden)]
    pub end: EndpointSignature,
    #[doc(hidden)]
    pub precedence: Box<[PrecedenceStep]>,
    #[doc(hidden)]
    pub witness: Box<[WitnessStep]>,
    #[doc(hidden)]
    pub completion: ResolutionCompletion,
    lexical_choices: Box<[LexicalChoiceRecord]>,
    /// Index into `lexical_choices`; identifies one use even when source rows repeat.
    addressed_lexical_choice: Option<usize>,
    segment_count: u32,
    /// A root route head whose selected owner resolution continues later.
    owner_continued: bool,
    /// Missing Rust scope evidence is conservatively shadowable.
    rust_lexically_shadowable: Option<bool>,
    /// The source position at which a positional root import (Scala) takes
    /// effect, ordering that import among its blob's other root imports. None
    /// for an import in effect across its whole scope, and for every path that
    /// is not a root import's own row: a composed path is not that row.
    root_import_activation: Option<u32>,
    // Runtime bridge provenance is not persisted and never changes path identity.
    native_import: Option<Box<(SemanticId, Box<[SemanticId]>)>>,
    #[doc(hidden)]
    pub rust_route_topology: Option<RustRouteTopology>,
    /// A number past every operation-local variable the two endpoints hold,
    /// which is where a renaming composing against this path starts.
    ///
    /// It is an upper bound and not the exact ceiling. `assembled` and
    /// `clone_with_poll` do compute it from the endpoints, but
    /// `alpha_renamed_with_poll` takes the number its renaming stopped at,
    /// which can be past anything either endpoint kept, and `concatenate`
    /// takes the higher of its two inputs, which the result's endpoints need
    /// not reach. Its one reader is `AlphaRenaming::after`, which wants
    /// freshness, and an upper bound is exactly as good for that.
    ///
    /// Because it is a bound rather than a value, it is not observable, which
    /// is why `PartialEq` and `Hash` are written out to exclude it: two paths
    /// that differ only in this field are the same path.
    ///
    /// It is carried rather than computed because a composition asks for it
    /// once per candidate and a saturation chain composes against the same
    /// growing path many times; walking that path each time made one chain of
    /// n compositions O(n^2).
    variable_ceiling: u64,
}

impl std::fmt::Debug for PartialPath {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = fmt.debug_struct("PartialPath");
        debug
            .field("start", &self.start)
            .field("end", &self.end)
            .field("precedence", &self.precedence)
            .field("witness", &self.witness)
            .field("completion", &self.completion)
            .field("lexical_choices", &self.lexical_choices)
            .field("addressed_lexical_choice", &self.addressed_lexical_choice)
            .field("segment_count", &self.segment_count)
            .field("owner_continued", &self.owner_continued);
        if let Some(shadowable) = self.rust_lexically_shadowable {
            debug.field("rust_lexically_shadowable", &shadowable);
        }
        debug
            .field("root_import_activation", &self.root_import_activation)
            .field("native_import", &self.native_import)
            .field("variable_ceiling", &self.variable_ceiling)
            .finish()
    }
}

impl PartialEq for PartialPath {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            start,
            end,
            precedence,
            witness,
            completion,
            lexical_choices,
            addressed_lexical_choice,
            segment_count,
            owner_continued,
            rust_lexically_shadowable,
            root_import_activation,
            native_import: _,
            rust_route_topology,
            variable_ceiling: _,
        } = self;
        *start == other.start
            && *end == other.end
            && *precedence == other.precedence
            && *witness == other.witness
            && *completion == other.completion
            && *lexical_choices == other.lexical_choices
            && *addressed_lexical_choice == other.addressed_lexical_choice
            && *segment_count == other.segment_count
            && *owner_continued == other.owner_continued
            && *rust_lexically_shadowable == other.rust_lexically_shadowable
            && *root_import_activation == other.root_import_activation
            && *rust_route_topology == other.rust_route_topology
    }
}

impl Eq for PartialPath {}

impl std::hash::Hash for PartialPath {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let Self {
            start,
            end,
            precedence,
            witness,
            completion,
            lexical_choices,
            addressed_lexical_choice,
            segment_count,
            owner_continued,
            rust_lexically_shadowable,
            root_import_activation,
            native_import: _,
            rust_route_topology,
            variable_ceiling: _,
        } = self;
        start.hash(state);
        end.hash(state);
        precedence.hash(state);
        witness.hash(state);
        completion.hash(state);
        lexical_choices.hash(state);
        addressed_lexical_choice.hash(state);
        segment_count.hash(state);
        owner_continued.hash(state);
        rust_lexically_shadowable.hash(state);
        root_import_activation.hash(state);
        if let Some(route) = rust_route_topology {
            route.hash(state);
        }
    }
}

fn extend_copy_slice_with_poll<T: Copy, P>(
    output: &mut Vec<T>,
    values: &[T],
    cancelled: &mut P,
) -> Option<()>
where
    P: FnMut() -> bool,
{
    if cancelled() {
        return None;
    }
    for _ in values {
        if cancelled() {
            return None;
        }
    }
    output.extend_from_slice(values);
    Some(())
}

#[doc(hidden)]
pub fn clone_copy_slice_with_poll<T: Copy>(
    values: &[T],
    cancelled: &mut dyn FnMut() -> bool,
) -> Option<Vec<T>> {
    let mut cloned = Vec::with_capacity(values.len());
    for value in values {
        if cancelled() {
            return None;
        }
        cloned.push(*value);
    }
    Some(cloned)
}

#[doc(hidden)]
pub fn clone_completion_with_poll<P>(
    completion: &ResolutionCompletion,
    cancelled: &mut P,
) -> Option<ResolutionCompletion>
where
    P: FnMut() -> bool,
{
    match completion {
        ResolutionCompletion::Complete => Some(ResolutionCompletion::Complete),
        ResolutionCompletion::Incomplete(reasons) => Some(ResolutionCompletion::Incomplete(
            reasons.clone_with_poll(cancelled)?,
        )),
    }
}

#[doc(hidden)]
pub fn combine_completion_with_poll<P>(
    left: &ResolutionCompletion,
    right: &ResolutionCompletion,
    cancelled: &mut P,
) -> Option<ResolutionCompletion>
where
    P: FnMut() -> bool,
{
    match (left, right) {
        (ResolutionCompletion::Complete, ResolutionCompletion::Complete) => {
            Some(ResolutionCompletion::Complete)
        }
        (ResolutionCompletion::Incomplete(_), ResolutionCompletion::Complete) => {
            clone_completion_with_poll(left, cancelled)
        }
        (ResolutionCompletion::Complete, ResolutionCompletion::Incomplete(_)) => {
            clone_completion_with_poll(right, cancelled)
        }
        (ResolutionCompletion::Incomplete(left), ResolutionCompletion::Incomplete(right)) => Some(
            ResolutionCompletion::Incomplete(left.union_with_poll(right, cancelled)?),
        ),
    }
}

fn assert_semantic_completion_with_poll<P>(
    completion: &ResolutionCompletion,
    cancelled: &mut P,
) -> Option<()>
where
    P: FnMut() -> bool,
{
    if let ResolutionCompletion::Incomplete(reasons) = completion {
        assert!(
            !reasons.contains_with_poll(&ResolutionIncompleteReason::Cancelled, cancelled)?,
            "partial-path completion cannot contain operation-local cancellation"
        );
    }
    Some(())
}

impl PartialPath {
    pub fn new(
        start: EndpointSignature,
        end: EndpointSignature,
        precedence: impl Into<Box<[PrecedenceStep]>>,
        witness: impl Into<Box<[WitnessStep]>>,
        completion: ResolutionCompletion,
    ) -> Self {
        let Some(path) = Self::new_with_poll(
            start,
            end,
            precedence.into(),
            witness.into(),
            completion,
            &mut never_cancelled,
        ) else {
            unreachable!("the never-cancelled partial-path poll returned cancellation")
        };
        path
    }

    #[doc(hidden)]
    pub fn new_with_poll<P>(
        start: EndpointSignature,
        end: EndpointSignature,
        precedence: Box<[PrecedenceStep]>,
        witness: Box<[WitnessStep]>,
        completion: ResolutionCompletion,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        assert_semantic_completion_with_poll(&completion, cancelled)?;
        if cancelled() {
            return None;
        }
        Some(Self::assembled(start, end, precedence, witness, completion))
    }

    /// One path from parts, with its variable ceiling taken from the two
    /// endpoints it is built from. Every construction of a `PartialPath` goes
    /// through here, so the ceiling cannot be left stale.
    fn assembled(
        start: EndpointSignature,
        end: EndpointSignature,
        precedence: Box<[PrecedenceStep]>,
        witness: Box<[WitnessStep]>,
        completion: ResolutionCompletion,
    ) -> Self {
        let variable_ceiling = start
            .operation_local_variable_ceiling()
            .max(end.operation_local_variable_ceiling());
        Self {
            start,
            end,
            precedence,
            witness,
            completion,
            lexical_choices: Box::new([]),
            addressed_lexical_choice: None,
            segment_count: 1,
            owner_continued: false,
            rust_lexically_shadowable: None,
            root_import_activation: None,
            native_import: None,
            rust_route_topology: None,
            variable_ceiling,
        }
    }

    pub fn start(&self) -> &EndpointSignature {
        &self.start
    }

    pub fn end(&self) -> &EndpointSignature {
        &self.end
    }

    pub fn precedence(&self) -> &[PrecedenceStep] {
        &self.precedence
    }

    pub fn witness(&self) -> &[WitnessStep] {
        &self.witness
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub fn lexical_choices(&self) -> &[LexicalChoiceRecord] {
        &self.lexical_choices
    }

    #[doc(hidden)]
    pub fn addressed_lexical_choice(&self) -> Option<usize> {
        self.addressed_lexical_choice
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn lexical_choice_metadata_for_test(
        &self,
    ) -> (Vec<LexicalChoiceTestRecord>, Option<usize>) {
        (
            self.lexical_choices
                .iter()
                .map(|record| {
                    (
                        record.source_path,
                        record.reason,
                        record.segment_position,
                        record.precedence.to_vec(),
                    )
                })
                .collect(),
            self.addressed_lexical_choice,
        )
    }

    #[doc(hidden)]
    pub fn segment_count(&self) -> u32 {
        self.segment_count
    }

    #[doc(hidden)]
    pub fn with_lexical_metadata(
        mut self,
        records: Box<[LexicalChoiceRecord]>,
        addressed: Option<usize>,
        segment_count: u32,
    ) -> Self {
        assert!(addressed.is_none_or(|index| index < records.len()));
        assert!(segment_count > 0);
        self.lexical_choices = records;
        self.addressed_lexical_choice = addressed;
        self.segment_count = segment_count;
        self
    }

    #[doc(hidden)]
    pub fn settle_addressed_lexical_choice(mut self) -> Self {
        let Some(index) = self.addressed_lexical_choice.take() else {
            return self;
        };
        let mut records = self.lexical_choices.into_vec();
        records.remove(index);
        self.lexical_choices = records.into_boxed_slice();
        self
    }

    #[doc(hidden)]
    pub fn carry_lexical_choices_from(mut self, source: &Self) -> Self {
        self.lexical_choices = source.lexical_choices.clone();
        self.addressed_lexical_choice = source.addressed_lexical_choice;
        self.segment_count = source.segment_count;
        self
    }

    #[doc(hidden)]
    pub fn without_addressed_lexical_choice(mut self) -> Self {
        self.addressed_lexical_choice = None;
        self
    }

    #[doc(hidden)]
    pub fn with_lexical_choice(mut self, record: LexicalChoiceRecord, addressed: bool) -> Self {
        let mut records = self.lexical_choices.into_vec();
        if addressed {
            self.addressed_lexical_choice = Some(records.len());
        }
        records.push(record);
        self.lexical_choices = records.into_boxed_slice();
        self
    }

    pub const fn owner_continued(&self) -> bool {
        self.owner_continued
    }

    pub const fn rust_lexically_shadowable(&self) -> bool {
        match self.rust_lexically_shadowable {
            Some(shadowable) => shadowable,
            None => true,
        }
    }

    #[doc(hidden)]
    pub const fn rust_lexical_shadowability(&self) -> Option<bool> {
        self.rust_lexically_shadowable
    }

    #[doc(hidden)]
    pub fn with_rust_lexically_shadowable(mut self, shadowable: bool) -> Self {
        self.rust_lexically_shadowable = Some(shadowable);
        self
    }

    #[doc(hidden)]
    pub fn with_rust_lexical_shadowability(mut self, shadowable: Option<bool>) -> Self {
        self.rust_lexically_shadowable = shadowable;
        self
    }

    #[doc(hidden)]
    pub fn native_import(&self) -> Option<&(SemanticId, Box<[SemanticId]>)> {
        self.native_import.as_deref()
    }

    /// Interpret the already-ranked path; origin-rank markers are not trace tiers.
    #[doc(hidden)]
    pub fn native_trace_tier(&self) -> Option<PrecedenceTier> {
        self.precedence()
            .iter()
            .find(|step| {
                matches!(
                    step.tier,
                    PrecedenceTier::ExplicitImport
                        | PrecedenceTier::WildcardImport
                        | PrecedenceTier::DefaultImport
                        | PrecedenceTier::OtherCompilationUnitPackage
                )
            })
            .or_else(|| {
                self.precedence()
                    .iter()
                    .find(|step| step.tier != PrecedenceTier::CandidateOriginRank)
            })
            .map(|step| step.tier)
    }

    /// An expanded import bridge retains its exact source token and recipe. Before
    /// expansion, a root endpoint carries the anchor, route, import token and demand.
    /// Projection verifies the token's persisted provenance before emitting a binder;
    /// neither shape is treated as a declaration.
    #[doc(hidden)]
    pub fn native_import_route(&self) -> Option<(SemanticId, Box<[SemanticId]>)> {
        if !matches!(
            self.native_trace_tier(),
            Some(PrecedenceTier::ExplicitImport | PrecedenceTier::WildcardImport)
        ) {
            return None;
        }
        if let Some(route) = self.native_import() {
            return Some(route.clone());
        }
        let end = self.end();
        let symbols = end.symbols().fixed();
        if end.node() != BindingNodeId::universal_root()
            || symbols.len() < 3
            || symbols.iter().any(|symbol| symbol.scopes().is_some())
        {
            return None;
        }
        Some((
            symbols[symbols.len() - 2].symbol(),
            symbols[1..symbols.len() - 2]
                .iter()
                .chain(std::iter::once(&symbols[symbols.len() - 1]))
                .map(|symbol| symbol.symbol())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        ))
    }

    #[doc(hidden)]
    pub fn with_native_import(
        mut self,
        provenance: Option<Box<(SemanticId, Box<[SemanticId]>)>>,
    ) -> Self {
        self.native_import = provenance;
        self
    }

    #[doc(hidden)]
    pub const fn root_import_activation(&self) -> Option<u32> {
        self.root_import_activation
    }

    #[doc(hidden)]
    pub fn with_root_import_activation(mut self, activation: Option<u32>) -> Self {
        self.root_import_activation = activation;
        self
    }

    #[doc(hidden)]
    pub fn with_owner_continued(mut self) -> Self {
        self.owner_continued = true;
        self
    }

    /// The path without the reasons the selected stage proved closed
    /// (`temp.selected_resolution_stage_closed_reasons`). A persisted path
    /// carries every gap reason on its way, and a closed reason must leave the
    /// path the way it leaves a candidate completion.
    #[doc(hidden)]
    pub fn without_closed_reasons(self, closed: &[ResolutionIncompleteReason]) -> Self {
        self.without_reasons_with_poll(closed, &mut || false)
            .expect("a never-cancelled poll finishes")
    }

    #[doc(hidden)]
    pub fn without_reasons_with_poll<P>(
        mut self,
        reasons: &[ResolutionIncompleteReason],
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool + ?Sized,
    {
        let mut proven_closed = Vec::with_capacity(reasons.len());
        for &reason in reasons {
            if cancelled() {
                return None;
            }
            if !self
                .lexical_choices
                .iter()
                .any(|record| record.reason == reason)
            {
                proven_closed.push(reason);
            }
        }
        self.completion = self
            .completion
            .without_reasons_with_poll(&proven_closed, cancelled)?;
        Some(self)
    }

    #[doc(hidden)]
    pub fn with_additional_completion(mut self, completion: &ResolutionCompletion) -> Self {
        assert!(
            !completion.contains_reason(ResolutionIncompleteReason::Cancelled),
            "partial-path completion cannot contain operation-local cancellation"
        );
        self.completion = self.completion.combine(completion);
        self
    }

    #[doc(hidden)]
    pub fn with_additional_completion_with_poll<P>(
        mut self,
        completion: &ResolutionCompletion,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        assert_semantic_completion_with_poll(completion, cancelled)?;
        self.completion = combine_completion_with_poll(&self.completion, completion, cancelled)?;
        Some(self)
    }

    #[doc(hidden)]
    pub fn with_seed_completion_with_poll<P>(
        mut self,
        seed_completion: &ResolutionCompletion,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        let completion =
            combine_completion_with_poll(seed_completion, &self.completion, cancelled)?;
        assert_semantic_completion_with_poll(&completion, cancelled)?;
        self.completion = completion;
        Some(self)
    }

    #[doc(hidden)]
    pub fn equals_with_poll<P>(&self, other: &Self, cancelled: &mut P) -> Option<bool>
    where
        P: FnMut() -> bool,
    {
        if !self.start.equals_with_poll(&other.start, cancelled)?
            || !self.end.equals_with_poll(&other.end, cancelled)?
            || self.precedence.len() != other.precedence.len()
            || self.witness.len() != other.witness.len()
            || self.owner_continued != other.owner_continued
            || self.rust_lexically_shadowable != other.rust_lexically_shadowable
            || self.root_import_activation != other.root_import_activation
            || self.rust_route_topology != other.rust_route_topology
        {
            return Some(false);
        }
        for (left, right) in self.precedence.iter().zip(other.precedence.iter()) {
            if cancelled() {
                return None;
            }
            if left != right {
                return Some(false);
            }
        }
        for (left, right) in self.witness.iter().zip(other.witness.iter()) {
            if cancelled() {
                return None;
            }
            if left != right {
                return Some(false);
            }
        }
        completion_values_equal_with_poll(&self.completion, &other.completion, cancelled)
    }

    #[doc(hidden)]
    pub fn stack_effect_alpha_key_with_poll<P>(
        &self,
        cancelled: &mut P,
    ) -> Option<StackEffectAlphaKey>
    where
        P: FnMut() -> bool,
    {
        let mut normalizer = AlphaNormalizer::default();
        Some(StackEffectAlphaKey {
            start: normalizer.endpoint_with_poll(&self.start, cancelled)?,
            end: normalizer.endpoint_with_poll(&self.end, cancelled)?,
        })
    }

    /// Collapse repeated semantic evidence to the same finite representative
    /// used by cycle saturation. This makes the retained replay witness
    /// independent of which equivalent route reaches the quotient first.
    #[doc(hidden)]
    pub fn canonicalized_observations(self) -> Self {
        let Some(path) = self.canonicalized_observations_with_poll(&mut never_cancelled) else {
            unreachable!("the never-cancelled observation poll returned cancellation")
        };
        path
    }

    #[doc(hidden)]
    pub fn canonicalized_observations_with_poll<P>(mut self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        self.precedence = first_occurrences_with_poll(&self.precedence, cancelled)?;
        self.witness = first_occurrences_with_poll(&self.witness, cancelled)?;
        Some(self)
    }

    #[doc(hidden)]
    pub fn clone_with_poll<P>(&self, cancelled: &mut P) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        // A clone keeps the ceiling it was given rather than recomputing it:
        // the endpoints are the same endpoints.
        Some(Self {
            start: self.start.clone_with_poll(cancelled)?,
            end: self.end.clone_with_poll(cancelled)?,
            precedence: clone_copy_slice_with_poll(&self.precedence, cancelled)?.into_boxed_slice(),
            witness: clone_copy_slice_with_poll(&self.witness, cancelled)?.into_boxed_slice(),
            completion: clone_completion_with_poll(&self.completion, cancelled)?,
            lexical_choices: self.clone_lexical_choices_with_poll(cancelled)?,
            addressed_lexical_choice: self.addressed_lexical_choice,
            segment_count: self.segment_count,
            owner_continued: self.owner_continued,
            rust_lexically_shadowable: self.rust_lexically_shadowable,
            root_import_activation: self.root_import_activation,
            native_import: self.native_import.clone(),
            rust_route_topology: self.rust_route_topology,
            variable_ceiling: self.variable_ceiling,
        })
    }

    /// This path with its variables renamed from `base`, which is what one
    /// composition against a path whose highest operation-local variable is
    /// `base - 1` would produce.
    #[doc(hidden)]
    pub fn alpha_renamed_from_for_test(&self, base: u64) -> Self {
        let mut renaming = AlphaRenaming {
            next: base,
            assigned: Vec::new(),
        };
        self.alpha_renamed_with_poll(&mut renaming, &mut never_cancelled)
            .expect("the never-cancelled renaming poll returned cancellation")
    }

    /// Whether this path holds any stack variable at all.
    ///
    /// A closed path has nothing to rename, which is the common case and lets
    /// a composition skip both the walk that finds the other side's ceiling
    /// and the rename itself.
    fn holds_a_variable(&self) -> bool {
        self.start.holds_a_variable() || self.end.holds_a_variable()
    }

    fn alpha_renamed_with_poll<P>(
        &self,
        renaming: &mut AlphaRenaming,
        cancelled: &mut P,
    ) -> Option<Self>
    where
        P: FnMut() -> bool,
    {
        let start = self.start.alpha_renamed_with_poll(renaming, cancelled)?;
        let end = self.end.alpha_renamed_with_poll(renaming, cancelled)?;
        Some(Self {
            start,
            end,
            precedence: clone_copy_slice_with_poll(&self.precedence, cancelled)?.into_boxed_slice(),
            witness: clone_copy_slice_with_poll(&self.witness, cancelled)?.into_boxed_slice(),
            completion: clone_completion_with_poll(&self.completion, cancelled)?,
            lexical_choices: self.clone_lexical_choices_with_poll(cancelled)?,
            addressed_lexical_choice: self.addressed_lexical_choice,
            segment_count: self.segment_count,
            owner_continued: self.owner_continued,
            rust_lexically_shadowable: self.rust_lexically_shadowable,
            root_import_activation: self.root_import_activation,
            native_import: self.native_import.clone(),
            rust_route_topology: self.rust_route_topology,
            // Every variable the rename touched came from this one renaming,
            // so its next number is the ceiling of what it produced.
            variable_ceiling: renaming.next,
        })
    }

    pub fn concatenate(&self, next: &Self) -> Result<Self, PathCompositionError> {
        let Some(result) = self.concatenate_with_poll(next, &mut never_cancelled) else {
            unreachable!("the never-cancelled composition poll returned cancellation")
        };
        result
    }

    #[doc(hidden)]
    pub fn concatenate_with_poll<P>(
        &self,
        next: &Self,
        cancelled: &mut P,
    ) -> Option<Result<Self, PathCompositionError>>
    where
        P: FnMut() -> bool,
    {
        if cancelled() {
            return None;
        }
        let (renamed_next, next_ceiling) = if next.holds_a_variable() {
            let mut renaming = AlphaRenaming::after(self);
            let start = next
                .start
                .alpha_renamed_with_poll(&mut renaming, cancelled)?;
            let end = next.end.alpha_renamed_with_poll(&mut renaming, cancelled)?;
            (Some((start, end)), renaming.next)
        } else {
            (None, next.variable_ceiling)
        };
        // Only endpoints contain stack variables. Keep the path evidence
        // borrowed while composing; cloning it during renaming would duplicate
        // the copy into the result below.
        let next_start = renamed_next
            .as_ref()
            .map_or(&next.start, |(start, _)| start);
        let next_end = renamed_next.as_ref().map_or(&next.end, |(_, end)| end);
        let (symbols, scopes) =
            match unify_middle_endpoints_with_poll(&self.end, next_start, cancelled)? {
                Ok(substitutions) => substitutions,
                Err(error) => return Some(Err(error)),
            };

        let start = match self
            .start
            .substituted_with_poll(&symbols, &scopes, cancelled)?
        {
            Ok(start) => start,
            Err(error) => return Some(Err(PathCompositionError::Substitution(error))),
        };
        let end = match next_end.substituted_with_poll(&symbols, &scopes, cancelled)? {
            Ok(end) => end,
            Err(error) => return Some(Err(PathCompositionError::Substitution(error))),
        };

        let mut precedence = Vec::with_capacity(self.precedence.len() + next.precedence.len());
        extend_copy_slice_with_poll(&mut precedence, &self.precedence, cancelled)?;
        extend_copy_slice_with_poll(&mut precedence, &next.precedence, cancelled)?;
        let mut witness = Vec::with_capacity(self.witness.len() + next.witness.len());
        extend_copy_slice_with_poll(&mut witness, &self.witness, cancelled)?;
        extend_copy_slice_with_poll(&mut witness, &next.witness, cancelled)?;
        let completion =
            combine_completion_with_poll(&self.completion, &next.completion, cancelled)?;
        let mut lexical_choices = self.clone_lexical_choices_with_poll(cancelled)?.into_vec();
        let address_offset = lexical_choices.len();
        for record in next.lexical_choices.iter() {
            if cancelled() {
                return None;
            }
            let mut record = record.clone();
            record.segment_position = record
                .segment_position
                .checked_add(self.segment_count)
                .expect("a composed path segment position fits u32");
            lexical_choices.push(record);
        }
        let addressed_lexical_choice = next
            .addressed_lexical_choice
            .map(|index| address_offset + index);

        // Context paths round-trip through query-local SQL without trace
        // annotations. Retain the source import before its root stack is
        // consumed by the bridge; no persisted format change is needed.
        let native_import = self
            .native_import
            .as_ref()
            .or(next.native_import.as_ref())
            .cloned()
            .or_else(|| {
                super::resolution_diagnostics()
                    .native_rejection_projection_active()
                    .then(|| self.native_import_route().map(Box::new))
                    .flatten()
            });

        Some(Ok(Self {
            start,
            end,
            precedence: precedence.into_boxed_slice(),
            witness: witness.into_boxed_slice(),
            completion,
            lexical_choices: lexical_choices.into_boxed_slice(),
            addressed_lexical_choice,
            segment_count: self
                .segment_count
                .checked_add(next.segment_count)
                .expect("a composed path segment count fits u32"),
            owner_continued: self.owner_continued || next.owner_continued,
            rust_lexically_shadowable: self
                .rust_lexically_shadowable
                .zip(next.rust_lexically_shadowable)
                .map(|(left, right)| left || right),
            root_import_activation: None,
            native_import,
            rust_route_topology: next.rust_route_topology.or_else(|| {
                (next.end.node() == self.end.node())
                    .then_some(self.rust_route_topology)
                    .flatten()
            }),
            // Substitution replaces variables with stacks the two sides
            // already held and mints no operation-local number of its own, so
            // the higher of the two inputs' ceilings bounds the result. Taking
            // it rather than walking the result is what keeps a saturation
            // chain linear.
            variable_ceiling: self.variable_ceiling.max(next_ceiling),
        }))
    }
}

type MiddleEndpointUnification = Result<
    (
        StackSubstitution<PartialScopedSymbol>,
        StackSubstitution<BindingNodeId>,
    ),
    PathCompositionError,
>;

fn unify_middle_endpoints_with_poll<P>(
    left: &EndpointSignature,
    right: &EndpointSignature,
    cancelled: &mut P,
) -> Option<MiddleEndpointUnification>
where
    P: FnMut() -> bool,
{
    if left.node != right.node {
        return Some(Err(PathCompositionError::EndpointMismatch {
            left: left.node,
            right: right.node,
        }));
    }
    let mut symbols = StackSubstitution::default();
    let mut scopes = StackSubstitution::default();
    match unify_symbol_stacks_with_poll(
        &mut symbols,
        &mut scopes,
        &left.symbols,
        &right.symbols,
        cancelled,
    )? {
        Ok(()) => {}
        Err(error) => return Some(Err(PathCompositionError::SymbolStack(error))),
    }
    let mut clone_node = |node: &BindingNodeId, cancelled: &mut P| (!cancelled()).then_some(*node);
    match scopes.unify_patterns_with_poll(
        &left.scopes,
        &right.scopes,
        &mut clone_node,
        cancelled,
    )? {
        Ok(()) => Some(Ok((symbols, scopes))),
        Err(error) => Some(Err(PathCompositionError::ScopeStack(error))),
    }
}

#[doc(hidden)]
pub fn completion_values_equal_with_poll<P>(
    left: &ResolutionCompletion,
    right: &ResolutionCompletion,
    cancelled: &mut P,
) -> Option<bool>
where
    P: FnMut() -> bool + ?Sized,
{
    if cancelled() {
        return None;
    }
    match (left, right) {
        (ResolutionCompletion::Complete, ResolutionCompletion::Complete) => Some(true),
        (ResolutionCompletion::Incomplete(left), ResolutionCompletion::Incomplete(right)) => {
            left.equals_with_poll(right, cancelled)
        }
        (ResolutionCompletion::Complete, ResolutionCompletion::Incomplete(_))
        | (ResolutionCompletion::Incomplete(_), ResolutionCompletion::Complete) => Some(false),
    }
}

/// Preserve order while deleting later copies of an identical observation.
/// Canonicalizing before or after appending another trace gives the same
/// result, and an identical precedence comparison cannot change shadowing.
#[doc(hidden)]
pub fn first_occurrences_with_poll<T: Copy + Eq + std::hash::Hash, P>(
    values: &[T],
    cancelled: &mut P,
) -> Option<Box<[T]>>
where
    P: FnMut() -> bool,
{
    let mut seen = set_with_capacity(values.len());
    let mut first = Vec::with_capacity(values.len());
    for &value in values {
        if cancelled() {
            return None;
        }
        if seen.insert(value) {
            first.push(value);
        }
    }
    Some(first.into_boxed_slice())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathCompositionError {
    EndpointMismatch {
        left: BindingNodeId,
        right: BindingNodeId,
    },
    SymbolStack(StackUnificationError),
    ScopeStack(StackUnificationError),
    Substitution(StackUnificationError),
}

impl fmt::Display for PathCompositionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndpointMismatch { left, right } => {
                write!(formatter, "path endpoints differ: {left} != {right}")
            }
            Self::SymbolStack(error) => write!(formatter, "symbol stack: {error}"),
            Self::ScopeStack(error) => write!(formatter, "scope stack: {error}"),
            Self::Substitution(error) => write!(formatter, "path substitution: {error}"),
        }
    }
}

impl std::error::Error for PathCompositionError {}

impl ResolutionCompletion {
    #[doc(hidden)]
    pub fn charge_retained(&self, heap: &mut crate::cache_budget::RetainedHeap) {
        if let Self::Incomplete(reasons) = self {
            reasons.charge_retained(heap);
        }
    }
}

impl PartialPath {
    fn clone_lexical_choices_with_poll<P>(
        &self,
        cancelled: &mut P,
    ) -> Option<Box<[LexicalChoiceRecord]>>
    where
        P: FnMut() -> bool,
    {
        let mut records = Vec::with_capacity(self.lexical_choices.len());
        for record in self.lexical_choices.iter() {
            if cancelled() {
                return None;
            }
            records.push(record.clone());
        }
        Some(records.into_boxed_slice())
    }

    #[doc(hidden)]
    pub fn charge_retained(&self, heap: &mut crate::cache_budget::RetainedHeap) {
        for endpoint in [&self.start, &self.end] {
            heap.slice(&endpoint.symbols.fixed);
            for symbol in &endpoint.symbols.fixed {
                if let Some(scopes) = &symbol.scopes {
                    heap.slice(&scopes.fixed);
                }
            }
            heap.slice(&endpoint.scopes.fixed);
        }
        heap.slice(&self.precedence);
        heap.slice(&self.witness);
        heap.slice(&self.lexical_choices);
        for record in self.lexical_choices.iter() {
            heap.slice(&record.precedence);
        }
        self.completion.charge_retained(heap);
        if let Some(native) = &self.native_import {
            heap.add(std::mem::size_of_val(&**native));
            heap.slice(&native.1);
        }
    }
}

impl UnindexedExternalFrontier {
    #[doc(hidden)]
    pub fn charge_retained(&self, heap: &mut crate::cache_budget::RetainedHeap) {
        heap.arc(&self.provider_path, |_, _| {});
    }
}

/// Exhaustive classification of an unseeded Rust reference whose lexical
/// path search produced zero workspace targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustUnseededReferenceClassification {
    /// Root segment names a workspace crate (via Cargo dependency, `extern crate`,
    /// or crate-root `use` alias).
    WorkspaceCrate { crate_name: String },
    /// Root segment names a module declared by an item macro in the enclosing module.
    MacroDeclaredModule,
    /// Root segment names an external Cargo dependency or Rust sysroot crate
    /// (`std`, `core`, `alloc`, `proc_macro`, `test`).
    ExternDependencyOrSysroot,
    /// Root segment is neither in the workspace nor declared in the placed
    /// crate's dependency inventory. The lexical answer remains incomplete with
    /// `BoundaryStatus::ExternalUnknown`.
    ExternUnknown,
    /// An active semantic-model pack declares a type under this route. The
    /// pack layer owns the answer (model target or its own boundary claim),
    /// so the lexical answer stays untouched; the pack identity is the
    /// positive evidence and is keyed by `active_model_set_hash`.
    PackDeclaredExtern { root: Box<str> },
    /// Root segment names a Cargo dependency that the placed crate's package
    /// declares only for its other target kinds, such as a `[dependencies]`
    /// crate named in `build.rs` or a `[build-dependencies]` crate named in the
    /// library. Under a complete inventory the target cannot name it, so the
    /// lexical miss is decided and stays complete.
    OtherTargetDependency,
    /// Plain unresolved local item / non-crate-root reference.
    LocalItem,
    /// Root-reference / import candidate whose crate context is unreadable,
    /// incomplete, or not positively classified into any of the above categories.
    Unclassified,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for SharedNameId {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn semantic(value: &str) -> SemanticId {
        SemanticId::for_test(value.as_bytes())
    }
    fn node(value: &str) -> BindingNodeId {
        BindingNodeId::for_test(value.as_bytes())
    }

    #[cfg(test)]
    use brokk_bifrost_test_macros::hardwon;

    fn variable(value: &str) -> StackVariableId {
        StackVariableId::for_test(value.as_bytes())
    }

    fn unify_patterns(
        left: &StackPattern<SemanticId>,
        right: &StackPattern<SemanticId>,
    ) -> Result<StackSubstitution<SemanticId>, StackUnificationError> {
        let mut substitution = StackSubstitution::default();
        let mut clone_cell = |cell: &SemanticId, _: &mut _| Some(*cell);
        substitution
            .unify_patterns_with_poll(left, right, &mut clone_cell, &mut || false)
            .expect("live test unification completes")?;
        Ok(substitution)
    }

    fn apply_substitution(
        substitution: &StackSubstitution<SemanticId>,
        pattern: &StackPattern<SemanticId>,
    ) -> Result<StackPattern<SemanticId>, StackUnificationError> {
        let mut clone_cell = |cell: &SemanticId, _: &mut _| Some(*cell);
        substitution
            .apply_with_poll(pattern, &mut clone_cell, &mut || false)
            .expect("live test substitution completes")
    }

    /// A path whose variables are renamed away from `path`'s own, through the
    /// one door a rename has: composing against a path.
    fn alpha_renamed(path: &PartialPath) -> PartialPath {
        let mut renaming = AlphaRenaming::after(path);
        path.alpha_renamed_with_poll(&mut renaming, &mut || false)
            .expect("live test alpha renaming completes")
    }

    fn stack_effect_alpha_key(path: &PartialPath) -> StackEffectAlphaKey {
        path.stack_effect_alpha_key_with_poll(&mut || false)
            .expect("live test alpha-key construction completes")
    }

    #[cfg(test)]
    #[test]
    fn completion_equality_polls_before_the_complete_fast_path() {
        let mut polls = 0;
        let equal = completion_values_equal_with_poll(
            &ResolutionCompletion::Complete,
            &ResolutionCompletion::Complete,
            &mut || {
                polls += 1;
                true
            },
        );

        assert_eq!(equal, None);
        assert_eq!(polls, 1);
    }

    #[cfg(test)]
    #[test]
    #[hardwon(
        "81bb278c4b0f: canonical evidence accumulation lost shared bases or raw evidence normalization"
    )]
    fn canonical_source_accumulator_preserves_shared_bases_and_normalizes_raw_evidence() {
        let first = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(b"first"));
        let second =
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(b"second"));
        let raw = ResolutionCompletion::Incomplete(vec![second, first, second].into());
        let mut raw_accumulator = ResolutionCompletionAccumulator::default();
        raw_accumulator.include(&ResolutionCompletion::Complete);
        assert_eq!(raw_accumulator.finish(), ResolutionCompletion::Complete);
        let mut raw_accumulator = ResolutionCompletionAccumulator::default();
        raw_accumulator.include(&raw);
        assert_eq!(
            raw_accumulator.finish(),
            ResolutionCompletion::incomplete([first, second])
        );

        for count in [8_usize, 4_096] {
            let reasons = (0..count)
                .map(|index| {
                    ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                        index.to_le_bytes(),
                    ))
                })
                .collect::<Vec<_>>();
            let shared = ResolutionCompletion::Incomplete(
                CompletionReasons::from(reasons.clone())
                    .clone_with_poll(&mut || false)
                    .unwrap(),
            );
            for operands in [[&shared, &raw], [&raw, &shared]] {
                let mut accumulator = ResolutionCompletionAccumulator::default();
                for operand in operands {
                    accumulator.include(operand);
                }
                for _ in 0..64 {
                    accumulator.include(&shared);
                }
                let completion = accumulator.finish();
                assert_eq!(
                    completion,
                    ResolutionCompletion::incomplete(
                        reasons.iter().copied().chain([first, second])
                    )
                );
                let ResolutionCompletion::Incomplete(retained) = completion else {
                    panic!("source evidence cannot become complete")
                };
                // Small inventories may be inlined; large shared inventories
                // retain at most the two local reasons as sparse additions.
                let bound = if count <= 32 { count + 3 } else { 3 };
                assert!(retained.clone_work_len() <= bound);
            }
        }
    }

    #[test]
    #[hardwon("#7352: repeated pairwise completion unions rebuilt growing reason sets")]
    fn completion_batch_matches_pairwise_shape_and_polls_cancellation() {
        let a = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(b"a"));
        let b = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(b"b"));
        let raw = ResolutionCompletion::Incomplete(vec![b, a, b].into());
        let shared = ResolutionCompletion::Incomplete(
            CompletionReasons::from(vec![a, b])
                .clone_with_poll(&mut || false)
                .unwrap(),
        );
        let operands = [ResolutionCompletion::Complete, raw, shared];
        for length in 0..=5_u32 {
            for mut permutation in 0..3_usize.pow(length) {
                let batch = (0..length)
                    .map(|_| {
                        let operand = &operands[permutation % 3];
                        permutation /= 3;
                        operand
                    })
                    .collect::<Vec<_>>();
                let expected = batch
                    .iter()
                    .fold(ResolutionCompletion::Complete, |sum, value| {
                        sum.combine(value)
                    });
                let mut polls = 0;
                let actual =
                    ResolutionCompletion::combine_all_with_poll(batch.iter().copied(), &mut || {
                        polls += 1;
                        false
                    })
                    .unwrap();
                // Equality of the reason slices also checks raw duplicate/order shape.
                assert_eq!(actual, expected);
                for stop in 1..=polls {
                    let mut seen = 0;
                    assert!(
                        ResolutionCompletion::combine_all_with_poll(
                            batch.iter().copied(),
                            &mut || {
                                seen += 1;
                                seen == stop
                            }
                        )
                        .is_none()
                    );
                    assert_eq!(seen, stop);
                }
            }
        }
        let completions = (0..4_096_usize)
            .map(|index| {
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                    SemanticId::for_test(index.to_le_bytes()),
                )])
            })
            .collect::<Vec<_>>();
        let mut work = 0;
        let combined = ResolutionCompletion::combine_all_with_poll(&completions, &mut || {
            work += 1;
            false
        })
        .unwrap();
        assert_eq!(
            combined,
            ResolutionCompletion::incomplete(completions.iter().flat_map(|completion| {
                let ResolutionCompletion::Incomplete(reasons) = completion else {
                    unreachable!()
                };
                reasons.iter().copied()
            }))
        );
        assert!(
            work <= 8 * completions.len() + 8,
            "batch union revisited accumulated reasons: {work}"
        );
        let empty = ResolutionCompletion::Complete;
        for batch in [
            vec![&empty],
            vec![&empty, &operands[1]],
            vec![&operands[1], &empty],
        ] {
            let expected = batch
                .iter()
                .fold(ResolutionCompletion::Complete, |sum, value| {
                    sum.combine(value)
                });
            assert_eq!(
                ResolutionCompletion::combine_all_with_poll(batch, &mut || false),
                Some(expected)
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn canonical_source_accumulator_retains_growing_additions_across_shared_operands() {
        let common = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            b"source-accumulation-common",
        ));
        let shared = ResolutionCompletion::Incomplete(
            CompletionReasons::from(vec![common])
                .clone_with_poll(&mut never_cancelled)
                .unwrap(),
        );
        let additions = (0..1_024_usize)
            .map(|index| {
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                    index.to_le_bytes(),
                ))
            })
            .collect::<Vec<_>>();
        let mut accumulator = ResolutionCompletionAccumulator::default();
        accumulator.include(&shared);
        for &reason in &additions {
            accumulator.include(&ResolutionCompletion::incomplete([reason]));
            accumulator.include(&shared);
        }
        let completion = accumulator.finish();
        assert_eq!(
            completion,
            ResolutionCompletion::incomplete(additions.into_iter().chain([common]))
        );
    }

    #[cfg(test)]
    #[test]
    fn fragment_local_keys_have_globally_distinct_mounted_identities() {
        // One catalog position at two mounts is two identities, because a
        // local id is the ordinal and the position. This used to be a
        // property of the digest the two were hashed into; it is arithmetic
        // now, and it is the property the whole layout rests on.
        let first = 1_u32;
        let second = 2_u32;
        assert_ne!(
            BindingNodeId::local(first, 17),
            BindingNodeId::local(second, 17)
        );
        assert_ne!(
            PartialPathId::local(first, 17),
            PartialPathId::local(second, 17)
        );
        assert_ne!(SemanticId::local(first, 17), SemanticId::local(second, 17));
        assert_ne!(
            StackVariableId::local(first, 17),
            StackVariableId::local(second, 17)
        );
        assert_eq!(
            PartialPathId::local(first, 17),
            PartialPathId::local(first, 17)
        );
    }

    #[cfg(test)]
    #[test]
    #[should_panic(
        expected = "partial-path completion cannot contain operation-local cancellation"
    )]
    fn partial_paths_reject_operation_local_cancellation_evidence() {
        let endpoint = EndpointSignature::new(
            node("cancelled-path-endpoint"),
            StackPattern::closed(Vec::new()),
            StackPattern::closed(Vec::new()),
        );

        PartialPath::new(
            endpoint.clone(),
            endpoint,
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
        );
    }

    #[cfg(test)]
    #[test]
    fn unification_binds_the_shorter_open_prefix() {
        let remainder = variable("remainder");
        let left = StackPattern::open(vec![semantic("a")], remainder);
        let right = StackPattern::closed(vec![semantic("a"), semantic("b")]);

        let substitution = unify_patterns(&left, &right).expect("patterns unify");

        assert_eq!(
            substitution.binding(remainder),
            Some(&StackPattern::closed(vec![semantic("b")]))
        );
        assert_eq!(apply_substitution(&substitution, &left).unwrap(), right);
    }

    #[cfg(test)]
    #[test]
    fn unification_rejects_mismatched_and_recursive_patterns() {
        let remainder = variable("remainder");
        assert_eq!(
            unify_patterns(
                &StackPattern::closed(vec![semantic("a")]),
                &StackPattern::closed(vec![semantic("b")]),
            ),
            Err(StackUnificationError::FixedCellMismatch { index: 0 })
        );
        assert_eq!(
            unify_patterns(
                &StackPattern::open(Vec::<SemanticId>::new(), remainder),
                &StackPattern::open(vec![semantic("a")], remainder),
            ),
            Err(StackUnificationError::RecursiveVariableBinding(remainder))
        );
    }

    #[cfg(test)]
    #[test]
    fn alpha_renaming_is_consistent_and_separates_uses() {
        let pattern = StackPattern::open(vec![semantic("a")], variable("tail"));
        // Two renamings, the second starting where a path holding the first's
        // variables would put it.
        let mut first = AlphaRenaming {
            next: 0,
            assigned: Vec::new(),
        };
        let mut second = AlphaRenaming {
            next: 1,
            assigned: Vec::new(),
        };

        let first_use = pattern.alpha_renamed(&mut first);

        assert_eq!(first_use, pattern.alpha_renamed(&mut first));
        assert_ne!(first_use.tail(), pattern.tail());
        assert_ne!(first_use, pattern.alpha_renamed(&mut second));
        assert_eq!(first_use.fixed(), pattern.fixed());
    }

    #[cfg(test)]
    #[test]
    fn concatenation_unifies_middle_stacks_and_preserves_evidence() {
        let tail = variable("tail");
        let scope_tail = variable("scope-tail");
        let seam = node("seam");
        let left = PartialPath::new(
            EndpointSignature::new(
                node("left-start"),
                StackPattern::open(Vec::new(), tail),
                StackPattern::open(Vec::new(), scope_tail),
            ),
            EndpointSignature::new(
                seam,
                StackPattern::open(vec![semantic("name")], tail),
                StackPattern::open(vec![node("scope")], scope_tail),
            ),
            vec![PrecedenceStep {
                semantic: semantic("left"),
                tier: PrecedenceTier::LexicalBinding,
                ordinal: 0,
            }],
            vec![WitnessStep::Node(seam)],
            ResolutionCompletion::Complete,
        );
        let right = PartialPath::new(
            EndpointSignature::new(
                seam,
                StackPattern::closed(vec![semantic("name")]),
                StackPattern::closed(vec![node("scope")]),
            ),
            EndpointSignature::new(
                node("right-end"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            vec![PrecedenceStep {
                semantic: semantic("right"),
                tier: PrecedenceTier::OwnMember,
                ordinal: 0,
            }],
            vec![WitnessStep::Candidate {
                semantic: semantic("target"),
                outcome: CandidateOutcome::Selected,
            }],
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::OpenBoundary {
                semantic: semantic("dependency"),
                status: BoundaryStatus::ExternalDeclaredUnindexed,
                provenance: None,
            }]),
        );

        let joined = left.concatenate(&right).expect("middle signatures compose");
        let mut polls = 0_usize;
        let polled = left
            .concatenate_with_poll(&right, &mut || {
                polls += 1;
                false
            })
            .expect("an uncancelled composition is not cancelled")
            .expect("middle signatures compose through the polled seam");

        assert_eq!(polled, joined);
        assert!(polls > 0);
        assert_eq!(joined.start().symbols(), &StackPattern::closed(Vec::new()));
        assert_eq!(joined.start().scopes(), &StackPattern::closed(Vec::new()));
        assert_eq!(joined.end(), right.end());
        assert_eq!(joined.precedence().len(), 2);
        assert_eq!(joined.witness().len(), 2);
        assert!(matches!(
            joined.completion(),
            ResolutionCompletion::Incomplete(reasons) if reasons.len() == 1
        ));
    }

    #[cfg(test)]
    #[test]
    fn polled_concatenation_preserves_public_noncanonical_completion_semantics() {
        let seam = node("noncanonical-completion-seam");
        let first = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "noncanonical-completion-first",
        ));
        let second = ResolutionIncompleteReason::UnsupportedSemantic(semantic(
            "noncanonical-completion-second",
        ));
        let left_completion =
            ResolutionCompletion::Incomplete(CompletionReasons::from(vec![second, first, second]));
        let right_completion =
            ResolutionCompletion::Incomplete(CompletionReasons::from(vec![first, second, first]));
        let left = PartialPath::new(
            EndpointSignature::new(
                node("noncanonical-completion-start"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                seam,
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            Vec::new(),
            left_completion.clone(),
        );
        let right = PartialPath::new(
            EndpointSignature::new(
                seam,
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                node("noncanonical-completion-end"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            Vec::new(),
            right_completion.clone(),
        );
        let expected = left_completion.combine(&right_completion);

        let public = left
            .concatenate(&right)
            .expect("compatible paths concatenate");
        let polled = left
            .concatenate_with_poll(&right, &mut || false)
            .expect("uncancelled structural work completes")
            .expect("compatible paths concatenate");

        assert_eq!(public.completion(), &expected);
        assert_eq!(polled, public);
        assert_eq!(
            expected,
            ResolutionCompletion::Incomplete(CompletionReasons::from(vec![first, second]))
        );
    }

    #[cfg(test)]
    #[test]
    fn canonicalized_observations_keep_first_occurrence_order() {
        let first = PrecedenceStep {
            tier: PrecedenceTier::LexicalBinding,
            ordinal: 0,
            semantic: semantic("canonical-first-choice"),
        };
        let second = PrecedenceStep {
            tier: PrecedenceTier::ExplicitImport,
            ordinal: 1,
            semantic: semantic("canonical-second-choice"),
        };
        let first_witness = WitnessStep::Node(node("canonical-first-witness"));
        let second_witness = WitnessStep::Node(node("canonical-second-witness"));
        let path = PartialPath::new(
            EndpointSignature::new(
                node("canonical-observations-start"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            EndpointSignature::new(
                node("canonical-observations-end"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            vec![first, second, first],
            vec![first_witness, first_witness, second_witness, first_witness],
            ResolutionCompletion::Complete,
        );

        let canonical = path.canonicalized_observations();

        assert_eq!(canonical.precedence(), &[first, second]);
        assert_eq!(canonical.witness(), &[first_witness, second_witness]);
    }

    #[cfg(test)]
    #[test]
    fn attached_scope_unification_propagates_through_the_whole_path() {
        let captured_tail = variable("captured-tail");
        let seam = node("scoped-seam");
        let captured_scope = node("captured-scope");
        let lexical_scope = node("lexical-scope");
        let left = PartialPath::new(
            EndpointSignature::new_scoped(
                node("left-start"),
                StackPattern::closed(vec![PartialScopedSymbol::scoped(
                    semantic("closure"),
                    StackPattern::open(Vec::new(), captured_tail),
                )]),
                StackPattern::open(Vec::new(), captured_tail),
            ),
            EndpointSignature::new_scoped(
                seam,
                StackPattern::closed(vec![PartialScopedSymbol::scoped(
                    semantic("member"),
                    StackPattern::open(vec![lexical_scope], captured_tail),
                )]),
                StackPattern::open(Vec::new(), captured_tail),
            ),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );
        let right = PartialPath::new(
            EndpointSignature::new_scoped(
                seam,
                StackPattern::closed(vec![PartialScopedSymbol::scoped(
                    semantic("member"),
                    StackPattern::closed(vec![lexical_scope, captured_scope]),
                )]),
                StackPattern::closed(vec![captured_scope]),
            ),
            EndpointSignature::new(
                node("right-end"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            Vec::new(),
            Vec::new(),
            ResolutionCompletion::Complete,
        );

        let joined = left
            .concatenate(&right)
            .expect("attached and top-level scopes share one substitution");

        assert_eq!(
            joined.start().symbols().fixed()[0].scopes(),
            Some(&StackPattern::closed(vec![captured_scope]))
        );
        assert_eq!(
            joined.start().scopes(),
            &StackPattern::closed(vec![captured_scope])
        );
    }

    #[cfg(test)]
    #[test]
    fn scoped_and_unscoped_symbol_cells_do_not_unify() {
        let seam = node("seam");
        let endpoint = |scoped| {
            let symbol = if scoped {
                PartialScopedSymbol::scoped(
                    semantic("name"),
                    StackPattern::closed(vec![node("scope")]),
                )
            } else {
                PartialScopedSymbol::unscoped(semantic("name"))
            };
            EndpointSignature::new_scoped(
                seam,
                StackPattern::closed(vec![symbol]),
                StackPattern::closed(Vec::new()),
            )
        };
        let path = |start, end| {
            PartialPath::new(
                start,
                end,
                Vec::new(),
                Vec::new(),
                ResolutionCompletion::Complete,
            )
        };
        let left = path(
            EndpointSignature::new(
                node("start"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
            endpoint(true),
        );
        let right = path(
            endpoint(false),
            EndpointSignature::new(
                node("end"),
                StackPattern::closed(Vec::new()),
                StackPattern::closed(Vec::new()),
            ),
        );

        assert_eq!(
            left.concatenate(&right),
            Err(PathCompositionError::SymbolStack(
                StackUnificationError::FixedCellMismatch { index: 0 }
            ))
        );
    }

    #[cfg(test)]
    #[test]
    fn stack_effect_key_preserves_nested_scope_variable_aliasing() {
        let make_path = |attached_tail, top_tail| {
            PartialPath::new(
                EndpointSignature::new_scoped(
                    node("start"),
                    StackPattern::closed(vec![PartialScopedSymbol::scoped(
                        semantic("name"),
                        StackPattern::open(vec![node("scope")], attached_tail),
                    )]),
                    StackPattern::open(Vec::new(), top_tail),
                ),
                EndpointSignature::new_scoped(
                    node("end"),
                    StackPattern::open(Vec::new(), variable("symbol-tail")),
                    StackPattern::open(Vec::new(), top_tail),
                ),
                Vec::new(),
                Vec::new(),
                ResolutionCompletion::Complete,
            )
        };
        let aliased = make_path(variable("scope-a"), variable("scope-a"));
        let alpha_equivalent = make_path(variable("scope-b"), variable("scope-b"));
        let split = make_path(variable("scope-c"), variable("scope-d"));

        assert_eq!(
            stack_effect_alpha_key(&aliased),
            stack_effect_alpha_key(&alpha_equivalent)
        );
        assert_ne!(
            stack_effect_alpha_key(&aliased),
            stack_effect_alpha_key(&split)
        );
        assert_eq!(
            stack_effect_alpha_key(&aliased),
            stack_effect_alpha_key(&alpha_renamed(&aliased))
        );
    }

    #[cfg(test)]
    #[test]
    fn typed_frontier_canonicalizes_semantically_distinct_value_alternatives() {
        let first = semantic("first-type");
        let second = semantic("second-type");
        let runtime_first = ResolutionSlotValue::runtime(ResolutionTypeRef::new(first, 0), false);
        let addressable_first =
            ResolutionSlotValue::runtime(ResolutionTypeRef::new(first, 0), true);
        let pointer_second = ResolutionSlotValue::runtime(ResolutionTypeRef::new(second, 2), false);
        let type_object_second =
            ResolutionSlotValue::type_object(ResolutionTypeRef::new(second, 0));
        let state = TypedFrontierState::new(
            semantic("slot"),
            [
                pointer_second,
                addressable_first,
                runtime_first,
                type_object_second,
                runtime_first,
            ],
            ResolutionCompletion::Complete,
        );

        let mut expected = vec![
            runtime_first,
            addressable_first,
            pointer_second,
            type_object_second,
        ];
        expected.sort_unstable();
        assert_eq!(state.possible_values(), expected);
        assert_eq!(type_object_second.addressable(), None);
        assert_eq!(addressable_first.addressable(), Some(true));
        assert_eq!(pointer_second.ty().indirection(), 2);
        assert_eq!(pointer_second.ty().identity(), second);
    }

    #[cfg(test)]
    #[test]
    fn pointer_operand_filters_category_before_checked_adjustment() {
        let ty = semantic("pointer-operand-type");
        let pointer = TypeTransferRule::new(
            semantic("pointer-type-rule"),
            semantic("pointer-output"),
            1,
            TypeTransferValueTransform::TypeObjectOnly,
            ResolutionCompletion::Complete,
        );
        let dereference = TypeTransferRule::new(
            semantic("dereference-rule"),
            semantic("pointer-output"),
            -1,
            TypeTransferValueTransform::AddressableRuntimeOnly,
            ResolutionCompletion::Complete,
        );
        assert_eq!(
            pointer.apply(ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                ty, 0
            ))),
            TypeTransferApplication::Value(ResolutionSlotValue::type_object(
                ResolutionTypeRef::new(ty, 1)
            ))
        );
        assert_eq!(
            dereference.apply(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(ty, 1),
                false
            )),
            TypeTransferApplication::Value(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(ty, 0),
                true
            ))
        );
        // Inapplicable branches must not report underflow/overflow or fabricate values.
        assert_eq!(
            pointer.apply(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(ty, u32::MAX),
                true
            )),
            TypeTransferApplication::NoValue
        );
        assert_eq!(
            dereference.apply(ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                ty, 0
            ))),
            TypeTransferApplication::NoValue
        );
        assert_eq!(
            pointer.apply(ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                ty,
                u32::MAX
            ))),
            TypeTransferApplication::IndirectionOutOfRange
        );
        assert_eq!(
            dereference.apply(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(ty, 0),
                true
            )),
            TypeTransferApplication::IndirectionOutOfRange
        );
    }

    #[test]
    fn slot_value_absent_obligation_preserves_hash_input_bytes() {
        #[derive(Hash)]
        enum PreviousValue {
            TypeObject(ResolutionTypeRef),
            Runtime {
                ty: ResolutionTypeRef,
                addressable: bool,
            },
        }
        #[derive(Default)]
        struct Bytes(Vec<u8>);
        impl std::hash::Hasher for Bytes {
            fn finish(&self) -> u64 {
                unreachable!("compare input bytes directly")
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0.extend_from_slice(bytes);
            }
        }
        let ty = ResolutionTypeRef::new(semantic("hash-owner"), 2);
        for (previous, value) in [
            (
                PreviousValue::TypeObject(ty),
                ResolutionSlotValue::type_object(ty),
            ),
            (
                PreviousValue::Runtime {
                    ty,
                    addressable: false,
                },
                ResolutionSlotValue::runtime(ty, false),
            ),
            (
                PreviousValue::Runtime {
                    ty,
                    addressable: true,
                },
                ResolutionSlotValue::runtime(ty, true),
            ),
        ] {
            let mut expected = Bytes::default();
            previous.hash(&mut expected);
            let mut actual = Bytes::default();
            value.hash(&mut actual);
            assert_eq!(actual.0, expected.0);
            let mut obligated = Bytes::default();
            value
                .with_receiver_subclass_obligation()
                .hash(&mut obligated);
            assert_ne!(obligated.0, expected.0);
        }
    }

    #[cfg(test)]
    #[test]
    fn type_transfer_receiver_subclass_obligation_survives_category_changes_and_join() {
        let slot = semantic("receiver-slot");
        let ty = ResolutionTypeRef::new(semantic("receiver-owner"), 0);
        let mut value = ResolutionSlotValue::type_object(ty).with_receiver_subclass_obligation();
        for transform in [
            TypeTransferValueTransform::ToRuntime { addressable: false },
            TypeTransferValueTransform::Preserve,
            TypeTransferValueTransform::StaticTypeObject,
        ] {
            let rule = TypeTransferRule::new(
                semantic("receiver-transfer"),
                slot,
                0,
                transform,
                ResolutionCompletion::Complete,
            );
            let TypeTransferApplication::Value(next) = rule.apply(value) else {
                panic!("receiver category change must produce a value");
            };
            assert_eq!(
                next.obligation(),
                Some(ResolutionValueObligation::ReceiverSubclass)
            );
            value = next;
        }
        let frontier = TypedFrontierState::new(
            slot,
            [ResolutionSlotValue::type_object(ty), value],
            ResolutionCompletion::Complete,
        )
        .with_completion(ResolutionCompletion::Complete);
        assert_eq!(frontier.possible_values().len(), 2);
        assert_ne!(frontier.completion(), &ResolutionCompletion::Complete);
    }

    #[cfg(test)]
    #[test]
    fn type_transfer_rule_applies_explicit_category_transform_after_checked_delta() {
        let ty = semantic("declared-type");
        let rule = TypeTransferRule::new(
            semantic("declared-type-rule"),
            semantic("declared-value-slot"),
            2,
            TypeTransferValueTransform::ToRuntime { addressable: false },
            ResolutionCompletion::Complete,
        );

        assert_eq!(
            rule.apply(ResolutionSlotValue::type_object(ResolutionTypeRef::new(
                ty, 1
            ))),
            TypeTransferApplication::Value(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(ty, 3),
                false
            ))
        );
        assert_eq!(
            rule.apply(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new(ty, u32::MAX),
                true
            )),
            TypeTransferApplication::IndirectionOutOfRange
        );
    }

    #[cfg(test)]
    #[test]
    fn type_transfer_rule_preserves_and_checks_reference_provenance() {
        let ty = semantic("borrowed-type");
        let borrowed = ResolutionTypeRef::new_with_reference_indirection(ty, 2, 2);
        assert!(borrowed.has_only_reference_indirection());
        assert!(!ResolutionTypeRef::new(ty, 2).has_only_reference_indirection());

        let add_reference = TypeTransferRule::new_with_reference_indirection(
            semantic("add-reference-rule"),
            semantic("add-reference-target"),
            1,
            1,
            TypeTransferValueTransform::Preserve,
            ResolutionCompletion::Complete,
        );
        assert_eq!(add_reference.reference_indirection_delta(), 1);
        assert_eq!(
            add_reference.apply(ResolutionSlotValue::runtime(borrowed, false)),
            TypeTransferApplication::Value(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new_with_reference_indirection(ty, 3, 3),
                false,
            ))
        );

        let discard_nonreference_layer = TypeTransferRule::new_with_reference_indirection(
            semantic("discard-nonreference-rule"),
            semantic("discard-nonreference-target"),
            -1,
            0,
            TypeTransferValueTransform::Preserve,
            ResolutionCompletion::Complete,
        );
        assert_eq!(
            discard_nonreference_layer.apply(ResolutionSlotValue::runtime(borrowed, false)),
            TypeTransferApplication::IndirectionOutOfRange,
        );

        let remove_reference = TypeTransferRule::new_with_reference_indirection(
            semantic("remove-reference-rule"),
            semantic("remove-reference-target"),
            -1,
            -1,
            TypeTransferValueTransform::Preserve,
            ResolutionCompletion::Complete,
        );
        assert_eq!(
            remove_reference.apply(ResolutionSlotValue::runtime(borrowed, false)),
            TypeTransferApplication::Value(ResolutionSlotValue::runtime(
                ResolutionTypeRef::new_with_reference_indirection(ty, 1, 1),
                false,
            ))
        );
    }

    #[test]
    fn unwrap_indirection_counts_only_outermost_verified_layers() {
        let ty = semantic("unwrap-owner");
        let rule = |delta: i64, reference_delta: i64| {
            TypeTransferRule::new_with_reference_indirection(
                semantic("unwrap-rule"),
                semantic("unwrap-target"),
                delta,
                reference_delta,
                TypeTransferValueTransform::Preserve,
                ResolutionCompletion::Complete,
            )
        };
        let runtime = |indirection, reference, unwrap| {
            ResolutionSlotValue::runtime(
                ResolutionTypeRef::new_with_indirections(ty, indirection, reference, unwrap),
                false,
            )
        };
        let unwrap = UnwrapAdjustment::Peel(1);

        // `Option<A>` peels to `A`; `Option<Option<A>>` to `Option<A>`.
        assert_eq!(
            rule(-1, 0).apply_with_unwrap(runtime(1, 0, 1), unwrap),
            TypeTransferApplication::Value(runtime(0, 0, 0))
        );
        assert_eq!(
            rule(-1, 0).apply_with_unwrap(runtime(2, 0, 2), unwrap),
            TypeTransferApplication::Value(runtime(1, 0, 1))
        );
        // `Option<&A>` peels to `&A`.
        assert_eq!(
            rule(-1, 0).apply_with_unwrap(runtime(2, 1, 1), unwrap),
            TypeTransferApplication::Value(runtime(1, 1, 0))
        );
        // A raw pointer, a reference and a `Box<Option<A>>` have no verified
        // layer to peel, and an `Option<*const A>` has one only.
        for unverified in [runtime(1, 0, 0), runtime(1, 1, 0), runtime(2, 0, 0)] {
            assert_eq!(
                rule(-1, 0).apply_with_unwrap(unverified, unwrap),
                TypeTransferApplication::IndirectionOutOfRange
            );
        }
        assert_eq!(
            rule(-1, 0).apply_with_unwrap(runtime(1, 0, 0), UnwrapAdjustment::Peel(0)),
            TypeTransferApplication::Value(runtime(0, 0, 0))
        );
        assert_eq!(
            rule(-1, 0).apply_with_unwrap(runtime(2, 0, 1), unwrap),
            TypeTransferApplication::Value(runtime(1, 0, 0))
        );
        assert_eq!(
            rule(-1, 0).apply(runtime(2, 0, 1)),
            TypeTransferApplication::IndirectionOutOfRange,
            "an ordinary strip cannot reach beneath a verified layer"
        );

        // A pointer-for-reference swap cannot reach beneath a verified layer.
        assert_eq!(
            rule(0, 1).apply(runtime(2, 0, 1)),
            TypeTransferApplication::IndirectionOutOfRange
        );

        // Wrapping hides verified layers; an unchanged layer count keeps them.
        assert_eq!(
            rule(1, 1).apply(runtime(1, 0, 1)),
            TypeTransferApplication::Value(runtime(2, 1, 0))
        );
        assert_eq!(
            rule(0, 0).apply(runtime(1, 0, 1)),
            TypeTransferApplication::Value(runtime(1, 0, 1))
        );
    }

    #[test]
    fn wrapper_payload_adjustment_orders_argument_head_and_rule_layers() {
        let ty = semantic("wrapper-owner");
        let runtime = |indirection, reference, unwrap| {
            ResolutionSlotValue::runtime(
                ResolutionTypeRef::new_with_indirections(ty, indirection, reference, unwrap),
                false,
            )
        };
        // The rule carries the summed deltas: own + argument + head.
        let project = |value, argument: i64, reference: i64, head: i64| {
            TypeTransferRule::new_with_reference_indirection(
                semantic("wrapper-rule"),
                semantic("wrapper-target"),
                argument + head,
                reference,
                TypeTransferValueTransform::Preserve,
                ResolutionCompletion::Complete,
            )
            .apply_with_unwrap(
                value,
                UnwrapAdjustment::WrapperPayload {
                    argument_indirection_delta: argument,
                    head_indirection_delta: head,
                },
            )
        };
        // `Option<A>`, `Option<Option<A>>`, `Option<&A>`, `Option<*const A>`.
        assert_eq!(
            project(runtime(0, 0, 0), 0, 0, 1),
            TypeTransferApplication::Value(runtime(1, 0, 1))
        );
        assert_eq!(
            project(runtime(1, 0, 1), 0, 0, 1),
            TypeTransferApplication::Value(runtime(2, 0, 2))
        );
        assert_eq!(
            project(runtime(0, 0, 0), 1, 1, 1),
            TypeTransferApplication::Value(runtime(2, 1, 1))
        );
        assert_eq!(
            project(runtime(0, 0, 0), 1, 0, 1),
            TypeTransferApplication::Value(runtime(2, 0, 1))
        );
        // `Option<&Option<A>>` hides the inner layer; `Box<Option<A>>` too.
        assert_eq!(
            project(runtime(1, 0, 1), 1, 1, 1),
            TypeTransferApplication::Value(runtime(3, 1, 1))
        );
        assert_eq!(
            project(runtime(1, 0, 1), 0, 0, 0),
            TypeTransferApplication::Value(runtime(1, 0, 0))
        );
    }

    #[test]
    fn type_ref_hash_input_is_unchanged_without_unwrap_indirection() {
        #[derive(Hash)]
        struct PreviousTypeRef(SemanticId, u32, u32);
        #[derive(Default)]
        struct Bytes(Vec<u8>);
        impl std::hash::Hasher for Bytes {
            fn finish(&self) -> u64 {
                unreachable!("compare input bytes directly")
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0.extend_from_slice(bytes);
            }
        }
        let identity = semantic("type-ref-hash-owner");
        let hashed = |value: &dyn Fn(&mut Bytes)| {
            let mut bytes = Bytes::default();
            value(&mut bytes);
            bytes.0
        };
        let previous = hashed(&|bytes| PreviousTypeRef(identity, 3, 2).hash(bytes));
        assert_eq!(
            previous,
            hashed(
                &|bytes| ResolutionTypeRef::new_with_reference_indirection(identity, 3, 2)
                    .hash(bytes)
            )
        );
        let unwrapped = ResolutionTypeRef::new_with_indirections(identity, 3, 2, 1);
        assert_ne!(previous, hashed(&|bytes| unwrapped.hash(bytes)));
        assert_ne!(
            unwrapped,
            ResolutionTypeRef::new_with_reference_indirection(identity, 3, 2)
        );
        let plain = ResolutionTypeRef::new_with_reference_indirection(identity, 3, 2);
        assert!(!format!("{plain:?}").contains("unwrap_indirection"));
        assert!(format!("{unwrapped:?}").contains("unwrap_indirection: 1"));
    }
}
