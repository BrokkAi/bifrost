//! The shared authority for a Python model-declared class's runtime ancestry.
//!
//! One reader answers, for one selected model class symbol, the complete ordered
//! runtime base list and the per-owner member-surface exactness that the
//! qualified-call locator and the typed hierarchy engine both consume. The
//! caller supplies the selected active model set because the authority
//! adjudicates the raw per-provider claims, not a union of them.
//!
//! The order of authority is the schema contract
//! (`docs/src/content/docs/semantic-model-packs.md`, schema 17):
//!
//! 1. An exhaustive curated `runtime_bases` claim is the runtime authority.
//!    Several providers' claims must agree; a conflict, an unresolved base, a
//!    duplicate base or an ambiguous owner stays `Unproven`. A broken claim is
//!    never routed around.
//! 2. Only when no selected provider claims `runtime_bases` do the declared
//!    `extends` hierarchy edges supply the ordered base list. Every declaring
//!    provider's list must agree, and every base must resolve to one class.
//! 3. A declared base list is complete only when the declaring provider
//!    explicitly claims the owner's surface (a per-owner
//!    `callable_surface_complete`, or a Complete pack). An empty list is a root
//!    only with that claim, which materializes Python's implicit
//!    `builtins.object`; an unclaimed list, empty or not, stays `Unproven`
//!    because a producer that could not enumerate every direct base writes the
//!    same shape.
//!
//! A proven rootless class statement materializes Python's implicit
//! `builtins.object` base, so the typed engine and the locator see the same
//! closed MRO. A runtime root claim (`runtime_bases: []`) is terminal instead:
//! it claims `__bases__ == ()`.
//!
//! Nothing here writes, caches across requests, or guesses. Every gap is a
//! named [`PythonModelBasesGap`].

use crate::analyzer::semantic::type_flow::{ClassIdentity, ExternalClassCache};
use crate::analyzer::semantic_model::python_runtime_bases::{
    MAX_PYTHON_HIERARCHY_VISITS, PythonRuntimeClaimBudget, python_rows, runtime_bases,
};
use crate::analyzer::semantic_model::runtime::{
    ActivatedSemanticModelRecord, ActiveSemanticModelShard, ResolvedActiveSemanticModels,
};
use crate::analyzer::semantic_model::{
    Completeness, FamilyOpen, HierarchyFact, HierarchyKind, SemanticModelSymbol,
    SemanticModelSymbolKind, TypeFact, TypeKind, TypeRef,
};
use crate::analyzer::usages::python_class_hierarchy::{PythonAncestryBasis, PythonHierarchyReason};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};

use super::{SemanticModelOverlay, universal_root_name_for_language};

/// Why one Python model class's declared base list is not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PythonModelBasesGap {
    /// No admitted selected declaration supplies the owner.
    NoSelectedOwner,
    /// The selected symbol is not a Python class.
    OwnerNotClass,
    /// The selected owner, one of its claims, or one of its bases is ambiguous.
    AmbiguousOwner,
    /// A selected model-catalog read was open.
    ModelCatalogOpen(FamilyOpen),
    /// Two declaring providers publish different ordered base lists.
    ConflictingBases,
    /// A declared base names no selected class.
    UnresolvedBase,
    /// A declared base names a symbol that is not a class.
    NonClassBase,
    /// A base expression the runtime power cannot answer (union, nullable,
    /// type parameter, rendered compound type).
    UnsupportedBaseExpression,
    /// The same base is declared twice.
    DuplicateBase,
    /// A multi-base class has an edge without a declaration ordinal.
    MissingBaseOrdinal,
    /// Two edges of one class share an ordinal.
    DuplicateBaseOrdinal,
    /// The class declares no bases but nothing proves the empty list.
    MissingRootClaim,
    /// The class declares bases but nothing proves the list is complete.
    MissingBaseInventory,
    /// The bounded ancestry read stopped at its visit limit.
    VisitLimit,
    /// A symbol or record lookup reported cancellation.
    Cancelled,
}

impl PythonModelBasesGap {
    /// Stable label for diagnostics and tests.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NoSelectedOwner => "no_selected_owner",
            Self::OwnerNotClass => "owner_not_class",
            Self::AmbiguousOwner => "ambiguous_owner",
            Self::ModelCatalogOpen(_) => "model_catalog_open",
            Self::ConflictingBases => "conflicting_bases",
            Self::UnresolvedBase => "unresolved_base",
            Self::NonClassBase => "non_class_base",
            Self::UnsupportedBaseExpression => "unsupported_base_expression",
            Self::DuplicateBase => "duplicate_base",
            Self::MissingBaseOrdinal => "missing_base_ordinal",
            Self::DuplicateBaseOrdinal => "duplicate_base_ordinal",
            Self::MissingRootClaim => "missing_root_claim",
            Self::MissingBaseInventory => "missing_base_inventory",
            Self::VisitLimit => "visit_limit",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One model class's complete ordered runtime direct bases, or the named reason
/// the authority cannot state them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PythonModelBasesAnswer {
    /// Complete ordered direct runtime bases. For a proven rootless class
    /// statement this contains the language universal root; for a runtime root
    /// claim it is empty.
    Agreed(Vec<SemanticModelSymbol>),
    Unproven(PythonModelBasesGap),
    Cancelled,
}

impl PythonModelBasesAnswer {
    pub fn agreed_ids(&self) -> Option<Vec<&str>> {
        match self {
            Self::Agreed(bases) => Some(bases.iter().map(|base| base.id.as_str()).collect()),
            Self::Unproven(_) | Self::Cancelled => None,
        }
    }
}

/// Whether the chosen representative's callable inventory is exact:
///
/// - an explicit per-owner `callable_surface_complete` claim, or
/// - the providing pack's own `Complete` completeness claim.
///
/// The schema claim covers every directly declared externally visible callable
/// and direct hierarchy edge; it deliberately excludes fields, instance
/// attributes, effects and overload applicability
/// (`brokk-bifrost-semantic-api/src/analyzer/semantic_model/model.rs:119`).
/// Pack-level `Partial` never stands in by inference, and a `Fenced` pack
/// without the per-owner claim stays open. The chosen representative's provider
/// decides: never take the union of claims across providers.
pub fn python_callable_surface_exact(class: &SemanticModelSymbol) -> bool {
    callable_surface_exact(class.callable_surface_complete, class.source_completeness)
}

fn callable_surface_exact(callable_surface_complete: bool, pack: Completeness) -> bool {
    callable_surface_complete || pack == Completeness::Complete
}

fn record_callable_surface_exact(record: &TypeFact, shard: &ActiveSemanticModelShard) -> bool {
    callable_surface_exact(
        record.callable_surface_complete,
        shard.manifest.completeness,
    )
}

/// Whether the chosen representative's whole member surface is exact, for
/// absence and shadowing. Python attributes shadow methods (an instance-dict
/// entry beats a function, a non-data descriptor), so a callable-only claim is
/// not enough: the non-callable attribute inventory must be complete too.
///
/// No Python per-owner claim covers fields or instance attributes;
/// `callable_surface_complete` explicitly excludes them, `jvm_inventory` is
/// JVM-only, and `runtime_bases` attests only bases. The providing pack's
/// `Complete` completeness is the only claim that covers the record inventory
/// it was produced from; a Partial pack leaves every class's attribute
/// surface open.
pub fn python_member_surface_exact(class: &SemanticModelSymbol) -> bool {
    class.source_completeness == Completeness::Complete
}

/// The complete ordered runtime direct bases of one selected Python model
/// class, adjudicating the curated runtime claim first and the declared
/// hierarchy second.
///
/// `active` is the operation's own selected active set: the reader must see
/// every declaring provider, including the ones whose declaration contributes
/// nothing to the composed symbol.
pub fn python_model_direct_bases(
    overlay: &SemanticModelOverlay,
    active: &ResolvedActiveSemanticModels,
    class: &SemanticModelSymbol,
    cancellation: &CancellationToken,
) -> PythonModelBasesAnswer {
    let mut budget = PythonModelBasesBudget::new(cancellation);
    python_model_direct_bases_with_budget(overlay, active, class, &mut budget)
}

/// [`python_model_direct_bases`] sharing one evidence budget across several
/// class reads. A whole-MRO walk must pass the same budget so the ancestry
/// visit limit covers every model posting, admission scan and base resolution,
/// not one class's worth.
pub fn python_model_direct_bases_with_budget(
    overlay: &SemanticModelOverlay,
    active: &ResolvedActiveSemanticModels,
    class: &SemanticModelSymbol,
    budget: &mut PythonModelBasesBudget<'_>,
) -> PythonModelBasesAnswer {
    let cancellation = budget.cancellation;
    if class.language != "python" || class.kind != SemanticModelSymbolKind::Class {
        return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::OwnerNotClass);
    }
    if class.composed_identity().ambiguous {
        return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::AmbiguousOwner);
    }
    if cancellation.is_cancelled() {
        return PythonModelBasesAnswer::Cancelled;
    }

    // 1. The exhaustive curated runtime claim is the runtime authority.
    let identity = ClassIdentity::External {
        qualified_name: class.qualified_name.as_str().into(),
        symbol_id: class.id.as_str().into(),
    };
    // Claim deduplication indexes the evidence of one direct-base read: the
    // basis below is created for this read only. The visit counter stays in
    // the shared budget so a whole MRO walk still has one bound.
    budget.retained.clear();
    let mut basis = PythonAncestryBasis::default();
    let mut cache = ExternalClassCache::default();
    match runtime_bases(
        active,
        Some(overlay),
        &identity,
        &mut basis,
        &mut cache,
        budget,
    ) {
        Ok(bases) => {
            let mut resolved = Vec::with_capacity(bases.len());
            for base in bases {
                match resolve_claimed_base(overlay, &base) {
                    Ok(symbol) => resolved.push(symbol),
                    Err(gap) => return answer_from_gap(gap),
                }
            }
            return PythonModelBasesAnswer::Agreed(resolved);
        }
        Err(PythonHierarchyReason::MissingRuntimeBases) => {
            // No selected provider claims runtime bases: the declared
            // hierarchy is the only authority left.
        }
        Err(reason) => return answer_from_runtime_reason(reason),
    }

    hierarchy_declared_bases(overlay, active, class, budget)
}

/// The second authority: every declaring provider's ordered `extends` edges.
fn hierarchy_declared_bases(
    overlay: &SemanticModelOverlay,
    active: &ResolvedActiveSemanticModels,
    class: &SemanticModelSymbol,
    budget: &mut PythonModelBasesBudget<'_>,
) -> PythonModelBasesAnswer {
    let Some(root_name) = universal_root_name_for_language("python") else {
        return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::NoSelectedOwner);
    };
    if class.qualified_name == root_name {
        // The language universal root is terminal by rule; its own declaration
        // cannot add a runtime base.
        return PythonModelBasesAnswer::Agreed(Vec::new());
    }

    let records = match python_rows(active.all_type_records_with_id(&class.id)) {
        Ok(records) => records,
        Err(reason) => return answer_from_runtime_reason(reason),
    };
    let mut group = None;
    let mut seen_providers = HashSet::default();
    let mut agreed: Option<Vec<SemanticModelSymbol>> = None;
    for activated in records {
        if let Err(reason) = budget.charge(1, 1) {
            return answer_from_runtime_reason(reason);
        }
        if activated.shard.manifest.language != "python" {
            continue;
        }
        if activated.record.id != class.id {
            // A provider posting answered a different record: the selected
            // owner cannot be stated from this provider.
            return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::AmbiguousOwner);
        }
        let admitted =
            match crate::analyzer::semantic_model::python_runtime_bases::type_declaration_admitted(
                active,
                &activated,
                Some(overlay),
                &mut group,
                budget,
            ) {
                Ok(admitted) => admitted,
                Err(reason) => return answer_from_runtime_reason(reason),
            };
        if !admitted {
            return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::AmbiguousOwner);
        }
        if activated.record.type_kind != TypeKind::Class {
            return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::OwnerNotClass);
        }
        let provider = provider_key(&activated);
        if !seen_providers.insert(provider) {
            // One provider, one declaration per record identity.
            return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::AmbiguousOwner);
        }

        let bases = match declared_bases_of_record(overlay, &activated, budget) {
            Ok(bases) => bases,
            Err(DeclaredBasesError::Cancelled) => return PythonModelBasesAnswer::Cancelled,
            Err(DeclaredBasesError::Unproven(gap)) => return answer_from_gap(gap),
        };
        match &agreed {
            None => agreed = Some(bases),
            Some(previous)
                if previous.len() == bases.len()
                    && previous
                        .iter()
                        .zip(&bases)
                        .all(|(left, right)| left.id == right.id) => {}
            Some(_) => {
                return PythonModelBasesAnswer::Unproven(PythonModelBasesGap::ConflictingBases);
            }
        }
    }
    match agreed {
        Some(bases) => PythonModelBasesAnswer::Agreed(bases),
        None => PythonModelBasesAnswer::Unproven(PythonModelBasesGap::NoSelectedOwner),
    }
}

fn declared_bases_of_record(
    overlay: &SemanticModelOverlay,
    activated: &ActivatedSemanticModelRecord<TypeFact>,
    budget: &mut PythonModelBasesBudget<'_>,
) -> Result<Vec<SemanticModelSymbol>, DeclaredBasesError> {
    let edges = activated
        .record
        .hierarchy
        .iter()
        .filter(|edge| edge.hierarchy_kind == HierarchyKind::Extends)
        .collect::<Vec<&HierarchyFact>>();
    // A wide declaration charges every edge and every base resolution against
    // the same bounded ancestry budget as the runtime claims; cancellation is
    // polled by each charge.
    budget.charge(edges.len(), edges.len().saturating_add(1))?;
    // The schema's per-owner claim covers every direct hierarchy edge. A list
    // without that claim can omit a base, so neither an empty nor a nonempty
    // list can be published as a complete runtime MRO.
    if !record_callable_surface_exact(&activated.record, activated.shard.as_ref()) {
        return Err(if edges.is_empty() {
            PythonModelBasesGap::MissingRootClaim
        } else {
            PythonModelBasesGap::MissingBaseInventory
        }
        .into());
    }
    let ordered = ordered_edges(&edges)?;

    let mut seen = HashSet::default();
    let mut bases = Vec::with_capacity(ordered.len());
    for (_, edge) in ordered {
        budget.charge(1, 1)?;
        let base = resolve_declared_base(overlay, &edge.target)?;
        if !seen.insert(base.id.clone()) {
            return Err(PythonModelBasesGap::DuplicateBase.into());
        }
        bases.push(base);
    }
    if bases.is_empty() {
        // The claim above proves the empty list is a declared root; the root's
        // own resolution failure keeps its real reason: an ambiguous, open or
        // non-class universal root is not the same as an unclaimed base list.
        bases.push(resolve_universal_root(overlay)?);
    }
    Ok(bases)
}

type OrderedEdge<'a> = (u32, &'a HierarchyFact);

fn ordered_edges<'a>(
    edges: &[&'a HierarchyFact],
) -> Result<Vec<OrderedEdge<'a>>, PythonModelBasesGap> {
    if edges.is_empty() {
        return Ok(Vec::new());
    }
    let mut ordered = if edges.len() == 1 {
        // One base needs no ordinal to be in order.
        vec![(edges[0].declaration_ordinal.unwrap_or(0), edges[0])]
    } else {
        let mut ordered = Vec::with_capacity(edges.len());
        for edge in edges.iter() {
            let Some(ordinal) = edge.declaration_ordinal else {
                return Err(PythonModelBasesGap::MissingBaseOrdinal);
            };
            ordered.push((ordinal, *edge));
        }
        ordered
    };
    ordered.sort_by_key(|(ordinal, _)| *ordinal);
    if ordered.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(PythonModelBasesGap::DuplicateBaseOrdinal);
    }
    Ok(ordered)
}

fn provider_key(activated: &ActivatedSemanticModelRecord<TypeFact>) -> (String, String, String) {
    (
        activated.shard.manifest.pack_id.clone(),
        activated.shard.manifest.version.clone(),
        activated.shard.manifest.semantic_sha256.clone(),
    )
}

fn resolve_claimed_base(
    overlay: &SemanticModelOverlay,
    base: &ClassIdentity,
) -> Result<SemanticModelSymbol, PythonModelBasesGap> {
    let ClassIdentity::External { symbol_id, .. } = base else {
        // Runtime claims are external class identities by construction; a
        // workspace base is not a model class the typed engine can walk.
        return Err(PythonModelBasesGap::UnresolvedBase);
    };
    resolve_type_id(overlay, symbol_id)
}

fn resolve_declared_base(
    overlay: &SemanticModelOverlay,
    target: &TypeRef,
) -> Result<SemanticModelSymbol, PythonModelBasesGap> {
    match target {
        // A parameterized base can evaluate to another object through
        // `__mro_entries__`, so its runtime base is not the named declaration.
        // Without an explicit runtime_bases claim it stays unproven, the same
        // rule the runtime-claim reader applies.
        TypeRef::Declared {
            id,
            arguments,
            nullable: false,
        } if arguments.is_empty() => resolve_type_id(overlay, id),
        // A spelling, bare or dotted, proves no binding: the producer can keep
        // a conditional or conflicting import's source spelling, and it
        // module-prefixes an unresolved bare name, so a matching model class
        // may be an unrelated declaration. Only a Declared identity resolves
        // a base. The language universal root is not a spelling: the producer
        // emits it as the implicit `builtins.object` marker for every class.
        //
        // Residual (#16730): the marker and an authored `builtins.object`
        // base are the same Named fact today, so this exception also accepts
        // the latter. #16730 makes the producer emit the implicit root
        // distinguishably (or omit it); this branch then accepts only that
        // form and every other Named spelling stays UnresolvedBase.
        TypeRef::Named {
            name,
            arguments,
            nullable: false,
        } if arguments.is_empty() => {
            if Some(name.as_str()) == universal_root_name_for_language("python") {
                resolve_universal_root(overlay)
            } else {
                Err(PythonModelBasesGap::UnresolvedBase)
            }
        }
        _ => Err(PythonModelBasesGap::UnsupportedBaseExpression),
    }
}

fn resolve_type_id(
    overlay: &SemanticModelOverlay,
    id: &str,
) -> Result<SemanticModelSymbol, PythonModelBasesGap> {
    let matched = overlay.symbols_with_id_in_family(id, "python");
    if let super::SemanticModelOverlayDisposition::Open(open) = matched.disposition {
        return Err(symbol_open_gap(open));
    }
    select_class(matched.records.into_iter(), Some(id), None)
}

fn resolve_type_name(
    overlay: &SemanticModelOverlay,
    name: &str,
) -> Result<SemanticModelSymbol, PythonModelBasesGap> {
    // A bare spelling proves no binding: the declaring module may have
    // imported or rebound the name, so the global model name and alias index
    // is not evidence. Only an explicit Declared identity (or the binding
    // facts tracked by #16698) can resolve it.
    if !name.contains('.') {
        return Err(PythonModelBasesGap::UnresolvedBase);
    }
    // A dotted spelling is a fully qualified name in the model namespace. The
    // shared Python name rule treats a class and a module-level function under
    // one name as one binding only when the function is proven to model that
    // class's construction; every other conflict stays ambiguous and is not
    // reduced to the class record.
    let matched = overlay.python_symbols_named(name);
    match matched.disposition {
        super::SemanticModelOverlayDisposition::Open(open) => Err(symbol_open_gap(open)),
        super::SemanticModelOverlayDisposition::Conflict => {
            Err(PythonModelBasesGap::AmbiguousOwner)
        }
        super::SemanticModelOverlayDisposition::Empty => Err(PythonModelBasesGap::UnresolvedBase),
        super::SemanticModelOverlayDisposition::Unique => {
            select_class(matched.records.into_iter(), None, Some(name))
        }
    }
}

/// A row-backed symbol lookup can report cancellation, which must keep its own
/// outcome instead of degrading into a catalog gap.
fn symbol_open_gap(open: FamilyOpen) -> PythonModelBasesGap {
    if open.is_cancellation() {
        PythonModelBasesGap::Cancelled
    } else {
        PythonModelBasesGap::ModelCatalogOpen(open)
    }
}

fn resolve_universal_root(
    overlay: &SemanticModelOverlay,
) -> Result<SemanticModelSymbol, PythonModelBasesGap> {
    let Some(name) = universal_root_name_for_language("python") else {
        return Err(PythonModelBasesGap::UnresolvedBase);
    };
    resolve_type_name(overlay, name)
}

/// One class per declared identity. Same-id records from several providers
/// agree by construction; distinct ids are ambiguous, never a guess.
/// The shared owner/base class-selection rule. The policy locator and the
/// model ancestry reader must both use this rule: an exact qualified name or
/// declared alias, Python class kind, any ambiguous candidate as
/// `AmbiguousOwner`, id dedupe, and `UnresolvedBase`/`NonClassBase` when no
/// class matches.
#[doc(hidden)]
pub fn select_class(
    records: impl Iterator<Item = std::sync::Arc<SemanticModelSymbol>>,
    expected_id: Option<&str>,
    expected_name: Option<&str>,
) -> Result<SemanticModelSymbol, PythonModelBasesGap> {
    let mut seen: HashMap<String, SemanticModelSymbol> = HashMap::default();
    let mut non_class = false;
    for record in records {
        if record.language != "python" {
            continue;
        }
        if let Some(id) = expected_id
            && record.id != id
        {
            continue;
        }
        if let Some(name) = expected_name
            && record.qualified_name != name
            && !record.aliases.iter().any(|alias| alias == name)
        {
            continue;
        }
        if record.kind != SemanticModelSymbolKind::Class {
            non_class = true;
            continue;
        }
        if record.composed_identity().ambiguous {
            return Err(PythonModelBasesGap::AmbiguousOwner);
        }
        // Several providers can contribute one composed id; they agree by
        // construction. Distinct ids are distinct classes.
        seen.entry(record.id.clone())
            .or_insert_with(|| (*record).clone());
    }
    match seen.into_values().collect::<Vec<_>>().as_slice() {
        [one] => Ok(one.clone()),
        [] if non_class => Err(PythonModelBasesGap::NonClassBase),
        [] => Err(PythonModelBasesGap::UnresolvedBase),
        _ => Err(PythonModelBasesGap::AmbiguousOwner),
    }
}

fn answer_from_gap(gap: PythonModelBasesGap) -> PythonModelBasesAnswer {
    match gap {
        PythonModelBasesGap::Cancelled => PythonModelBasesAnswer::Cancelled,
        gap => PythonModelBasesAnswer::Unproven(gap),
    }
}

fn answer_from_runtime_reason(reason: PythonHierarchyReason) -> PythonModelBasesAnswer {
    match reason {
        PythonHierarchyReason::Cancelled => PythonModelBasesAnswer::Cancelled,
        reason => PythonModelBasesAnswer::Unproven(gap_from_runtime_reason(reason)),
    }
}

fn gap_from_runtime_reason(reason: PythonHierarchyReason) -> PythonModelBasesGap {
    use PythonHierarchyReason as Reason;
    match reason {
        Reason::NotClass | Reason::AmbiguousRuntimeBase | Reason::AmbiguousOwner => {
            PythonModelBasesGap::AmbiguousOwner
        }
        Reason::UnresolvedBase
        | Reason::ExternalBase
        | Reason::NotEffectiveMember
        | Reason::StaleOwner => PythonModelBasesGap::UnresolvedBase,
        Reason::NonClassBase => PythonModelBasesGap::NonClassBase,
        Reason::ModelCatalogOpen(open) => PythonModelBasesGap::ModelCatalogOpen(open),
        Reason::MissingRuntimeBases => PythonModelBasesGap::NoSelectedOwner,
        Reason::ConflictingRuntimeBases => PythonModelBasesGap::ConflictingBases,
        Reason::UnsupportedBaseExpression
        | Reason::ImplicitGenericUndecidedSourceBase
        | Reason::ImplicitGenericUndecidedFactory => PythonModelBasesGap::UnsupportedBaseExpression,
        Reason::DuplicateBase => PythonModelBasesGap::DuplicateBase,
        Reason::CyclicBases | Reason::InconsistentLinearization | Reason::UnknownMemberSurface => {
            PythonModelBasesGap::AmbiguousOwner
        }
        Reason::VisitLimit => PythonModelBasesGap::VisitLimit,
        // Callers turn Cancelled into `PythonModelBasesAnswer::Cancelled`
        // before mapping; this arm keeps the mapping total.
        Reason::Cancelled => PythonModelBasesGap::VisitLimit,
    }
}

/// Internal failure of one provider's declared-base read. Cancellation is not a
/// gap: it ends the whole answer as `Cancelled`.
enum DeclaredBasesError {
    Unproven(PythonModelBasesGap),
    Cancelled,
}

impl From<PythonModelBasesGap> for DeclaredBasesError {
    fn from(gap: PythonModelBasesGap) -> Self {
        match gap {
            PythonModelBasesGap::Cancelled => Self::Cancelled,
            gap => Self::Unproven(gap),
        }
    }
}

impl From<PythonHierarchyReason> for DeclaredBasesError {
    fn from(reason: PythonHierarchyReason) -> Self {
        match reason {
            PythonHierarchyReason::Cancelled => Self::Cancelled,
            reason => Self::Unproven(gap_from_runtime_reason(reason)),
        }
    }
}

/// The bounded evidence budget of one Python model ancestry read. The same
/// budget spans every class of one whole-MRO walk.
#[doc(hidden)]
pub struct PythonModelBasesBudget<'a> {
    cancellation: &'a CancellationToken,
    visits: usize,
    retained: HashMap<(*const ActiveSemanticModelShard, *const TypeFact), usize>,
}

impl<'a> PythonModelBasesBudget<'a> {
    pub fn new(cancellation: &'a CancellationToken) -> Self {
        Self {
            cancellation,
            visits: 0,
            retained: HashMap::default(),
        }
    }
}

impl PythonRuntimeClaimBudget for PythonModelBasesBudget<'_> {
    fn cancellation(&self) -> Option<&crate::CancellationToken> {
        Some(self.cancellation)
    }
    fn charge(&mut self, visits: usize, work: usize) -> Result<(), PythonHierarchyReason> {
        if self.cancellation.is_cancelled() {
            return Err(PythonHierarchyReason::Cancelled);
        }
        self.visits = self.visits.saturating_add(visits.max(work));
        if self.visits > MAX_PYTHON_HIERARCHY_VISITS {
            return Err(PythonHierarchyReason::VisitLimit);
        }
        Ok(())
    }

    fn claim_index(
        &self,
        key: (*const ActiveSemanticModelShard, *const TypeFact),
    ) -> Option<usize> {
        self.retained.get(&key).copied()
    }

    fn mark_claim(
        &mut self,
        key: (*const ActiveSemanticModelShard, *const TypeFact),
        index: usize,
    ) {
        self.retained.insert(key, index);
    }
}

#[cfg(any(test, feature = "test-support"))]
/// Test-only construction of a minimal Python declaration pack and the selected
/// active set + composed overlay a model ancestry test needs.
pub mod test_support {
    use super::*;
    use crate::Language;
    use crate::TestProject;
    use crate::analyzer::semantic_model::catalog::validate_pack;
    use crate::analyzer::semantic_model::runtime::resolved_active_models_fixture;
    use crate::analyzer::semantic_model::{
        CompilerOptions, DecodeLimits, SourceFormat, compile_source,
    };
    use crate::analyzer::workspace::EmptyAnalyzer;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tempfile::TempDir;

    pub fn python_declared_ref(id: &str) -> Value {
        json!({"kind": "declared", "id": id, "arguments": [], "nullable": false})
    }

    pub fn python_extends(target: Value, ordinal: Option<u32>) -> Value {
        let mut edge = json!({"hierarchy_kind": "extends", "target": target});
        if let Some(ordinal) = ordinal {
            edge["declaration_ordinal"] = json!(ordinal);
        }
        edge
    }

    pub fn python_class(
        name: &str,
        id: &str,
        hierarchy: Value,
        callable_surface_complete: bool,
    ) -> Value {
        let mut ty = json!({
            "id": id,
            "name": name,
            "type_kind": "class",
            "visibility": "public",
            "hierarchy": hierarchy,
            "aliases": [],
            "locator": {"kind": "artifact", "path": "test.pyi", "symbol": name}
        });
        if callable_surface_complete {
            ty["callable_surface_complete"] = json!(true);
        }
        ty
    }

    pub fn python_module(name: &str, id: &str) -> Value {
        json!({
            "id": id,
            "name": name,
            "type_kind": "module",
            "visibility": "public",
            "hierarchy": [],
            "aliases": [],
            "locator": {"kind": "artifact", "path": "test.pyi", "symbol": name}
        })
    }

    pub fn python_function_member(
        owner: &Value,
        name: &str,
        exact_return_classes: Option<Value>,
    ) -> Value {
        let owner_id = owner["id"].as_str().expect("owner type has an id");
        let owner_name = owner["name"].as_str().expect("owner type has a name");
        let mut member = json!({
            "id": format!("member.{}.{}", owner_name.to_lowercase(), name.to_lowercase()),
            "owner": owner_id,
            "name": name,
            "member_kind": "function",
            "visibility": "public",
            "aliases": [],
            "locator": {"kind": "artifact", "path": "test.pyi", "symbol": format!("{owner_name}.{name}")}
        });
        if let Some(returns) = exact_return_classes {
            member["exact_return_classes"] = json!([returns.clone()]);
            // exact_return_classes is a claim over a callable signature.
            member["signature"] = json!({"parameters": [], "returns": returns});
        }
        member
    }

    pub fn python_declaration_pack(
        pack_id: &str,
        completeness: &str,
        types: Vec<Value>,
        runtime_bases: Option<Value>,
    ) -> Value {
        python_declaration_pack_with_members(
            pack_id,
            completeness,
            types,
            Vec::new(),
            runtime_bases,
        )
    }

    pub fn python_declaration_pack_with_members(
        pack_id: &str,
        completeness: &str,
        types: Vec<Value>,
        members: Vec<Value>,
        runtime_bases: Option<Value>,
    ) -> Value {
        let mut types = types;
        if let Some(bases) = runtime_bases {
            types[0]["runtime_bases"] = bases;
        }
        json!({
            "schema_version": 17,
            "pack_id": pack_id,
            "version": "1.0.0",
            "producer": {"name": "test", "version": "1.0.0"},
            "language": "python",
            "ecosystem": "pypi",
            "compatibility": {"toolchains": [{"name": "cpython", "requirement": ">=3.13.0, <3.14.0"}]},
            "provenance": {"source": "test-only model hierarchy fixture", "revision": "1"},
            "license": "PSF-2.0",
            "completeness": completeness,
            "safety": {"generated_code_only": false, "review_required": false},
            "shards": [{
                "id": "declarations.main",
                "activation": [{
                    "toolchain": {"name": "cpython", "version": ">=3.13.0, <3.14.0"},
                    "targets": []
                }],
                "payload": {
                    "kind": "declaration_facts",
                    "types": types,
                    "members": members,
                    "relations": []
                }
            }]
        })
    }

    pub fn python_model_hierarchy_fixture(
        packs: Vec<Value>,
    ) -> (
        Arc<ResolvedActiveSemanticModels>,
        SemanticModelOverlay,
        TempDir,
    ) {
        let mut shards = Vec::new();
        for (index, source) in packs.iter().enumerate() {
            let compiled = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(source).expect("fixture pack serializes"),
                &CompilerOptions::default(),
            )
            .expect("fixture pack compiles");
            let validated =
                validate_pack(&compiled, &DecodeLimits::default()).expect("fixture pack validates");
            shards.extend(super::super::catalog_row_parity::fixture_shards(
                &compiled,
                validated.shards,
                &format!("python-model-hierarchy-{index}"),
            ));
        }
        let active = Arc::new(resolved_active_models_fixture(
            "python-model-hierarchy",
            shards.into_iter().map(Arc::new).collect(),
        ));
        let (overlay, directory) = overlay_for_active(&active);
        (active, overlay, directory)
    }

    /// Build the composed overlay one given selected active set would serve.
    pub fn overlay_for_active(
        active: &Arc<ResolvedActiveSemanticModels>,
    ) -> (SemanticModelOverlay, TempDir) {
        let directory = TempDir::new().expect("fixture directory");
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            Language::Python,
        )));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &CancellationToken::new(),
            u64::MAX,
            &RetentionBudget::for_tests(),
        )
        .expect("fixture overlay builds");
        (overlay, directory)
    }
}

#[cfg(test)]
mod tests {
    use super::super::SemanticModelOverlayDisposition;
    use super::*;
    use serde_json::{Value, json};
    use std::sync::Arc;
    use tempfile::TempDir;

    const A: &str = "type.a";
    const B: &str = "type.b";
    const C: &str = "type.c";
    const OBJECT: &str = "type.object";

    fn declared(id: &str) -> Value {
        super::test_support::python_declared_ref(id)
    }

    fn extends(target: Value, ordinal: Option<u32>) -> Value {
        super::test_support::python_extends(target, ordinal)
    }

    fn class(name: &str, id: &str, hierarchy: Value) -> Value {
        class_with_claim(name, id, hierarchy, false)
    }

    fn class_with_claim(
        name: &str,
        id: &str,
        hierarchy: Value,
        callable_surface_complete: bool,
    ) -> Value {
        super::test_support::python_class(name, id, hierarchy, callable_surface_complete)
    }

    fn pack(
        pack_id: &str,
        completeness: &str,
        types: Vec<Value>,
        runtime_bases: Option<Value>,
    ) -> Value {
        super::test_support::python_declaration_pack(pack_id, completeness, types, runtime_bases)
    }

    fn object_type() -> Value {
        class("builtins.object", OBJECT, json!([]))
    }

    fn fixture(
        packs: Vec<Value>,
    ) -> (
        Arc<ResolvedActiveSemanticModels>,
        SemanticModelOverlay,
        TempDir,
    ) {
        super::test_support::python_model_hierarchy_fixture(packs)
    }

    fn symbol(overlay: &SemanticModelOverlay, id: &str) -> SemanticModelSymbol {
        let matched = overlay.symbols_with_id_in_family(id, "python");
        assert!(
            matches!(matched.disposition, SemanticModelOverlayDisposition::Unique),
            "{id}: {matched:?}"
        );
        matched.records[0].as_ref().clone()
    }

    fn bases(
        overlay: &SemanticModelOverlay,
        active: &ResolvedActiveSemanticModels,
        id: &str,
    ) -> Vec<String> {
        match python_model_direct_bases(
            overlay,
            active,
            &symbol(overlay, id),
            &CancellationToken::new(),
        ) {
            PythonModelBasesAnswer::Agreed(bases) => {
                bases.iter().map(|base| base.id.clone()).collect()
            }
            other => panic!("{id}: {other:?}"),
        }
    }

    fn gap(
        overlay: &SemanticModelOverlay,
        active: &ResolvedActiveSemanticModels,
        id: &str,
    ) -> PythonModelBasesGap {
        match python_model_direct_bases(
            overlay,
            active,
            &symbol(overlay, id),
            &CancellationToken::new(),
        ) {
            PythonModelBasesAnswer::Unproven(gap) => gap,
            other => panic!("{id}: {other:?}"),
        }
    }

    #[test]
    fn hierarchy_extends_supplies_ordered_bases_and_materializes_the_root() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.hierarchy",
            "partial",
            vec![
                class_with_claim("pkg.A", A, json!([extends(declared(B), Some(0))]), true),
                class_with_claim(
                    "pkg.B",
                    B,
                    json!([extends(declared(OBJECT), Some(0))]),
                    true,
                ),
                object_type(),
            ],
            None,
        )]);
        assert_eq!(bases(&overlay, &active, A), vec![B.to_owned()]);
        assert_eq!(bases(&overlay, &active, B), vec![OBJECT.to_owned()]);
        assert_eq!(bases(&overlay, &active, OBJECT), Vec::<String>::new());
    }

    #[test]
    fn runtime_claim_wins_over_the_declared_hierarchy() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.runtime-wins",
            "partial",
            vec![
                class_with_claim("pkg.A", A, json!([extends(declared(B), Some(0))]), true),
                class("pkg.B", B, json!([])),
                class("pkg.C", C, json!([])),
                object_type(),
            ],
            Some(json!([declared(C)])),
        )]);
        assert_eq!(bases(&overlay, &active, A), vec![C.to_owned()]);
    }

    #[test]
    fn empty_base_list_without_a_claim_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.no-claim",
            "partial",
            vec![class("pkg.A", A, json!([]))],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::MissingRootClaim
        );
    }

    #[test]
    fn empty_base_list_with_the_per_owner_claim_materializes_object() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.claimed-root",
            "partial",
            vec![class_with_claim("pkg.A", A, json!([]), true), object_type()],
            None,
        )]);
        assert_eq!(bases(&overlay, &active, A), vec![OBJECT.to_owned()]);
    }

    #[test]
    fn empty_base_list_in_a_complete_pack_materializes_object() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.complete-root",
            "complete",
            vec![class("pkg.A", A, json!([])), object_type()],
            None,
        )]);
        assert_eq!(bases(&overlay, &active, A), vec![OBJECT.to_owned()]);
    }

    #[test]
    fn unresolved_base_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.unresolved",
            "partial",
            vec![class_with_claim(
                "pkg.A",
                A,
                json!([extends(
                    json!({"kind": "named", "name": "pkg.Missing", "arguments": [], "nullable": false}),
                    Some(0)
                )]),
                true,
            )],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnresolvedBase
        );
    }

    #[test]
    fn nullable_base_expression_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.nullable",
            "partial",
            vec![
                class_with_claim(
                    "pkg.A",
                    A,
                    json!([extends(
                        json!({"kind": "named", "name": "pkg.B", "arguments": [], "nullable": true}),
                        Some(0)
                    )]),
                    true,
                ),
                class("pkg.B", B, json!([])),
                object_type(),
            ],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnsupportedBaseExpression
        );
    }

    #[test]
    fn multi_base_without_ordinals_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.missing-ordinal",
            "partial",
            vec![
                class_with_claim(
                    "pkg.A",
                    A,
                    json!([extends(declared(B), None), extends(declared(C), None)]),
                    true,
                ),
                class("pkg.B", B, json!([])),
                class("pkg.C", C, json!([])),
                object_type(),
            ],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::MissingBaseOrdinal
        );
    }

    #[test]
    fn duplicate_base_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.duplicate",
            "partial",
            vec![
                class_with_claim(
                    "pkg.A",
                    A,
                    json!([extends(declared(B), Some(0)), extends(declared(B), Some(1))]),
                    true,
                ),
                class("pkg.B", B, json!([])),
                object_type(),
            ],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::DuplicateBase
        );
    }

    #[test]
    fn an_ambiguous_owner_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.ambiguous-owner",
            "partial",
            vec![
                class_with_claim("pkg.A", A, json!([extends(declared(B), Some(0))]), true),
                class("pkg.B", B, json!([])),
                object_type(),
            ],
            None,
        )]);
        let mut owner = symbol(&overlay, A);
        owner.provenance.ambiguous = true;
        let answer =
            python_model_direct_bases(&overlay, &active, &owner, &CancellationToken::new());
        assert_eq!(
            answer,
            PythonModelBasesAnswer::Unproven(PythonModelBasesGap::AmbiguousOwner)
        );
    }

    #[test]
    fn wide_base_list_stops_when_the_request_cancels_mid_resolution() {
        let mut types = Vec::new();
        let mut hierarchy = Vec::new();
        for index in 0..256_u32 {
            let id = format!("type.base{index}");
            types.push(class(&format!("pkg.Base{index}"), &id, json!([])));
            hierarchy.push(extends(declared(&id), Some(index)));
        }
        types.push(class_with_claim("pkg.A", A, Value::Array(hierarchy), true));
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.wide-bases",
            "partial",
            types,
            None,
        )]);
        let answer = python_model_direct_bases(
            &overlay,
            &active,
            &symbol(&overlay, A),
            &CancellationToken::cancel_after_checks_for_test(64),
        );
        assert!(
            matches!(answer, PythonModelBasesAnswer::Cancelled),
            "a cancelled request must not finish the base walk"
        );
    }

    #[test]
    fn an_unresolvable_universal_root_keeps_its_real_reason() {
        let mut object = class("builtins.object", OBJECT, json!([]));
        object["type_kind"] = json!("annotation");
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.non-class-root",
            "partial",
            vec![class_with_claim("pkg.A", A, json!([]), true), object],
            None,
        )]);
        assert_eq!(gap(&overlay, &active, A), PythonModelBasesGap::NonClassBase);
    }

    /// A row-backed lookup that reports cancellation must keep the cancelled
    /// outcome; it must not degrade into a catalog gap.
    #[test]
    fn a_cancelled_symbol_lookup_keeps_the_cancelled_outcome() {
        use crate::analyzer::semantic_model::FamilyOpen;
        assert_eq!(
            symbol_open_gap(FamilyOpen::jvm_cancelled()),
            PythonModelBasesGap::Cancelled
        );
        assert!(matches!(
            symbol_open_gap(FamilyOpen::jvm("catalog read failed")),
            PythonModelBasesGap::ModelCatalogOpen(_)
        ));
    }

    /// One budget spans several class reads: each read alone stays under the
    /// visit limit, while the shared budget stops the sequence with
    /// `VisitLimit`. This is the contract the whole-MRO walk relies on; the C3
    /// cursor's own step limit is separate and cannot see model postings.
    #[test]
    fn one_evidence_budget_spans_several_class_reads() {
        let mut types = Vec::new();
        for index in 0..900 {
            types.push(class_with_claim(
                &format!("pkg.Leaf{index}"),
                &format!("type.leaf{index}"),
                json!([extends(declared(OBJECT), Some(0))]),
                true,
            ));
        }
        types.push(object_type());
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.shared-budget",
            "partial",
            types,
            None,
        )]);
        let cancellation = CancellationToken::new();
        let mut ids = (0..900)
            .map(|index| format!("type.leaf{index}"))
            .collect::<Vec<_>>();
        ids.push(OBJECT.to_owned());
        // A fresh budget per read never exceeds the limit.
        for id in &ids {
            let answer =
                python_model_direct_bases(&overlay, &active, &symbol(&overlay, id), &cancellation);
            assert!(
                matches!(answer, PythonModelBasesAnswer::Agreed(_)),
                "{id}: {answer:?}"
            );
        }
        // One shared budget across the same reads stops at the limit.
        let mut budget = PythonModelBasesBudget::new(&cancellation);
        let mut stopped = false;
        for id in &ids {
            match python_model_direct_bases_with_budget(
                &overlay,
                &active,
                &symbol(&overlay, id),
                &mut budget,
            ) {
                PythonModelBasesAnswer::Agreed(_) => {}
                PythonModelBasesAnswer::Unproven(PythonModelBasesGap::VisitLimit) => {
                    stopped = true;
                    break;
                }
                other => panic!("{id}: {other:?}"),
            }
        }
        assert!(stopped, "a shared budget must stop with VisitLimit");
    }

    #[test]
    fn a_nonempty_base_list_without_a_completeness_claim_stays_open() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.unclaimed-list",
            "partial",
            vec![
                class("pkg.A", A, json!([extends(declared(B), Some(0))])),
                class("pkg.B", B, json!([])),
                object_type(),
            ],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::MissingBaseInventory
        );
    }

    #[test]
    fn a_parameterized_base_stays_open_without_a_runtime_claim() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.parameterized-base",
            "partial",
            vec![
                class_with_claim(
                    "pkg.A",
                    A,
                    json!([extends(
                        json!({
                            "kind": "declared",
                            "id": B,
                            "arguments": [{"kind": "named", "name": "int", "arguments": [], "nullable": false}],
                            "nullable": false
                        }),
                        Some(0)
                    )]),
                    true,
                ),
                class("pkg.B", B, json!([])),
                object_type(),
            ],
            None,
        )]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnsupportedBaseExpression
        );
    }

    #[test]
    fn a_socket_shaped_declared_hierarchy_still_resolves() {
        let socket = class_with_claim(
            "socket.socket",
            "type.socket",
            json!([extends(declared("type.raw-socket"), Some(0))]),
            true,
        );
        let raw = class_with_claim(
            "_socket.socket",
            "type.raw-socket",
            json!([extends(declared(OBJECT), Some(0))]),
            true,
        );
        let pack = super::test_support::python_declaration_pack(
            "fixture.python.socket-shape",
            "partial",
            vec![socket, raw, object_type()],
            None,
        );
        let (active, overlay, _directory) = fixture(vec![pack]);
        assert_eq!(
            bases(&overlay, &active, "type.socket"),
            vec!["type.raw-socket".to_owned()]
        );
        assert_eq!(
            bases(&overlay, &active, "type.raw-socket"),
            vec![OBJECT.to_owned()]
        );
    }

    /// Claim deduplication belongs to one direct-base read. Reading the same
    /// class twice under one shared budget must still prefer its runtime claim
    /// the second time; the visit counter stays shared.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16561: a shared ancestry budget carried claim-dedup keys across reads, so a repeated read fell back to the declared extends list"
    )]
    fn a_repeated_read_keeps_its_runtime_claim_deduplication_local() {
        let (active, overlay, _directory) = fixture(vec![pack(
            "fixture.python.repeated-read",
            "partial",
            vec![
                class("pkg.A", A, json!([extends(declared(B), Some(0))])),
                class("pkg.B", B, json!([])),
                class("pkg.C", C, json!([])),
                object_type(),
            ],
            Some(json!([declared(C)])),
        )]);
        let cancellation = CancellationToken::new();
        let mut budget = PythonModelBasesBudget::new(&cancellation);
        let first = python_model_direct_bases_with_budget(
            &overlay,
            &active,
            &symbol(&overlay, A),
            &mut budget,
        );
        let first_visits = budget.visits;
        assert!(first_visits > 0, "a read must charge the shared counter");
        let second = python_model_direct_bases_with_budget(
            &overlay,
            &active,
            &symbol(&overlay, A),
            &mut budget,
        );
        for answer in [first, second] {
            match answer {
                PythonModelBasesAnswer::Agreed(bases) => assert_eq!(
                    bases
                        .iter()
                        .map(|base| base.id.as_str())
                        .collect::<Vec<_>>(),
                    vec![C]
                ),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_bare_base_name_does_not_resolve_through_the_global_name_index() {
        let mut unrelated = class("other.Base", B, json!([]));
        unrelated["aliases"] = json!(["Base"]);
        let pack = super::test_support::python_declaration_pack(
            "fixture.python.bare-global",
            "partial",
            vec![
                class_with_claim(
                    "pkg.Child",
                    A,
                    json!([extends(
                        json!({"kind": "named", "name": "Base", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                unrelated,
                object_type(),
            ],
            None,
        );
        let (active, overlay, _directory) = fixture(vec![pack]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnresolvedBase
        );
    }

    #[test]
    fn a_bare_base_name_does_not_resolve_to_a_single_segment_class() {
        let pack = super::test_support::python_declaration_pack(
            "fixture.python.bare-single-segment",
            "partial",
            vec![
                class_with_claim(
                    "pkg.Child",
                    A,
                    json!([extends(
                        json!({"kind": "named", "name": "Base", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                class("Base", B, json!([])),
                object_type(),
            ],
            None,
        );
        let (active, overlay, _directory) = fixture(vec![pack]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnresolvedBase
        );
    }

    /// Residual tracked by #16730: the producer's implicit root and an
    /// authored `builtins.object` base are the same `Named` fact today, so
    /// both resolve. This test flips to `UnresolvedBase` for the authored
    /// spelling once #16730 makes the producer emit the implicit root
    /// distinguishably.
    #[test]
    fn an_authored_builtins_object_base_is_treated_like_the_implicit_root() {
        let pack = super::test_support::python_declaration_pack(
            "fixture.python.implicit-root-marker",
            "partial",
            vec![
                class_with_claim(
                    "pkg.A",
                    A,
                    json!([extends(
                        json!({"kind": "named", "name": "builtins.object", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                object_type(),
            ],
            None,
        );
        let (active, overlay, _directory) = fixture(vec![pack]);
        assert_eq!(bases(&overlay, &active, A), vec![OBJECT.to_owned()]);
    }

    #[test]
    fn an_authored_object_spelling_stays_open() {
        let pack = super::test_support::python_declaration_pack(
            "fixture.python.authored-object-spelling",
            "partial",
            vec![
                class_with_claim(
                    "pkg.A",
                    A,
                    json!([extends(
                        json!({"kind": "named", "name": "object", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                object_type(),
            ],
            None,
        );
        let (active, overlay, _directory) = fixture(vec![pack]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnresolvedBase
        );
    }

    #[test]
    fn a_dotted_base_name_stays_open_without_binding_evidence() {
        // The producer can keep a conditional import's source spelling, so a
        // dotted model name is not proof of the bound class; only a Declared
        // identity resolves. This includes an exact FQN owner plus an alias.
        let mut aliased = class("pkg.Other", C, json!([]));
        aliased["aliases"] = json!(["pkg.Base"]);
        let pack = super::test_support::python_declaration_pack(
            "fixture.python.dotted-spelling",
            "partial",
            vec![
                class_with_claim(
                    "pkg.Child",
                    A,
                    json!([extends(
                        json!({"kind": "named", "name": "pkg.Base", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                class("pkg.Base", B, json!([])),
                aliased,
                object_type(),
            ],
            None,
        );
        let (active, overlay, _directory) = fixture(vec![pack]);
        assert_eq!(
            gap(&overlay, &active, A),
            PythonModelBasesGap::UnresolvedBase
        );
    }

    #[test]
    fn callable_and_member_surface_exactness_differ_for_a_claimed_partial_pack() {
        let (partial_active, partial_overlay, _partial_directory) = fixture(vec![pack(
            "fixture.python.partial-surfaces",
            "partial",
            vec![
                class("pkg.A", A, json!([])),
                class_with_claim("pkg.Claimed", C, json!([]), true),
                object_type(),
            ],
            None,
        )]);
        assert!(!python_callable_surface_exact(&symbol(&partial_overlay, A)));
        assert!(python_callable_surface_exact(&symbol(&partial_overlay, C)));
        // A callable claim does not prove the non-callable (field and instance
        // attribute) inventory, which shadows methods just as a function does.
        assert!(!python_member_surface_exact(&symbol(&partial_overlay, C)));

        let (complete_active, complete_overlay, _complete_directory) = fixture(vec![pack(
            "fixture.python.complete-surfaces",
            "complete",
            vec![class("pkg.A", A, json!([])), object_type()],
            None,
        )]);
        assert!(python_callable_surface_exact(&symbol(&complete_overlay, A)));
        assert!(python_member_surface_exact(&symbol(&complete_overlay, A)));
        // The active sets are only here to prove both fixtures built; the
        // predicates read the chosen symbols.
        let _ = (partial_active, complete_active);
    }
}
