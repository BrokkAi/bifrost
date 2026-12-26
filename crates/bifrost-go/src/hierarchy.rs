//! Go's type hierarchy: embedding, interface satisfaction, and type aliases.
//!
//! Built from source rather than from persisted supertypes because Go's
//! subtyping is structural -- a concrete type satisfies an interface by having
//! its method set, with nothing written at either declaration site.

use crate::declarations::{go_identifier_is_exported, is_predeclared_go_type};
use crate::graph::resolver::{
    GoFactFile, GoGraphBuildError, GoGraphSource, go_fact_file_is_complete, go_fact_owner_fqns,
    load_go_fact_files, mounted_units,
};
use brokk_bifrost_core::analyzer::go_facts::{
    GoChannelDirection, GoSourceTypeId, GoSourceTypeShape, GoTypeCompoundKind,
};
use brokk_bifrost_core::analyzer::type_relations::{MethodKey, MethodSet};
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::type_relations::{TypeRelation, TypeRelationKind};
use brokk_bifrost_core::analyzer::{CodeUnit, default_parent_fq_name};
use brokk_bifrost_core::hash::{HashMap, HashSet};

const EMPTY_INTERFACE_DESCENDANT_CAP: usize = 0;
const MAX_STRUCTURAL_SATISFACTION_PAIRS: usize = 2_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GoTypeKind {
    Concrete,
    Interface,
}

#[derive(Clone, Debug)]
struct GoTypeInfo {
    unit: CodeUnit,
    kind: GoTypeKind,
    /// The methods of an interface, or the method set of `*T` for a concrete
    /// type `T`. That set contains every method of `T`, so a type satisfies an
    /// interface here when a value or a pointer to it does. Embedded methods
    /// join it in [`GoHierarchyBuilder::promote_embedded_methods`].
    method_set: MethodSet,
    /// The names of a struct's own fields, qualified like method names. A field
    /// hides a deeper method of the same name.
    field_names: HashSet<String>,
    /// Every method this type declares itself, in declaration order: the key
    /// that decides satisfaction and the plain identifier that joins the key
    /// back to the declaration's own `CodeUnit`.
    declared_methods: Vec<DeclaredMethod>,
    /// The `CodeUnit` of each declared method, once [`GoHierarchyBuilder::
    /// resolve_member_units`] has joined `declared_methods` against the
    /// analyzer's declarations. A method whose declaration the index never
    /// recorded is simply absent, which removes it from the member family
    /// rather than guessing a unit for it.
    method_units: HashMap<MethodKey, CodeUnit>,
    embedded: Vec<EmbeddedType>,
    alias_target: Option<String>,
    has_type_terms: bool,
}

/// One method declaration as the satisfaction pass reads it.
#[derive(Clone, Debug)]
struct DeclaredMethod {
    key: MethodKey,
    identifier: String,
}

/// One member-level family edge: the member at the other end of the edge and
/// the type that declares it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoMemberFamilyEdge {
    pub member: CodeUnit,
    pub owner: CodeUnit,
}

/// What this index can state about one Go method's interface family.
///
/// Go has no override chains and nothing is written at either declaration
/// site: a type satisfies an interface exactly when its method set covers the
/// interface's. The member family is that same proof read one level down --
/// which of the satisfying type's methods answers each interface method --
/// so an edge exists only where the two method keys are equal, never where
/// two names merely agree.
#[derive(Clone, Debug)]
pub enum GoMemberFamily {
    /// The member is not a Go method this index recorded, so it has no
    /// interface family to state.
    NotTracked,
    /// The member is a method this index recorded, but the satisfaction pass
    /// did not enumerate its family exhaustively: a source file did not parse,
    /// the workspace exceeded the satisfaction pair cap, or the owning
    /// interface carries type terms the pass skips.
    NotEnumerable,
    /// The complete family over the indexed workspace: the interface methods
    /// this member implements, and the members that implement it.
    Proven {
        implements: Vec<GoMemberFamilyEdge>,
        implemented_by: Vec<GoMemberFamilyEdge>,
    },
}

#[derive(Clone, Debug)]
struct EmbeddedType {
    fqn: String,
}

enum NominalTypeResolution {
    Resolved(String),
    ExternalOrPredeclared,
    Ambiguous,
    Unresolved,
    Unsupported,
}

#[derive(Default)]
pub struct GoHierarchyIndex {
    direct_ancestors: HashMap<String, Vec<CodeUnit>>,
    direct_descendants: HashMap<String, HashSet<CodeUnit>>,
    supported: HashSet<String>,
    /// Concrete method -> the interface methods it implements.
    member_implements: HashMap<String, Vec<GoMemberFamilyEdge>>,
    /// Interface method -> the concrete methods that implement it. Built by
    /// indexing the same pair vector `member_implements` is built from, so the
    /// two directions cannot disagree.
    member_implemented_by: HashMap<String, Vec<GoMemberFamilyEdge>>,
    /// Methods whose family the satisfaction pass enumerated.
    tracked_methods: HashSet<String>,
    /// Methods of an interface the satisfaction pass skipped, so their family
    /// was never enumerated even though the declaration was recorded.
    unenumerated_methods: HashSet<String>,
    /// Whether the satisfaction pass saw the whole workspace. False when a
    /// file did not parse or the pair cap fired, in which case no member's
    /// family can be stated as exhaustive.
    enumeration_complete: bool,
    #[cfg(any(test, feature = "test-support"))]
    relations: Vec<TypeRelation>,
}

impl GoHierarchyIndex {
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::hash::allocated_table_slot_bytes;
        let string_set = |set: &HashSet<String>| {
            allocated_table_slot_bytes::<String>(set.capacity())
                + set.iter().map(String::capacity).sum::<usize>()
        };
        let ancestors =
            allocated_table_slot_bytes::<(String, Vec<CodeUnit>)>(self.direct_ancestors.capacity())
                + self
                    .direct_ancestors
                    .iter()
                    .map(|(name, units)| {
                        name.capacity()
                            + units.capacity() * std::mem::size_of::<CodeUnit>()
                            + units.iter().map(CodeUnit::allocated_bytes).sum::<usize>()
                    })
                    .sum::<usize>();
        let descendants = allocated_table_slot_bytes::<(String, HashSet<CodeUnit>)>(
            self.direct_descendants.capacity(),
        ) + self
            .direct_descendants
            .iter()
            .map(|(name, units)| {
                name.capacity()
                    + allocated_table_slot_bytes::<CodeUnit>(units.capacity())
                    + units.iter().map(CodeUnit::allocated_bytes).sum::<usize>()
            })
            .sum::<usize>();
        let members = |map: &HashMap<String, Vec<GoMemberFamilyEdge>>| {
            allocated_table_slot_bytes::<(String, Vec<GoMemberFamilyEdge>)>(map.capacity())
                + map
                    .iter()
                    .map(|(name, edges)| {
                        name.capacity()
                            + edges.capacity() * std::mem::size_of::<GoMemberFamilyEdge>()
                            + edges
                                .iter()
                                .map(|edge| {
                                    edge.member.allocated_bytes() + edge.owner.allocated_bytes()
                                })
                                .sum::<usize>()
                    })
                    .sum::<usize>()
        };
        let bytes = std::mem::size_of::<Self>()
            + ancestors
            + descendants
            + members(&self.member_implements)
            + members(&self.member_implemented_by)
            + string_set(&self.supported)
            + string_set(&self.tracked_methods)
            + string_set(&self.unenumerated_methods);
        #[cfg(any(test, feature = "test-support"))]
        let bytes = bytes
            + self.relations.capacity() * std::mem::size_of::<TypeRelation>()
            + self
                .relations
                .iter()
                .map(|relation| relation.from.allocated_bytes() + relation.to.allocated_bytes())
                .sum::<usize>();
        bytes.saturating_mul(2)
    }

    /// Position-free answer for all hierarchy questions about one qualified name.
    pub fn read_answer(&self, name: &str) -> [u8; 32] {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        let identity = |unit: &CodeUnit| unit.declaration_id().to_string();
        let mut hash = CanonicalHasher::new(b"go-hierarchy-question-v1");
        hash.value(name.as_bytes());
        hash.value(&[
            u8::from(self.supported.contains(name)),
            u8::from(self.enumeration_complete),
            u8::from(self.tracked_methods.contains(name)),
            u8::from(self.unenumerated_methods.contains(name)),
        ]);
        let mut ancestors = self
            .direct_ancestors
            .get(name)
            .into_iter()
            .flatten()
            .map(identity)
            .collect::<Vec<_>>();
        ancestors.sort();
        let mut descendants = self
            .direct_descendants
            .get(name)
            .into_iter()
            .flatten()
            .map(identity)
            .collect::<Vec<_>>();
        descendants.sort();
        for (label, rows) in [("ancestors", ancestors), ("descendants", descendants)] {
            hash.sequence(label, &rows, |hash, identity| {
                hash.value(identity.as_bytes())
            });
        }
        for (label, table) in [
            ("implements", &self.member_implements),
            ("implemented_by", &self.member_implemented_by),
        ] {
            let mut rows = table
                .get(name)
                .into_iter()
                .flatten()
                .map(|edge| (identity(&edge.member), identity(&edge.owner)))
                .collect::<Vec<_>>();
            rows.sort();
            hash.sequence(label, &rows, |hash, (member, owner)| {
                hash.value(member.as_bytes());
                hash.value(owner.as_bytes());
            });
        }
        hash.finish()
    }

    pub fn build(source: GoGraphSource<'_>) -> Result<Self, GoGraphBuildError> {
        let mut builder = GoHierarchyBuilder::new(source);
        builder.collect()?;
        Ok(builder.finish())
    }

    /// Build from a fact snapshot already loaded for a sibling workspace
    /// product. This keeps the hierarchy on the same canonical source inputs
    /// as the inverse edge index instead of loading each publication again.
    pub(crate) fn build_from_fact_files(source: GoGraphSource<'_>, files: Vec<GoFactFile>) -> Self {
        let mut builder = GoHierarchyBuilder::new(source);
        builder.all_files_parsed = files.iter().all(go_fact_file_is_complete);
        builder.owner_by_id = go_fact_owner_fqns(&files);
        builder.files = files;
        builder.collect_types();
        builder.collect_aliases();
        builder.collect_type_details();
        builder.collect_methods();
        builder.resolve_aliases();
        builder.propagate_type_terms();
        builder.promote_embedded_methods();
        builder.resolve_member_units();
        builder.finish()
    }

    pub fn direct_ancestors(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        self.direct_ancestors
            .get(&code_unit.fq_name())
            .cloned()
            .unwrap_or_default()
    }

    pub fn direct_descendants(&self, code_unit: &CodeUnit) -> HashSet<CodeUnit> {
        self.direct_descendants
            .get(&code_unit.fq_name())
            .cloned()
            .unwrap_or_default()
    }

    pub fn supports(&self, code_unit: &CodeUnit) -> bool {
        self.supported.contains(&code_unit.fq_name())
    }

    /// One method's complete interface family, or the honest reason this index
    /// cannot state it.
    pub fn member_family(&self, member: &CodeUnit) -> GoMemberFamily {
        let fq_name = member.fq_name();
        if self.unenumerated_methods.contains(&fq_name) {
            return GoMemberFamily::NotEnumerable;
        }
        if !self.tracked_methods.contains(&fq_name) {
            // A declaration-backed function with a type owner can be absent
            // from the mounted facts when that source file was unavailable.
            // During an incomplete pass this is an unknown method, not proof
            // that it has no family. File-scope functions remain a complete
            // NotTracked answer.
            if !self.enumeration_complete && member.owner_is_type_scope() {
                return GoMemberFamily::NotEnumerable;
            }
            return GoMemberFamily::NotTracked;
        }
        if !self.enumeration_complete {
            return GoMemberFamily::NotEnumerable;
        }
        GoMemberFamily::Proven {
            implements: self
                .member_implements
                .get(&fq_name)
                .cloned()
                .unwrap_or_default(),
            implemented_by: self
                .member_implemented_by
                .get(&fq_name)
                .cloned()
                .unwrap_or_default(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(dead_code)]
    pub fn relations(&self) -> &[TypeRelation] {
        &self.relations
    }
}

struct GoHierarchyBuilder<'a> {
    source: GoGraphSource<'a>,
    files: Vec<GoFactFile>,
    owner_by_id: HashMap<(brokk_bifrost_core::analyzer::ProjectFile, GoSourceTypeId), Vec<String>>,
    types: HashMap<String, GoTypeInfo>,
    aliases: HashMap<String, String>,
    alias_names: HashSet<String>,
    alias_units: HashMap<String, CodeUnit>,
    /// Whether every analyzed Go file was read and parsed. A skipped file can
    /// hold a type that satisfies an interface, so the member family it would
    /// have contributed to is not exhaustive.
    all_files_parsed: bool,
    #[cfg(any(test, feature = "test-support"))]
    relations: Vec<TypeRelation>,
}

impl<'a> GoHierarchyBuilder<'a> {
    fn new(source: GoGraphSource<'a>) -> Self {
        Self {
            source,
            files: Vec::new(),
            owner_by_id: HashMap::default(),
            types: HashMap::default(),
            aliases: HashMap::default(),
            alias_names: HashSet::default(),
            alias_units: HashMap::default(),
            all_files_parsed: true,
            #[cfg(any(test, feature = "test-support"))]
            relations: Vec::new(),
        }
    }

    fn collect(&mut self) -> Result<(), GoGraphBuildError> {
        self.load_facts()?;
        self.collect_types();
        self.collect_aliases();
        self.collect_type_details();
        self.collect_methods();
        self.resolve_aliases();
        self.propagate_type_terms();
        self.promote_embedded_methods();
        self.resolve_member_units();
        Ok(())
    }

    fn finish(self) -> GoHierarchyIndex {
        let mut direct_ancestors: HashMap<String, Vec<CodeUnit>> = HashMap::default();
        let mut supported = HashSet::default();
        #[cfg(any(test, feature = "test-support"))]
        let mut relations = self.relations;

        let interfaces: Vec<(String, GoTypeInfo)> = self
            .types
            .iter()
            .filter(|(_fqn, info)| info.kind == GoTypeKind::Interface)
            .map(|(fqn, info)| (fqn.clone(), info.clone()))
            .collect();

        for info in self.types.values() {
            if info.alias_target.is_none() {
                supported.insert(info.unit.fq_name());
            }
        }

        let concrete_count = self
            .types
            .values()
            .filter(|info| info.kind == GoTypeKind::Concrete && info.alias_target.is_none())
            .count();
        let interface_count = interfaces
            .iter()
            .filter(|(_fqn, info)| !info.has_type_terms && !info.method_set.methods.is_empty())
            .count();
        let dispatch_units = dispatch_member_units(&self.types);
        let mut member_implements: HashMap<String, Vec<GoMemberFamilyEdge>> = HashMap::default();
        let mut member_implemented_by: HashMap<String, Vec<GoMemberFamilyEdge>> =
            HashMap::default();
        // Every method key required by an interface the satisfaction pass
        // skips. A method that answers one of those keys has a family the pass
        // never enumerated -- on the interface's side because its declaration
        // was skipped, and on the implementor's side because the forward edge
        // to it was never emitted -- so both ends say so instead of publishing
        // a set that silently omits the skipped interface.
        let skipped_interface_keys: HashSet<MethodKey> = interfaces
            .iter()
            .filter(|(_fqn, info)| info.has_type_terms)
            .flat_map(|(_fqn, info)| info.method_set.methods.iter().cloned())
            .collect();
        let mut tracked_methods = HashSet::default();
        let mut unenumerated_methods = HashSet::default();
        for info in self.types.values() {
            for (key, member) in &info.method_units {
                let unenumerable = (info.kind == GoTypeKind::Interface && info.has_type_terms)
                    || skipped_interface_keys.contains(key);
                if unenumerable {
                    unenumerated_methods.insert(member.fq_name());
                } else {
                    tracked_methods.insert(member.fq_name());
                }
            }
        }

        let pairs_within_cap =
            concrete_count.saturating_mul(interface_count) <= MAX_STRUCTURAL_SATISFACTION_PAIRS;
        if pairs_within_cap {
            for (concrete_fqn, concrete) in self.types.iter().filter(|(_fqn, info)| {
                info.kind == GoTypeKind::Concrete && info.alias_target.is_none()
            }) {
                let concrete_dispatch = dispatch_units.get(concrete_fqn);
                for (interface_fqn, interface) in &interfaces {
                    if interface.has_type_terms
                        || interface.method_set.methods.len() == EMPTY_INTERFACE_DESCENDANT_CAP
                    {
                        continue;
                    }
                    if method_set_satisfies(&concrete.method_set, &interface.method_set) {
                        record_structural_relation(
                            &mut direct_ancestors,
                            #[cfg(any(test, feature = "test-support"))]
                            &mut relations,
                            &concrete.unit,
                            &interface.unit,
                        );
                    }
                    let (Some(concrete_dispatch), Some(interface_dispatch)) =
                        (concrete_dispatch, dispatch_units.get(interface_fqn))
                    else {
                        continue;
                    };
                    record_member_family(
                        &mut member_implements,
                        &mut member_implemented_by,
                        &interface.method_set,
                        interface_dispatch,
                        concrete_dispatch,
                    );
                }
            }
        }

        if interface_count.saturating_mul(interface_count) <= MAX_STRUCTURAL_SATISFACTION_PAIRS {
            for (_candidate_fqn, candidate) in interfaces
                .iter()
                .filter(|(_fqn, info)| !info.has_type_terms && info.alias_target.is_none())
            {
                for (_interface_fqn, interface) in &interfaces {
                    if interface.has_type_terms
                        || interface.method_set.methods.len() == EMPTY_INTERFACE_DESCENDANT_CAP
                        || interface.unit == candidate.unit
                    {
                        continue;
                    }
                    if method_set_satisfies(&candidate.method_set, &interface.method_set) {
                        record_structural_relation(
                            &mut direct_ancestors,
                            #[cfg(any(test, feature = "test-support"))]
                            &mut relations,
                            &candidate.unit,
                            &interface.unit,
                        );
                    }
                }
            }
        }

        for ancestors in direct_ancestors.values_mut() {
            ancestors.sort();
            ancestors.dedup();
        }
        prune_transitive_ancestors(&mut direct_ancestors);
        let units_by_fqn: HashMap<String, CodeUnit> = self
            .types
            .values()
            .map(|info| (info.unit.fq_name(), info.unit.clone()))
            .collect();
        let mut direct_descendants = rebuild_direct_descendants(&direct_ancestors, &units_by_fqn);

        for (alias_fqn, target_fqn) in &self.aliases {
            let Some(alias_unit) = self.alias_units.get(alias_fqn) else {
                continue;
            };
            supported.insert(alias_unit.fq_name());
            if let Some(ancestors) = direct_ancestors.get(target_fqn).cloned() {
                direct_ancestors.insert(alias_unit.fq_name(), ancestors);
            }
            if let Some(descendants) = direct_descendants.get(target_fqn).cloned() {
                direct_descendants.insert(alias_unit.fq_name(), descendants);
            }
        }

        for edges in member_implements
            .values_mut()
            .chain(member_implemented_by.values_mut())
        {
            edges.sort_by(|left, right| left.member.cmp(&right.member));
            edges.dedup();
        }

        GoHierarchyIndex {
            direct_ancestors,
            direct_descendants,
            supported,
            member_implements,
            member_implemented_by,
            tracked_methods,
            unenumerated_methods,
            enumeration_complete: self.all_files_parsed && pairs_within_cap,
            #[cfg(any(test, feature = "test-support"))]
            relations,
        }
    }

    fn load_facts(&mut self) -> Result<(), GoGraphBuildError> {
        let (files, unavailable) =
            load_go_fact_files(self.source, self.source.index.get_analyzed_files());
        if !unavailable.is_empty() {
            return Err(GoGraphBuildError::from_files(unavailable));
        }
        self.files = files;
        // A valid but incomplete publication is retained as an explicitly
        // unenumerated result. Only a missing/invalid canonical file input
        // makes construction fail; pair caps and unsupported syntax remain
        // ordinary hierarchy uncertainty in the returned index.
        self.all_files_parsed = self.files.iter().all(go_fact_file_is_complete);
        self.owner_by_id = go_fact_owner_fqns(&self.files);
        Ok(())
    }

    fn collect_types(&mut self) {
        let mut discovered = Vec::new();
        for file in &self.files {
            for declaration in &file.facts.facts.declarations {
                if !declaration.file_scope {
                    continue;
                }
                let kind = match &file.facts.facts.types[declaration.ty.index()].shape {
                    GoSourceTypeShape::Interface { .. } => GoTypeKind::Interface,
                    _ => GoTypeKind::Concrete,
                };
                for unit in
                    mounted_units(file, declaration.declaration).filter(|unit| unit.is_class())
                {
                    discovered.push((unit, kind));
                }
            }
            // Inline struct/interface containers are owned by the field's
            // mounted CodeUnit rather than by a type-declaration row. They
            // still participate in method sets and must retain that owner.
            for field in &file.facts.facts.fields {
                let Some(type_id) = field.ty else { continue };
                let kind = match &file.facts.facts.types[type_id.index()].shape {
                    GoSourceTypeShape::Interface { .. } => GoTypeKind::Interface,
                    GoSourceTypeShape::Struct { .. } => GoTypeKind::Concrete,
                    _ => continue,
                };
                for unit in mounted_units(file, field.declaration).filter(|unit| unit.is_field()) {
                    discovered.push((unit, kind));
                }
            }
        }
        for (unit, kind) in discovered {
            let unit_fqn = unit.fq_name();
            self.types.entry(unit_fqn).or_insert_with(|| GoTypeInfo {
                method_set: MethodSet::new(unit.clone()),
                field_names: HashSet::default(),
                declared_methods: Vec::new(),
                method_units: HashMap::default(),
                unit,
                kind,
                embedded: Vec::new(),
                alias_target: None,
                has_type_terms: false,
            });
        }
    }

    fn type_owner_fqns(&self, file: &GoFactFile, id: GoSourceTypeId) -> Vec<String> {
        self.owner_by_id
            .get(&(file.file.clone(), id))
            .cloned()
            .unwrap_or_default()
    }

    fn collect_type_details(&mut self) {
        let files = self.files.iter().collect::<Vec<_>>();
        for file in files {
            for field in &file.facts.facts.fields {
                let owners = self.type_owner_fqns(file, field.owner);
                for owner in &owners {
                    if let Some(info) = self.types.get_mut(owner) {
                        info.field_names
                            .insert(package_scoped_name(&file.package_name, &field.name));
                    }
                }
                if !field.embedded {
                    continue;
                }
                let Some(type_id) = field.ty else {
                    self.all_files_parsed = false;
                    continue;
                };
                let target = match self.resolve_type_id_status(file, type_id) {
                    NominalTypeResolution::Resolved(target) => target,
                    // A predeclared or external embedded type has no
                    // workspace method set to project. It is valid evidence,
                    // not a missing file that should truncate unrelated
                    // families.
                    NominalTypeResolution::ExternalOrPredeclared
                    | NominalTypeResolution::Unsupported => {
                        continue;
                    }
                    NominalTypeResolution::Ambiguous | NominalTypeResolution::Unresolved => {
                        self.all_files_parsed = false;
                        continue;
                    }
                };
                let target = resolve_alias_fqn(&self.aliases, &target);
                for owner in owners {
                    if self.types.contains_key(&target)
                        && let Some(info) = self.types.get_mut(&owner)
                    {
                        info.embedded.push(EmbeddedType {
                            fqn: target.clone(),
                        });
                    }
                }
            }
            for embedding in &file.facts.facts.embeddings {
                let owners = self.type_owner_fqns(file, embedding.owner);
                let target = self
                    .resolve_type_id(file, embedding.ty)
                    .map(|target| resolve_alias_fqn(&self.aliases, &target));
                for owner in owners {
                    // A struct's embedded types were collected from its fields
                    // above. Only an interface has embeddings of its own.
                    if self
                        .types
                        .get(&owner)
                        .is_some_and(|info| info.kind == GoTypeKind::Concrete)
                    {
                        continue;
                    }
                    if let Some(target) = target.as_ref().and_then(|target| {
                        self.types
                            .get(target)
                            .filter(|info| info.kind == GoTypeKind::Interface)
                            .map(|_| target.clone())
                    }) {
                        if let Some(info) = self.types.get_mut(&owner) {
                            info.embedded.push(EmbeddedType { fqn: target });
                        }
                    } else if !self.is_empty_interface(file, embedding.ty)
                        && let Some(info) = self.types.get_mut(&owner)
                    {
                        info.has_type_terms = true;
                    }
                }
            }
            for callable in &file.facts.facts.callables {
                let Some(owner) = callable.owner else {
                    continue;
                };
                let Some(method) = self.method_key(file, callable) else {
                    self.all_files_parsed = false;
                    continue;
                };
                for owner_fqn in self.type_owner_fqns(file, owner) {
                    if let Some(info) = self.types.get_mut(&owner_fqn) {
                        info.method_set.insert(method.key.clone());
                        info.declared_methods.push(method.clone());
                    }
                }
            }
        }
    }

    fn collect_aliases(&mut self) {
        for file in &self.files {
            for alias in &file.facts.facts.aliases {
                let alias_fqn = format!("{}.{}", file.package_name, alias.name);
                self.alias_names.insert(alias_fqn.clone());
                if let Some(unit) =
                    mounted_units(file, alias.declaration).find(|unit| unit.is_field())
                {
                    self.alias_units.insert(alias_fqn, unit);
                }
            }
        }
        for file in &self.files {
            for alias in &file.facts.facts.aliases {
                let alias_fqn = format!("{}.{}", file.package_name, alias.name);
                let Some(target) = alias.target else {
                    continue;
                };
                match self.resolve_type_id_status(file, target) {
                    NominalTypeResolution::Resolved(target) => {
                        self.aliases.insert(alias_fqn, target);
                    }
                    NominalTypeResolution::Ambiguous | NominalTypeResolution::Unresolved => {
                        // A workspace name with multiple canonical import
                        // candidates is unresolved evidence, not an empty
                        // alias relation. Keep unrelated method families
                        // honest by downgrading this hierarchy pass.
                        self.all_files_parsed = false;
                    }
                    NominalTypeResolution::ExternalOrPredeclared
                    | NominalTypeResolution::Unsupported => {}
                }
            }
        }
    }

    fn collect_methods(&mut self) {
        for file in &self.files {
            for callable in &file.facts.facts.callables {
                let Some(receiver) = callable.receiver else {
                    continue;
                };
                let Some(method) = self.method_key(file, callable) else {
                    self.all_files_parsed = false;
                    continue;
                };
                let Some(receiver_fqn) = self.resolve_type_id(file, receiver) else {
                    self.all_files_parsed = false;
                    continue;
                };
                if let Some(info) = self.types.get_mut(&receiver_fqn) {
                    info.method_set.insert(method.key.clone());
                    info.declared_methods.push(method);
                }
            }
        }
    }

    /// Join every declared method key to the `CodeUnit` the analyzer recorded
    /// for that declaration.
    ///
    /// The join is by owning type and terminal identifier rather than by a
    /// reconstructed fully-qualified name, because a Go method lives in a file
    /// of its own: `direct_children` reads one file's children, and a package
    /// routinely declares `type Worker` in one file and `func (Worker) Run` in
    /// another. Go has no method overloading, so an owner and an identifier
    /// name at most one method, and the key that decides satisfaction is
    /// carried alongside rather than rebuilt from the unit.
    fn resolve_member_units(&mut self) {
        let mut by_owner: HashMap<(String, String), CodeUnit> = HashMap::default();
        for file in &self.files {
            for callable in &file.facts.facts.callables {
                let Some(owner_id) = callable.receiver.or(callable.owner) else {
                    continue;
                };
                let owners = callable
                    .receiver
                    .and_then(|id| self.resolve_type_id(file, id))
                    .into_iter()
                    .chain(
                        callable
                            .receiver
                            .is_none()
                            .then(|| self.type_owner_fqns(file, owner_id))
                            .into_iter()
                            .flatten(),
                    )
                    .collect::<Vec<_>>();
                if owners.is_empty() {
                    continue;
                }
                for unit in
                    mounted_units(file, callable.declaration).filter(|unit| unit.is_function())
                {
                    let Some(owner) = default_parent_fq_name(&unit) else {
                        continue;
                    };
                    if !owners.iter().any(|candidate| candidate == &owner) {
                        continue;
                    }
                    by_owner
                        .entry((owner, callable.name.clone()))
                        .or_insert(unit);
                }
            }
        }
        let resolved: Vec<(String, HashMap<MethodKey, CodeUnit>)> = self
            .types
            .iter()
            .map(|(fqn, info)| {
                let units = info
                    .declared_methods
                    .iter()
                    .filter_map(|declared| {
                        by_owner
                            .get(&(fqn.clone(), declared.identifier.clone()))
                            .map(|unit| (declared.key.clone(), unit.clone()))
                    })
                    .collect();
                (fqn.clone(), units)
            })
            .collect();
        for (fqn, units) in resolved {
            if let Some(info) = self.types.get_mut(&fqn) {
                info.method_units = units;
            }
        }
    }

    fn resolve_aliases(&mut self) {
        let aliases = self.aliases.clone();
        for target in self.aliases.values_mut() {
            *target = resolve_alias_fqn(&aliases, target);
        }
        for info in self.types.values_mut() {
            for embedded in &mut info.embedded {
                embedded.fqn = resolve_alias_fqn(&aliases, &embedded.fqn);
            }
        }
    }

    fn propagate_type_terms(&mut self) {
        let mut changed = true;
        while changed {
            changed = false;
            let constrained: HashSet<String> = self
                .types
                .iter()
                .filter(|(_fqn, info)| info.has_type_terms)
                .map(|(fqn, _info)| fqn.clone())
                .collect();
            for info in self.types.values_mut() {
                if info.has_type_terms {
                    continue;
                }
                if info
                    .embedded
                    .iter()
                    .any(|embedded| constrained.contains(&embedded.fqn))
                {
                    info.has_type_terms = true;
                    changed = true;
                }
            }
        }
    }

    fn promote_embedded_methods(&mut self) {
        let snapshot = self.types.clone();
        let keys: Vec<_> = self.types.keys().cloned().collect();
        for fqn in keys {
            let Some(original) = snapshot.get(&fqn) else {
                continue;
            };
            let Some(info) = self.types.get_mut(&fqn) else {
                continue;
            };
            match original.kind {
                GoTypeKind::Interface => info
                    .method_set
                    .extend(&interface_promoted_methods(&snapshot, &original.embedded)),
                GoTypeKind::Concrete => {
                    for promoted in struct_promoted_methods(&snapshot, original) {
                        info.method_set.insert(promoted.key);
                    }
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            for embedded in &original.embedded {
                if let Some(embedded_unit) =
                    snapshot.get(&embedded.fqn).map(|info| info.unit.clone())
                {
                    self.relations.push(TypeRelation {
                        from: info.unit.clone(),
                        to: embedded_unit,
                        kind: TypeRelationKind::Embedding,
                    });
                }
            }
        }
    }

    fn resolve_type_id(&self, file: &GoFactFile, id: GoSourceTypeId) -> Option<String> {
        match self.resolve_type_id_status(file, id) {
            NominalTypeResolution::Resolved(fqn) => Some(fqn),
            NominalTypeResolution::Ambiguous
            | NominalTypeResolution::ExternalOrPredeclared
            | NominalTypeResolution::Unresolved
            | NominalTypeResolution::Unsupported => None,
        }
    }

    fn resolve_type_id_status(
        &self,
        file: &GoFactFile,
        id: GoSourceTypeId,
    ) -> NominalTypeResolution {
        let mut current = id;
        let mut seen = HashSet::default();
        loop {
            if !seen.insert(current) {
                return NominalTypeResolution::Unresolved;
            }
            match &file.facts.facts.types[current.index()].shape {
                GoSourceTypeShape::Named(name) => {
                    let path = name.path();
                    let Some(member) = path.last() else {
                        return NominalTypeResolution::Unresolved;
                    };
                    if path.len() == 1 {
                        let candidate = format!("{}.{}", file.package_name, member);
                        if self.types.contains_key(&candidate)
                            || self.alias_names.contains(&candidate)
                        {
                            return NominalTypeResolution::Resolved(candidate);
                        }
                        let imported_package_count =
                            file.dot_imports.len() + file.dot_external_imports.len();
                        if imported_package_count > 1 {
                            return NominalTypeResolution::Ambiguous;
                        }
                        if imported_package_count == 0 {
                            return if is_predeclared_go_type(member) {
                                NominalTypeResolution::ExternalOrPredeclared
                            } else {
                                NominalTypeResolution::Unresolved
                            };
                        }
                        let mut candidates: Vec<_> = file
                            .dot_imports
                            .iter()
                            .map(|package| format!("{package}.{member}"))
                            .filter(|candidate| {
                                self.types.contains_key(candidate)
                                    || self.alias_names.contains(candidate)
                            })
                            .collect();
                        candidates.sort_unstable();
                        candidates.dedup();
                        return match candidates.len() {
                            0 if !file.dot_external_imports.is_empty() => {
                                NominalTypeResolution::ExternalOrPredeclared
                            }
                            0 => NominalTypeResolution::Unresolved,
                            1 => NominalTypeResolution::Resolved(
                                candidates.pop().expect("one candidate"),
                            ),
                            _ => NominalTypeResolution::Ambiguous,
                        };
                    }
                    if path.len() != 2 {
                        return NominalTypeResolution::Unsupported;
                    }
                    let Some(qualifier) = path.first() else {
                        return NominalTypeResolution::Unresolved;
                    };
                    let imported_package_count = file.imports.get(qualifier).map_or(0, Vec::len)
                        + file.external_imports.get(qualifier).map_or(0, Vec::len);
                    if imported_package_count > 1 {
                        return NominalTypeResolution::Ambiguous;
                    }
                    if imported_package_count == 0 {
                        return NominalTypeResolution::Unresolved;
                    }
                    let mut candidates: Vec<_> = file
                        .imports
                        .get(qualifier)
                        .into_iter()
                        .flatten()
                        .map(|package| format!("{package}.{member}"))
                        .filter(|candidate| {
                            self.types.contains_key(candidate)
                                || self.alias_names.contains(candidate)
                        })
                        .collect();
                    candidates.sort_unstable();
                    candidates.dedup();
                    return match candidates.len() {
                        0 if file
                            .external_imports
                            .get(qualifier)
                            .is_some_and(|packages| !packages.is_empty()) =>
                        {
                            NominalTypeResolution::ExternalOrPredeclared
                        }
                        0 => NominalTypeResolution::Unresolved,
                        1 => NominalTypeResolution::Resolved(
                            candidates.pop().expect("one candidate"),
                        ),
                        _ => NominalTypeResolution::Ambiguous,
                    };
                }
                GoSourceTypeShape::Pointer(inner) | GoSourceTypeShape::Negated(inner) => {
                    current = *inner
                }
                GoSourceTypeShape::Generic { base, .. } => current = *base,
                GoSourceTypeShape::Compound {
                    kind: GoTypeCompoundKind::Parenthesized | GoTypeCompoundKind::Element,
                    children,
                } if children.len() == 1 => current = children[0],
                _ => return NominalTypeResolution::Unsupported,
            }
        }
    }

    fn is_empty_interface(&self, file: &GoFactFile, id: GoSourceTypeId) -> bool {
        let mut current = id;
        let mut seen = HashSet::default();
        loop {
            if !seen.insert(current) {
                return false;
            }
            match &file.facts.facts.types[current.index()].shape {
                GoSourceTypeShape::Named(name)
                    if name.path().len() == 1 && name.path()[0] == "any" =>
                {
                    return true;
                }
                GoSourceTypeShape::Interface {
                    has_named_children: false,
                    ..
                } => return true,
                GoSourceTypeShape::Compound {
                    kind: GoTypeCompoundKind::Parenthesized | GoTypeCompoundKind::Element,
                    children,
                } if children.len() == 1 => current = children[0],
                _ => return false,
            }
        }
    }

    fn type_token(&self, file: &GoFactFile, id: GoSourceTypeId) -> Option<String> {
        // Render directly into one buffer. Source type depth is unbounded;
        // recursive calls and a full String for every nested wrapper are not.
        enum Part<'a> {
            Type(GoSourceTypeId),
            Text(&'a str),
            Owned(String),
        }
        let mut pending = vec![Part::Type(id)];
        let mut output = String::new();
        while let Some(part) = pending.pop() {
            let current = match part {
                Part::Text(text) => {
                    output.push_str(text);
                    continue;
                }
                Part::Owned(text) => {
                    output.push_str(&text);
                    continue;
                }
                Part::Type(current) => current,
            };
            match &file.facts.facts.types[current.index()].shape {
                GoSourceTypeShape::Named(name) => {
                    let token = {
                        let path = name.path();
                        let member = path.last()?;
                        let candidate = self.resolve_type_id(file, current);
                        if let Some(candidate) = candidate {
                            resolve_alias_fqn(&self.aliases, &candidate)
                        } else {
                            let package = if path.len() == 1 {
                                let mut packages = file
                                    .dot_imports
                                    .iter()
                                    .chain(file.dot_external_imports.iter());
                                let package = packages.next();
                                (packages.next().is_none()).then_some(package).flatten()
                            } else if path.len() == 2 {
                                let qualifier = &path[0];
                                let mut packages =
                                    file.imports.get(qualifier).into_iter().flatten().chain(
                                        file.external_imports.get(qualifier).into_iter().flatten(),
                                    );
                                let package = packages.next();
                                (packages.next().is_none()).then_some(package).flatten()
                            } else {
                                None
                            };
                            if let Some(package) = package {
                                format!("{package}.{member}")
                            } else if path.len() == 1
                                && file.dot_imports.is_empty()
                                && file.dot_external_imports.is_empty()
                                && is_predeclared_go_type(member)
                            {
                                member.clone()
                            } else if path.len() == 1
                                && file.dot_imports.is_empty()
                                && file.dot_external_imports.is_empty()
                            {
                                // Preserve the established package-scoped
                                // token for an unresolved local name. This is
                                // not an import fallback: any present dot
                                // binding must be unique and known above.
                                format!("{}.{}", file.package_name, member)
                            } else {
                                return None;
                            }
                        }
                    };
                    output.push_str(&token);
                }
                GoSourceTypeShape::Pointer(inner) => {
                    output.push('*');
                    pending.push(Part::Type(*inner));
                }
                GoSourceTypeShape::Slice(inner) => {
                    output.push_str("[]");
                    pending.push(Part::Type(*inner));
                }
                GoSourceTypeShape::Array {
                    element,
                    length_text,
                    ..
                } => {
                    output.push('[');
                    output.push_str(length_text);
                    output.push(']');
                    pending.push(Part::Type(*element));
                }
                GoSourceTypeShape::Map { key, value } => {
                    output.push_str("map[");
                    pending.push(Part::Type(*value));
                    pending.push(Part::Text("]"));
                    pending.push(Part::Type(*key));
                }
                GoSourceTypeShape::Channel { direction, element } => {
                    output.push_str(match direction {
                        GoChannelDirection::Both => "chan ",
                        GoChannelDirection::Receive => "<-chan ",
                        GoChannelDirection::Send => "chan<- ",
                    });
                    pending.push(Part::Type(*element));
                }
                GoSourceTypeShape::Generic {
                    base,
                    argument_text,
                    ..
                } => {
                    // Preserve the prior named-child join, including its raw
                    // argument-list spelling. An uncaptured list is unknown.
                    pending.push(Part::Text(argument_text.as_deref()?));
                    pending.push(Part::Text("["));
                    pending.push(Part::Type(*base));
                }
                GoSourceTypeShape::Compound { children, .. } => {
                    if children.is_empty() {
                        return None;
                    }
                    for (ordinal, child) in children.iter().enumerate().rev() {
                        pending.push(Part::Type(*child));
                        if ordinal != 0 {
                            pending.push(Part::Text("|"));
                        }
                    }
                }
                GoSourceTypeShape::Negated(inner) => {
                    output.push('~');
                    pending.push(Part::Type(*inner));
                }
                GoSourceTypeShape::Struct { .. } => {
                    output.push_str("struct{");
                    pending.push(Part::Text("}"));
                    for field in file
                        .facts
                        .facts
                        .fields
                        .iter()
                        .filter(|field| field.owner == current)
                        .rev()
                    {
                        let tag = field.tag.as_ref()?;
                        pending.push(Part::Owned(format!("tag{tag:?};")));
                        pending.push(Part::Type(field.ty?));
                        let package = if go_identifier_is_exported(&field.name) {
                            ""
                        } else {
                            &file.package_name
                        };
                        pending.push(Part::Owned(format!(
                            "field({package:?},{:?},{})",
                            field.name, field.embedded
                        )));
                    }
                }
                GoSourceTypeShape::ImplicitArray { text, .. }
                | GoSourceTypeShape::Interface { text, .. }
                | GoSourceTypeShape::Opaque { text } => output.push_str(text.as_deref()?),
            }
        }
        Some(output)
    }

    fn method_key(
        &self,
        file: &GoFactFile,
        callable: &brokk_bifrost_core::analyzer::go_facts::GoCallableFact,
    ) -> Option<DeclaredMethod> {
        let identifier = callable.name.clone();
        if identifier.is_empty() {
            return None;
        }
        let name = package_scoped_name(&file.package_name, &identifier);
        let mut tokens = Vec::new();
        if let Some(parameters) = &callable.parameters {
            let types = parameters
                .iter()
                .map(|parameter| {
                    let ty = parameter.ty.and_then(|id| self.type_token(file, id))?;
                    Some(if parameter.variadic {
                        format!("...{ty}")
                    } else {
                        ty
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            tokens.push(format!("params({})", types.join(",")));
        }
        if callable.result.is_some() {
            let types = callable
                .results
                .iter()
                .map(|parameter| parameter.ty.and_then(|id| self.type_token(file, id)))
                .collect::<Option<Vec<_>>>()?;
            tokens.push(format!("results({})", types.join(",")));
        }
        Some(DeclaredMethod {
            key: MethodKey::new(name, Some(tokens.join(" "))),
            identifier,
        })
    }
}

fn resolve_alias_fqn(aliases: &HashMap<String, String>, fqn: &str) -> String {
    let mut current = fqn.to_string();
    let mut seen = HashSet::default();
    while seen.insert(current.clone()) {
        let Some(next) = aliases.get(&current) else {
            break;
        };
        current = next.clone();
    }
    current
}

fn interface_promoted_methods(
    types: &HashMap<String, GoTypeInfo>,
    embedded: &[EmbeddedType],
) -> MethodSet {
    let mut promoted = MethodSet {
        methods: HashSet::default(),
    };
    let mut stack: Vec<_> = embedded
        .iter()
        .map(|embedded| embedded.fqn.clone())
        .collect();
    let mut seen = HashSet::default();
    while let Some(fqn) = stack.pop() {
        if !seen.insert(fqn.clone()) {
            continue;
        }
        let Some(info) = types.get(&fqn) else {
            continue;
        };
        promoted.extend(&info.method_set);
        stack.extend(info.embedded.iter().map(|embedded| embedded.fqn.clone()));
    }
    promoted
}

/// The name Go compares when it looks a field or method up: an unexported
/// identifier belongs to the package that declares it.
fn package_scoped_name(package: &str, identifier: &str) -> String {
    if go_identifier_is_exported(identifier) {
        identifier.to_string()
    } else {
        format!("{package}.{identifier}")
    }
}

/// A method a struct gets from a type it embeds.
struct PromotedMethod<'a> {
    key: MethodKey,
    /// The embedded type that answers the method: the struct that declares it,
    /// or the embedded interface whose method set contains it.
    provider: &'a GoTypeInfo,
}

/// How one nesting level of a struct reaches an embedded type.
struct EmbeddingRoute {
    ambiguous: bool,
}

/// Every method that `info` promotes from the types it embeds.
///
/// Go looks a selector up by name alone. The shallowest level that has the
/// name decides it, whether that level holds a field or a method, and whatever
/// the method's signature or receiver form is. Two holders at that level make
/// the name ambiguous, and then nothing is promoted. So this walk settles each
/// name once, level by level, and callers derive the method set of `*S` and the
/// dispatch targets from the same answer.
///
/// Known limitation (#22969): a name that the index cannot see neither ties with
/// a visible name nor hides one. That covers embedded types outside the
/// workspace, such as `io.Closer`, and the fields and methods that a type such
/// as `type Local io.Closer` takes from the type it is declared from. A struct
/// that embeds both `io.Closer` and a visible type with `Close` is reported as
/// having `Close`, although Go calls it ambiguous.
fn struct_promoted_methods<'a>(
    types: &'a HashMap<String, GoTypeInfo>,
    info: &'a GoTypeInfo,
) -> Vec<PromotedMethod<'a>> {
    let mut settled_names = info.field_names.clone();
    settled_names.extend(
        info.declared_methods
            .iter()
            .map(|method| method.key.name.clone()),
    );
    let mut promoted = Vec::new();
    let mut seen: HashSet<&str> = HashSet::default();
    let mut level: HashMap<&str, EmbeddingRoute> = HashMap::default();
    enqueue_embedded(&mut level, info, false);
    while !level.is_empty() {
        // `None` marks a name that this level holds but does not promote.
        let mut found: HashMap<String, Option<PromotedMethod>> = HashMap::default();
        let mut next_level = HashMap::default();
        for (fqn, route) in level {
            // A type already met at a shallower level settled all its names
            // there, which also ends the walk on an embedding cycle.
            if !seen.insert(fqn) {
                continue;
            }
            let Some(provider) = types.get(fqn) else {
                continue;
            };
            let keys: HashSet<MethodKey> = match provider.kind {
                GoTypeKind::Interface => {
                    let mut methods = interface_promoted_methods(types, &provider.embedded);
                    methods.extend(&provider.method_set);
                    methods.methods
                }
                GoTypeKind::Concrete => {
                    enqueue_embedded(&mut next_level, provider, route.ambiguous);
                    provider
                        .declared_methods
                        .iter()
                        .map(|method| method.key.clone())
                        .collect()
                }
            };
            for key in keys {
                found
                    .entry(key.name.clone())
                    .and_modify(|holder| *holder = None)
                    .or_insert_with(|| {
                        (!route.ambiguous).then_some(PromotedMethod { key, provider })
                    });
            }
            for name in &provider.field_names {
                found.insert(name.clone(), None);
            }
        }
        for (name, holder) in found {
            if settled_names.insert(name) {
                promoted.extend(holder);
            }
        }
        level = next_level;
    }
    promoted
}

/// Add the types `info` embeds to a nesting level. A type that one level
/// reaches twice is ambiguous there, and so is everything it embeds.
fn enqueue_embedded<'a>(
    level: &mut HashMap<&'a str, EmbeddingRoute>,
    info: &'a GoTypeInfo,
    ambiguous: bool,
) {
    for embedded in &info.embedded {
        level
            .entry(&embedded.fqn)
            .and_modify(|route| route.ambiguous = true)
            .or_insert(EmbeddingRoute { ambiguous });
    }
}

/// Drop each ancestor that another ancestor already leads to.
///
/// Two interfaces with the same method set are ancestors of each other. Neither
/// one drops the other, or a type that satisfies both would lose both.
fn prune_transitive_ancestors(direct_ancestors: &mut HashMap<String, Vec<CodeUnit>>) {
    let snapshot = direct_ancestors.clone();
    for (from, ancestors) in direct_ancestors {
        ancestors.retain(|ancestor| {
            !snapshot.get(from).is_some_and(|siblings| {
                siblings.iter().any(|middle| {
                    middle != ancestor
                        && snapshot
                            .get(&middle.fq_name())
                            .is_some_and(|middle_ancestors| middle_ancestors.contains(ancestor))
                        && !snapshot
                            .get(&ancestor.fq_name())
                            .is_some_and(|its_ancestors| its_ancestors.contains(middle))
                })
            })
        });
    }
}

fn rebuild_direct_descendants(
    direct_ancestors: &HashMap<String, Vec<CodeUnit>>,
    units_by_fqn: &HashMap<String, CodeUnit>,
) -> HashMap<String, HashSet<CodeUnit>> {
    let mut direct_descendants: HashMap<String, HashSet<CodeUnit>> = HashMap::default();
    for (from_fqn, ancestors) in direct_ancestors {
        let Some(from) = units_by_fqn.get(from_fqn) else {
            continue;
        };
        for ancestor in ancestors {
            direct_descendants
                .entry(ancestor.fq_name())
                .or_default()
                .insert(from.clone());
        }
    }
    direct_descendants
}

fn method_set_satisfies(candidate: &MethodSet, required: &MethodSet) -> bool {
    candidate.satisfies_with(required, |candidate, required| candidate == required)
}

/// Every method key each type answers, and the declaration that answers it.
///
/// This is the *dispatch* surface. Its keys follow the same rule as
/// [`GoTypeInfo::method_set`]: a method with a pointer receiver counts, because
/// `*T` has it and that declaration runs when the interface method is called.
///
/// A key a struct does not declare is answered by the embedded method that
/// [`struct_promoted_methods`] selects.
///
/// `None` marks a key that a struct answers through an embedded interface. The
/// struct has the method, but the interface's declaration has no body to run.
fn dispatch_member_units(
    types: &HashMap<String, GoTypeInfo>,
) -> HashMap<String, HashMap<MethodKey, Option<GoMemberFamilyEdge>>> {
    types
        .iter()
        .map(|(fqn, info)| {
            let mut units = HashMap::default();
            match info.kind {
                GoTypeKind::Interface => {
                    for key in &info.method_set.methods {
                        if let Some(member) = interface_member(types, info, key) {
                            units.insert(key.clone(), Some(member));
                        }
                    }
                }
                GoTypeKind::Concrete => {
                    for (key, member) in &info.method_units {
                        units.insert(key.clone(), Some(family_edge(info, member)));
                    }
                    for promoted in struct_promoted_methods(types, info) {
                        let PromotedMethod { key, provider, .. } = promoted;
                        match provider.kind {
                            GoTypeKind::Interface => {
                                units.insert(key, None);
                            }
                            GoTypeKind::Concrete => {
                                if let Some(member) = provider.method_units.get(&key) {
                                    let edge = family_edge(provider, member);
                                    units.insert(key, Some(edge));
                                }
                            }
                        }
                    }
                }
            }
            (fqn.clone(), units)
        })
        .collect()
}

fn family_edge(owner: &GoTypeInfo, member: &CodeUnit) -> GoMemberFamilyEdge {
    GoMemberFamilyEdge {
        member: member.clone(),
        owner: owner.unit.clone(),
    }
}

/// The declaration that answers `key` on an interface: its own, or the one at
/// the nearest level of the interfaces it embeds. An interface reached through
/// several embeddings is one declaration. `None` when two different interfaces
/// declare the method at the same level, because neither is *the* declaration.
fn interface_member(
    types: &HashMap<String, GoTypeInfo>,
    interface: &GoTypeInfo,
    key: &MethodKey,
) -> Option<GoMemberFamilyEdge> {
    let mut seen: HashSet<&str> = HashSet::default();
    let mut level = vec![interface];
    while !level.is_empty() {
        let mut found = level
            .iter()
            .filter_map(|info| Some(family_edge(info, info.method_units.get(key)?)));
        if let Some(member) = found.next() {
            return found.next().is_none().then_some(member);
        }
        let mut next_level = Vec::new();
        for embedded in level.iter().flat_map(|info| &info.embedded) {
            if seen.insert(&embedded.fqn)
                && let Some(info) = types.get(&embedded.fqn)
            {
                next_level.push(info);
            }
        }
        level = next_level;
    }
    None
}

/// Record the member-level family of one satisfying (concrete type,
/// interface) pair, in both directions from the same pass.
///
/// The pair contributes edges only when the concrete type's dispatch surface
/// answers *every* method the interface requires, which is the same covering
/// condition [`method_set_satisfies`] states for types, evaluated over the
/// dispatch surface. Each edge then joins the declaration that requires the
/// key to the declaration that answers it: two declarations whose method keys
/// -- name plus resolved parameter and result type tokens -- are equal. A key
/// answered through an embedded interface counts toward covering, but gets no
/// edge.
fn record_member_family(
    member_implements: &mut HashMap<String, Vec<GoMemberFamilyEdge>>,
    member_implemented_by: &mut HashMap<String, Vec<GoMemberFamilyEdge>>,
    required: &MethodSet,
    interface_dispatch: &HashMap<MethodKey, Option<GoMemberFamilyEdge>>,
    concrete_dispatch: &HashMap<MethodKey, Option<GoMemberFamilyEdge>>,
) {
    if !required
        .methods
        .iter()
        .all(|key| concrete_dispatch.contains_key(key))
    {
        return;
    }
    for key in &required.methods {
        let (Some(Some(declared)), Some(Some(implementor))) =
            (interface_dispatch.get(key), concrete_dispatch.get(key))
        else {
            continue;
        };
        member_implements
            .entry(implementor.member.fq_name())
            .or_default()
            .push(declared.clone());
        member_implemented_by
            .entry(declared.member.fq_name())
            .or_default()
            .push(implementor.clone());
    }
}

fn record_structural_relation(
    direct_ancestors: &mut HashMap<String, Vec<CodeUnit>>,
    #[cfg(any(test, feature = "test-support"))] relations: &mut Vec<TypeRelation>,
    from: &CodeUnit,
    to: &CodeUnit,
) {
    let ancestors = direct_ancestors.entry(from.fq_name()).or_default();
    if !ancestors.contains(to) {
        ancestors.push(to.clone());
    }
    #[cfg(any(test, feature = "test-support"))]
    relations.push(TypeRelation {
        from: from.clone(),
        to: to.clone(),
        kind: TypeRelationKind::StructuralSatisfaction,
    });
}
