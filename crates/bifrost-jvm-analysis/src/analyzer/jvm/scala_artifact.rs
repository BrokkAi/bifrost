use crate::analyzer::jvm::parent_index;

use crate::analyzer::jvm::restrict_effective_visibility;

use crate::analyzer::jvm::take_artifact_record as take_record;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner;

use brokk_bifrost_jvm::scala::declarations::parse_scala_file;

use crate::analyzer::scala::language;

use brokk_bifrost_jvm::scala::scala_normalize_full_name;

use crate::analyzer::jvm::scala_owner_inventory::{
    ScalaArtifactAlias, ScalaInventoryInputs, ScalaOwnerSide, ScalaSignatureScope,
    attach_scala_owner_inventories,
};

use crate::analyzer::jvm::scala_collection_contracts::{
    ScalaArtifactTypeScope, publishes_collection_receiver, scala_artifact_type_scope,
    scala_standard_collection_contracts,
};
#[cfg(test)]
use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactPackProducer;

use brokk_bifrost_analysis::analyzer::semantic_model::AmbientUseRole;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProducerLimits;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProduction;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::CollectionFlowFact;

use brokk_bifrost_analysis::analyzer::semantic_model::CollectionFlowsPayload;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExactArtifact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ExternalArtifactKind;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyFact;

use brokk_bifrost_analysis::analyzer::semantic_model::HierarchyKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Locator;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::MemberIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnostic;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::ReceiverFact;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

use brokk_bifrost_analysis::analyzer::semantic_model::Visibility;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::member_declaration_id;

use brokk_bifrost_semantic_model::analyzer::semantic_model::producer::read_exact_artifact_while;

use brokk_bifrost_semantic_model::analyzer::semantic_model::identity::type_declaration_id;

use brokk_bifrost_core::analyzer::parsed_file::ParsedFile;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::scala_facts::{
    ScalaDeclarationKind, ScalaDeclarationSourceFact, ScalaDeclarationVisibility,
};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_jvm::scala::ambient_use::scala_declaration_ambient_use;
use brokk_bifrost_jvm::scala::declarations::scala_class_parameter_field_keyword;
use brokk_bifrost_jvm::scala::graph::syntax::{
    ScalaCallableRole, ScalaCallableSourceAlternative, ScalaTypeExpressionPath,
    scala_extension_receiver,
};
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, Default)]
pub struct ScalaSourceJarPackProducer;

brokk_bifrost_semantic_model::implement_external_artifact_pack_producer!(
    ScalaSourceJarPackProducer,
    produce
);

impl ScalaSourceJarPackProducer {
    /// Name-only extraction uses the same recoverable declaration walk as workspace files.
    /// Body and signature errors do not reject an otherwise named declaration.
    #[cfg(test)]
    pub(crate) fn parse_names(&self, source: &str) -> (tree_sitter::Tree, ParsedFile) {
        let tree = crate::analyzer::jvm::parse_source_tree(
            language::LANGUAGE.into(),
            source,
            "scala inventory grammar",
        )
        .expect("source parser returns a tree");
        let file = ProjectFile::new(std::env::temp_dir(), "inventory.scala");
        let parsed = parse_scala_file(&file, source, &tree);
        (tree, parsed)
    }

    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::ScalaSourceJar {
            return ArtifactProduction::failed(
                ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.kind".to_owned(),
                    location: None,
                    declaration: None,
                    message: "Scala producer requires a Scala source JAR artifact".to_owned(),
                },
                limits,
            );
        }
        let artifact = match read_exact_artifact_while(&request.path, limits, || {
            cancellation.is_some_and(CancellationToken::is_cancelled)
        }) {
            Ok(artifact) => artifact,
            Err(diagnostic) => return ArtifactProduction::failed(diagnostic, limits),
        };
        self.produce_loaded_artifact(request, limits, cancellation, &artifact)
    }

    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> ArtifactProduction {
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut semantic_loss = false;
        let mut duplicate_declaration = false;
        let entries = match crate::analyzer::jvm::source_archive_entries(
            artifact,
            &[".scala"],
            "scala",
            usize::MAX,
            limits,
            cancellation,
            &mut diagnostics,
            |_| semantic_loss = true,
        ) {
            Ok(entries) => entries,
            Err(production) => return *production,
        };

        let mut types = Vec::new();
        let mut members = Vec::new();
        let mut extension_surfaces = Vec::new();
        let mut type_scopes = Vec::new();
        let mut hidden_types = Vec::new();
        let mut hidden_members = Vec::new();
        let mut additional_members = Vec::new();
        let mut owner_sides = Vec::new();
        let mut aliases = Vec::new();
        let mut signature_scopes = Vec::new();
        let mut constructor_names_by_owner = HashMap::default();
        let standard_library_artifact = is_scala_standard_library_artifact(request);
        let mut remaining_records = limits.max_records;
        let mut record_limit_hit = false;
        for (entry_name, source) in entries {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return brokk_bifrost_semantic_model::analyzer::semantic_model::producer::failed_artifact_production(
                    "artifact.cancelled",
                    "Scala archive production was cancelled",
                    limits,
                );
            }
            if remaining_records == 0 {
                record_limit_hit = true;
                break;
            }
            let Some(parsed) = parse_source_entry(&entry_name, &source, &mut diagnostics) else {
                semantic_loss = true;
                continue;
            };
            let mut entry_facts = scala_entry_facts(
                &entry_name,
                &source,
                &parsed,
                &mut remaining_records,
                &mut record_limit_hit,
                &mut diagnostics,
                &mut semantic_loss,
                &mut duplicate_declaration,
                standard_library_artifact,
            );
            types.append(&mut entry_facts.types);
            members.append(&mut entry_facts.members);
            extension_surfaces.append(&mut entry_facts.extension_surfaces);
            type_scopes.append(&mut entry_facts.type_scopes);
            hidden_types.append(&mut entry_facts.hidden_types);
            hidden_members.append(&mut entry_facts.hidden_members);
            additional_members.append(&mut entry_facts.additional_members);
            owner_sides.append(&mut entry_facts.owner_sides);
            aliases.append(&mut entry_facts.aliases);
            signature_scopes.append(&mut entry_facts.signature_scopes);
            for (owner, name) in entry_facts.constructor_names_by_owner {
                if let Some(previous) = constructor_names_by_owner.insert(owner, name.clone()) {
                    debug_assert_eq!(previous, name);
                }
            }
        }
        // A non-API primary constructor is still the class's constructor; the
        // implicit one is synthesized only for a class that declares none.
        let owners_with_constructors = members
            .iter()
            .chain(&additional_members)
            .filter(|member| member.member_kind == MemberKind::Constructor)
            .map(|member| member.owner.clone())
            .collect::<brokk_bifrost_core::hash::HashSet<_>>();
        for (owner, name) in constructor_names_by_owner {
            if owners_with_constructors.contains(&owner) {
                continue;
            }
            if !take_record(&mut remaining_records, &mut record_limit_hit) {
                break;
            }
            let fact = types
                .iter()
                .find(|fact| fact.id == owner)
                .expect("constructor owner was produced with its source type");
            members.push(empty_constructor_fact(fact, name));
        }
        let mut collection_flows = Vec::new();
        let mut type_ids = brokk_bifrost_core::hash::HashSet::default();
        let mut member_ids = brokk_bifrost_core::hash::HashSet::default();
        let source_ambiguous = duplicate_declaration
            || types
                .iter()
                .chain(&hidden_types)
                .any(|fact| !type_ids.insert(&fact.id))
            || members
                .iter()
                .chain(&additional_members)
                .chain(&hidden_members)
                .any(|fact| !member_ids.insert(&fact.id));
        semantic_loss |= source_ambiguous;
        // Owners whose published members this producer did not read from one
        // declaration's source, so their inventory stays open.
        let mut synthesized_owners = brokk_bifrost_core::hash::HashSet::default();
        if standard_library_artifact && !source_ambiguous {
            let products = scala_standard_collection_contracts(
                &types,
                &members,
                &type_scopes,
                &mut diagnostics,
            );
            semantic_loss |= products.semantic_loss;
            for member in &mut members {
                if products.complete_families.contains(&member.id) {
                    member.callable_family_complete = true;
                }
            }
            for member in products.members {
                if !take_record(&mut remaining_records, &mut record_limit_hit) {
                    break;
                }
                synthesized_owners.insert(member.owner.clone());
                members.push(member);
            }
            collection_flows = products.flows;
        }
        // One name declared both inside and outside the API projection (a
        // public class with a non-API companion) is one owner whose hidden
        // side is not enumerated.
        let published_ids = types
            .iter()
            .map(|fact| fact.id.as_str())
            .collect::<brokk_bifrost_core::hash::HashSet<_>>();
        synthesized_owners.extend(
            hidden_types
                .iter()
                .filter(|fact| published_ids.contains(fact.id.as_str()))
                .map(|fact| fact.id.clone()),
        );
        semantic_loss |= !synthesized_owners.is_empty();
        let mut hidden_ids = brokk_bifrost_core::hash::HashSet::default();
        semantic_loss |= hidden_types.iter().any(|fact| !hidden_ids.insert(&fact.id));
        let mut unexposed_member_ids = brokk_bifrost_core::hash::HashSet::default();
        semantic_loss |= members
            .iter()
            .chain(&additional_members)
            .chain(&hidden_members)
            .any(|fact| !unexposed_member_ids.insert(&fact.id));
        let mut additional_by_owner = HashMap::<String, Vec<MemberFact>>::default();
        for member in additional_members {
            additional_by_owner
                .entry(member.owner.clone())
                .or_default()
                .push(member);
        }
        attach_scala_owner_inventories(
            ScalaInventoryInputs {
                types: &mut types,
                members: &mut members,
                hidden_types: &hidden_types,
                hidden_members: &hidden_members,
                additional_members: additional_by_owner,
                sides: &owner_sides,
                aliases: &aliases,
                signature_scopes: &signature_scopes,
                synthesized_owners: &synthesized_owners,
            },
            || take_record(&mut remaining_records, &mut record_limit_hit),
        );
        semantic_loss |= types.iter().any(|fact| {
            fact.jvm_inventory.as_ref().is_none_or(|inventory| {
                !inventory.callables_complete
                    || !inventory.values_complete
                    || !inventory.types_complete
                    || !inventory.supertypes_complete
            })
        });
        if record_limit_hit {
            semantic_loss = true;
            for inventory in types
                .iter_mut()
                .filter_map(|fact| fact.jvm_inventory.as_mut())
            {
                inventory.callables_complete = false;
                inventory.values_complete = false;
                inventory.types_complete = false;
            }
            diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    limits.max_records
                ),
            );
        }
        apply_extension_surfaces(&mut types, extension_surfaces);
        types.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        let mut type_ids = brokk_bifrost_core::hash::HashSet::default();
        if types.iter().any(|fact| !type_ids.insert(&fact.id)) {
            semantic_loss = true;
        }
        members.sort_unstable_by(|left, right| {
            (&left.owner, &left.name, &left.id).cmp(&(&right.owner, &right.name, &right.id))
        });
        let mut member_ids = brokk_bifrost_core::hash::HashSet::default();
        let duplicate_members = members.iter().any(|fact| !member_ids.insert(&fact.id));
        semantic_loss |= duplicate_members;
        if duplicate_members {
            for member in &mut members {
                member.callable_family_complete = false;
            }
            collection_flows.clear();
        }
        finish_production(
            request,
            artifact.sha256(),
            types,
            members,
            collection_flows,
            diagnostics,
            semantic_loss,
        )
    }
}

fn parse_source_entry(
    entry_name: &str,
    source: &str,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<ParsedScalaEntry> {
    let Some(tree) = crate::analyzer::jvm::parse_source_tree(
        language::LANGUAGE.into(),
        source,
        "tree-sitter Scala language must load",
    ) else {
        diagnostics.warning(
            super::producer_codes::SCALA_SOURCE_PARSE.code,
            Some(entry_name.to_owned()),
            "Scala source entry could not be parsed",
        );
        return None;
    };
    if tree.root_node().has_error() {
        diagnostics.warning(
            super::producer_codes::SCALA_SOURCE_PARSE.code,
            Some(entry_name.to_owned()),
            "Scala source entry contains unsupported or malformed syntax",
        );
        return None;
    }
    let synthetic_file = ProjectFile::new(std::env::temp_dir(), "external.scala");
    let parsed = parse_scala_file(&synthetic_file, source, &tree);
    Some(ParsedScalaEntry { parsed, tree })
}

struct ParsedScalaEntry {
    parsed: ParsedFile,
    tree: tree_sitter::Tree,
}

struct ScalaEntryFacts {
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    /// Declarations outside the API projection, which bind names and supply
    /// inherited terms to inventories but are not published.
    hidden_types: Vec<TypeFact>,
    hidden_members: Vec<MemberFact>,
    /// Non-API members of published owners.
    additional_members: Vec<MemberFact>,
    owner_sides: Vec<ScalaOwnerSide>,
    aliases: Vec<ScalaArtifactAlias>,
    signature_scopes: Vec<ScalaSignatureScope>,
    extension_surfaces: Vec<(Vec<String>, String)>,
    type_scopes: Vec<ScalaArtifactTypeScope>,
    constructor_names_by_owner: HashMap<String, String>,
}

#[allow(clippy::too_many_arguments)] // Entry extraction carries independent diagnostic and loss state.
fn scala_entry_facts(
    entry_name: &str,
    source: &str,
    entry: &ParsedScalaEntry,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
    semantic_loss: &mut bool,
    duplicate_declaration: &mut bool,
    standard_library_artifact: bool,
) -> ScalaEntryFacts {
    let tree = &entry.tree;
    let parsed = &entry.parsed;
    if duplicate_type_siblings(tree.root_node(), source, Some(parsed)) {
        *semantic_loss = true;
        *duplicate_declaration = true;
    }
    let parent_by_child = parent_index(parsed);
    let canonical = parsed
        .source_facts
        .as_ref()
        .expect("Scala primary source facts");
    let facts = canonical
        .scala
        .as_ref()
        .expect("Scala declaration properties");
    let facts_by_declaration = facts
        .declarations
        .iter()
        .map(|fact| (fact.declaration, fact))
        .collect::<HashMap<_, _>>();
    let mut source_facts = HashMap::default();
    for (source, unit) in &parsed.source_declaration_units {
        let fact = facts_by_declaration
            .get(source)
            .expect("Scala declaration bridge has source facts");
        match source_facts.entry(unit) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(*fact);
            }
            std::collections::hash_map::Entry::Occupied(_) => {
                // This projection reads only one source declaration per unit.
                // Any other occurrence, including an overload, stays open.
                *semantic_loss = true;
                *duplicate_declaration = true;
            }
        }
    }
    let mut declarations = parsed.declarations().iter().collect::<Vec<_>>();
    declarations.sort_unstable_by_key(|unit| unit.fq_name());
    let mut types = Vec::new();
    let mut type_index_by_name = HashMap::default();
    let mut type_ids = HashMap::default();
    let mut type_kinds = HashMap::default();
    let mut type_parameters_by_declaration = HashMap::default();
    let mut constructor_names_by_owner = HashMap::default();
    // Only the standard library publishes collection contracts; every
    // artifact resolves the names its owner inventories read.
    let mut type_scopes = Vec::new();
    let mut hidden_types = Vec::<TypeFact>::new();
    let mut hidden_index_by_name = HashMap::default();
    let mut declaration_sides = brokk_bifrost_core::hash::HashSet::default();
    let mut published_owners = brokk_bifrost_core::hash::HashSet::default();
    let mut owner_sides = Vec::<ScalaOwnerSide>::new();
    let mut side_by_declaration = HashMap::default();
    let mut aliases = Vec::new();
    let mut signature_scopes = Vec::new();
    let mut top_level_scopes = HashMap::<CodeUnit, ScalaArtifactTypeScope>::default();
    let is_top_level = |declaration: &CodeUnit| {
        parent_by_child
            .get(declaration)
            .is_none_or(|parent| !parent.is_class())
    };
    let same_unit = declarations
        .iter()
        .filter(|declaration| declaration.is_class() && is_top_level(declaration))
        .map(|declaration| {
            (
                declaration.identifier().to_owned(),
                scala_normalize_full_name(&declaration.fq_name()),
            )
        })
        .collect::<HashMap<_, _>>();
    // Simple names a nested template may bind instead of a unit-level one:
    // nested types and aliases, every declared type parameter, and the names
    // nested imports bring in. Signature types spelling one stay as written.
    let mut shadowed = brokk_bifrost_core::hash::HashSet::default();
    let mut shadows_all = false;
    for declaration in &declarations {
        if (declaration.is_class() || parsed.type_aliases.contains(*declaration))
            && !is_top_level(declaration)
        {
            shadowed.insert(declaration.identifier().to_owned());
        }
        if let Some(generic) = source_facts
            .get(declaration)
            .and_then(|fact| fact.generic_owner.as_ref())
        {
            shadowed.extend(generic.type_parameters.iter().cloned());
        }
    }
    for import in &parsed.imports {
        if import
            .path
            .as_ref()
            .is_none_or(|path| path.lexical_scopes.is_empty())
        {
            continue;
        }
        match &import.identifier {
            Some(bound) if !import.is_wildcard => {
                shadowed.insert(bound.clone());
            }
            _ => shadows_all = true,
        }
    }
    for declaration in declarations
        .iter()
        .copied()
        .filter(|declaration| declaration.is_class() || parsed.type_aliases.contains(*declaration))
    {
        let effective = effective_visibility(&source_facts, declaration, &parent_by_child);
        let Some(range) = parsed
            .ranges
            .get(declaration)
            .and_then(|ranges| ranges.first())
        else {
            *semantic_loss = true;
            continue;
        };
        let Some(node) = tree
            .root_node()
            .descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            *semantic_loss = true;
            continue;
        };
        let declaration_source = source_facts
            .get(&declaration)
            .expect("Scala artifact declaration has primary source facts");
        let lexical_package = declaration_source
            .lexical_prefixes
            .last()
            .map(String::as_str)
            .unwrap_or("");
        if declaration.package_name() != lexical_package {
            // The shared walker can carry a braced package into the next
            // sibling block. Do not publish a type under that wrong package.
            *semantic_loss = true;
            *duplicate_declaration = true;
            continue;
        }
        let visibility = effective.unwrap_or_else(|| declared_visibility(declaration_source));
        let name = scala_normalize_full_name(&declaration.fq_name());
        let type_kind = scala_type_kind(
            declaration_source.kind,
            parsed.type_aliases.contains(declaration),
        );
        if !declaration_sides.insert((
            name.clone(),
            type_kind == TypeKind::Module,
            effective.is_some(),
        )) {
            *semantic_loss = true;
            *duplicate_declaration = true;
        }
        let type_id = type_declaration_id(TypeIdentity {
            ecosystem: "jvm",
            name: &name,
        });
        let generic_facts = declaration_source.generic_owner.as_ref();
        let type_parameters = generic_facts
            .map(|facts| facts.type_parameters.clone())
            .unwrap_or_default();
        let hierarchy = generic_facts
            .map(|facts| {
                facts
                    .supertypes
                    .iter()
                    .map(|supertype| HierarchyFact {
                        hierarchy_kind: HierarchyKind::Extends,
                        target: scala_type_ref(supertype, &type_parameters),
                        declaration_ordinal: None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        type_ids.insert(declaration.clone(), type_id.clone());
        type_kinds.insert(declaration.clone(), type_kind);
        if effective.is_some() && matches!(type_kind, TypeKind::Class | TypeKind::Enum) {
            constructor_names_by_owner.insert(type_id.clone(), declaration.identifier().to_owned());
        }
        type_parameters_by_declaration.insert(declaration.clone(), type_parameters.clone());
        let is_alias = parsed.type_aliases.contains(declaration);
        // Alias targets are not emitted in TypeFact by this producer.
        *semantic_loss |= is_alias;
        let scope = is_top_level(declaration).then(|| {
            scala_artifact_type_scope(
                name.clone(),
                declaration,
                node,
                source,
                parsed,
                type_kind == TypeKind::Module,
                generic_facts
                    .map(|facts| facts.supertypes.clone())
                    .unwrap_or_default(),
                &declaration_source.lexical_prefixes,
                &same_unit,
            )
        });
        let enclosing_scope = std::iter::successors(Some(declaration), |candidate| {
            parent_by_child.get(*candidate)
        })
        .find(|candidate| is_top_level(candidate))
        .and_then(|top_level| top_level_scopes.get(top_level))
        .or(scope.as_ref())
        .cloned();
        if let Some(scope) = &enclosing_scope {
            signature_scopes.push(ScalaSignatureScope {
                owner_id: type_id.clone(),
                scope: scope.clone(),
                shadowed: shadowed.clone(),
                shadows_all,
            });
        }
        if let Some(scope) = &scope
            && !is_alias
        {
            top_level_scopes.insert(declaration.clone(), scope.clone());
        }
        if is_alias {
            // A nested alias such as `Predef.String` is read in its top-level
            // template's scope only when it names a qualified path, which a
            // member of that template cannot shadow by a simple name.
            let alias_scope = if is_top_level(declaration) {
                scope
            } else {
                enclosing_scope.filter(|_| {
                    declaration_source
                        .type_alias_path
                        .as_ref()
                        .is_some_and(|target| target.len() > 1)
                })
            };
            if let (Some(scope), Some(target)) = (alias_scope, &declaration_source.type_alias_path)
            {
                aliases.push(ScalaArtifactAlias {
                    name: name.clone(),
                    target: target.clone(),
                    scope,
                });
            }
        } else {
            if standard_library_artifact
                && effective.is_some()
                && let Some(scope) = &scope
            {
                type_scopes.push(scope.clone());
            }
            if let Some(parent) = parent_by_child
                .get(declaration)
                .and_then(|parent| side_by_declaration.get(parent))
            {
                // A nested type is not enumerated, and an object or a case
                // class nested in a template is also a term of it.
                let parent: &mut ScalaOwnerSide = &mut owner_sides[*parent];
                parent.declares_types = true;
                parent.terms_open |= type_kind == TypeKind::Module
                    || declaration_source.is_case_class
                    || matches!(
                        scala_declaration_ambient_use(node),
                        Some(AmbientUseRole::Implicit | AmbientUseRole::Given)
                    );
            }
            side_by_declaration.insert(declaration.clone(), owner_sides.len());
            owner_sides.push(ScalaOwnerSide {
                owner_id: type_id.clone(),
                module: type_kind == TypeKind::Module,
                terms_open: declaration_source.is_case_class
                    || declaration_source.is_enum
                    || type_kind == TypeKind::Enum
                    || declares_export(node),
                declares_types: false,
                scope,
            });
        }
        let fact = TypeFact {
            type_parameter_kinds: Vec::new(),
            alias_target: None,
            tuple_fields: None,
            implemented_traits_complete: false,
            generic_trait_impls_complete: false,
            jvm_inventory: None,
            jvm_hierarchy_only: None,
            type_parameter_defaults: Vec::new(),
            implemented_traits: Vec::new(),
            generic_trait_impls: Vec::new(),
            runtime_bases: None,
            ambient_use: scala_declaration_ambient_use(node),
            id: type_id,
            name,
            type_kind,
            visibility,
            is_abstract: type_kind == TypeKind::Trait || declaration_source.is_explicitly_abstract,
            is_final: None,
            is_sealed: declaration_source.is_sealed,
            callable_surface_complete: false,
            has_explicit_type_terms: false,
            type_parameters,
            type_parameter_constraints: Vec::new(),
            enclosing_type_parameters: Vec::new(),
            declaration_type_parameter_bounds: None,
            underlying_type: None,
            value_semantics: None,
            embedded_types: Vec::new(),
            hierarchy,
            aliases: Vec::new(),
            extension_surfaces: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: Locator::Source {
                path: entry_name.to_owned(),
                symbol: Some(declaration.fq_name()),
            },
        };
        let (owners, index_by_name) = if effective.is_some() {
            published_owners.insert(declaration.clone());
            (&mut types, &mut type_index_by_name)
        } else {
            (&mut hidden_types, &mut hidden_index_by_name)
        };
        if let Some(&existing_index) = index_by_name.get(&fact.name) {
            let existing: &mut TypeFact = &mut owners[existing_index];
            // A class/object companion pair shares a published identity. Two
            // declarations on the same side are ambiguous source input.
            if (existing.type_kind == TypeKind::Module) == (fact.type_kind == TypeKind::Module) {
                *semantic_loss = true;
                *duplicate_declaration = true;
            }
            let ambient_use = weaker_ambient_use(existing.ambient_use, fact.ambient_use);
            if existing.type_kind == TypeKind::Module && fact.type_kind != TypeKind::Module {
                *existing = fact;
            }
            existing.ambient_use = ambient_use;
            continue;
        }
        if effective.is_some() && !take_record(remaining_records, record_limit_hit) {
            break;
        }
        index_by_name.insert(fact.name.clone(), owners.len());
        owners.push(fact);
    }

    let mut members = Vec::new();
    let mut hidden_members = Vec::new();
    let mut additional_members = Vec::new();
    let mut extension_surfaces = Vec::new();
    for declaration in declarations.into_iter().filter(|declaration| {
        (declaration.is_function() || declaration.is_field())
            && !parsed.type_aliases.contains(*declaration)
    }) {
        let Some(owner) = parent_by_child.get(declaration) else {
            *semantic_loss = true;
            continue;
        };
        let Some(owner_id) = type_ids.get(owner) else {
            *semantic_loss = true;
            continue;
        };
        let side = side_by_declaration.get(owner).copied();
        let mut open_side = || {
            if let Some(side) = side {
                owner_sides[side].terms_open = true;
            }
        };
        let effective = effective_visibility(&source_facts, declaration, &parent_by_child);
        let owner_published = published_owners.contains(owner);
        if owner_published && !take_record(remaining_records, record_limit_hit) {
            break;
        }
        let Some(range) = parsed
            .ranges
            .get(declaration)
            .and_then(|ranges| ranges.first())
        else {
            open_side();
            *semantic_loss = true;
            continue;
        };
        let Some(node) = tree
            .root_node()
            .descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            open_side();
            *semantic_loss = true;
            continue;
        };
        let declaration_source = source_facts
            .get(&declaration)
            .expect("Scala artifact declaration has primary source facts");
        let visibility = effective.unwrap_or_else(|| declared_visibility(declaration_source));
        // A `var` also has a setter term, which is not published.
        if declaration.is_field()
            && (matches!(node.kind(), "var_definition" | "var_declaration")
                || (node.kind() == "class_parameter"
                    && scala_class_parameter_field_keyword(node) == Some("var")))
        {
            open_side();
            *semantic_loss = true;
        }
        let callable = declaration_source.callable.as_ref();
        let member_kind = scala_member_kind(declaration, callable);
        if member_kind == MemberKind::Property
            || (member_kind == MemberKind::Method
                && callable.is_none_or(|value| value.return_type_expression.is_none()))
        {
            *semantic_loss = true;
        }
        let extension = callable.and_then(|_| scala_extension_receiver(node, source));
        if extension
            .as_ref()
            .is_some_and(|extension| extension.receiver_type.is_none())
        {
            *semantic_loss = true;
        }
        let owner_type_parameters = type_parameters_by_declaration
            .get(owner)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let extension_type_parameters = extension
            .as_ref()
            .map(|extension| extension.type_parameters.as_slice())
            .unwrap_or_default();
        // The receiver is not an ordinary parameter, so extensions in one
        // owner that differ only in their receivers need it in their identity.
        let extension_receiver = extension.as_ref().map(|extension| {
            extension
                .receiver_type
                .as_ref()
                .map_or(TypeRef::Unknown, |receiver| {
                    scala_type_ref(
                        receiver,
                        &[owner_type_parameters, extension_type_parameters].concat(),
                    )
                })
        });
        // Exact source formal types still define the declaration identity when
        // the public flat signature cannot express its parameter-list boundary.
        let identity_signature = callable.and_then(|callable| {
            scala_signature(
                callable,
                node,
                source,
                declaration_source.generic_owner.as_ref(),
                owner_type_parameters,
                extension_type_parameters,
            )
        });
        let omit_signature = identity_signature.is_some()
            && callable.is_some_and(scala_signature_has_unrepresentable_parameter_lists);
        if callable.is_some() && (identity_signature.is_none() || omit_signature) {
            open_side();
            *semantic_loss = true;
        }
        if omit_signature {
            diagnostics.absorb(vec![ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Warning,
                code: super::producer_codes::SCALA_SIGNATURE_REPEATED_PARAMETER_LIST.code.to_owned(),
                location: Some(entry_name.to_owned()),
                source_entry: None,
                declaration: Some(declaration.fq_name()),
                message: "Scala callable has a repeated parameter list followed by another parameter list; the flat external signature cannot represent that list boundary, so formal binding was withheld".to_owned(),
            }]);
        }
        let parameter_types = identity_signature
            .as_ref()
            .map(|signature| {
                signature
                    .parameters
                    .iter()
                    .map(|parameter| parameter.r#type.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let parameter_variadics = identity_signature
            .as_ref()
            .map(|signature| {
                signature
                    .parameters
                    .iter()
                    .map(|parameter| parameter.variadic)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let generic_arity = identity_signature
            .as_ref()
            .map_or(0, |signature| signature.type_parameters.len());
        let name = declaration.identifier().to_owned();
        let owner_kind = type_kinds.get(owner).copied().unwrap_or(TypeKind::Class);
        let is_static = owner_kind == TypeKind::Module;
        let parameter_arity = identity_signature.as_ref().map_or_else(
            || {
                callable.map_or(0, |callable| {
                    callable
                        .shape
                        .iter()
                        .map(|parameters| parameters.arity.total())
                        .sum()
                })
            },
            |signature| signature.parameters.len(),
        );
        let id = member_declaration_id(MemberIdentity {
            owner_id,
            kind: member_kind,
            is_static,
            parameter_arity,
            name: &name,
            generic_arity,
            parameter_types: &parameter_types,
            parameter_variadics: &parameter_variadics,
            extension_receiver: extension_receiver.as_ref(),
            method_type_parameters: &[],
            type_parameter_bounds: &[],
            return_type: identity_signature
                .as_ref()
                .and_then(|signature| signature.returns.as_ref()),
        });
        let signature = if omit_signature {
            None
        } else {
            identity_signature
        };
        if effective.is_some()
            && let Some(receiver) = callable
                .and_then(|callable| callable.extension_receiver_type_path.as_ref().cloned())
        {
            extension_surfaces.push((receiver, scala_normalize_full_name(&owner.fq_name())));
        }
        let is_map_member = standard_library_artifact
            && publishes_collection_receiver(&owner.fq_name())
            && !is_static
            && matches!(member_kind, MemberKind::Method);
        let routed = if effective.is_some() {
            &mut members
        } else if owner_published {
            &mut additional_members
        } else {
            &mut hidden_members
        };
        routed.push(MemberFact {
            target_independent: None,
            inherent_impl_self_arguments: None,
            inherent_impl_bounds: None,
            implemented_trait: None,
            self_form: None,
            non_overridable: None,
            ambient_use: scala_declaration_ambient_use(node),
            value_type: None,
            proxied_type: None,
            id,
            owner: owner_id.clone(),
            name,
            member_kind,
            visibility,
            is_static,
            is_abstract: declaration_source.is_abstract_callable,
            is_virtual: member_kind == MemberKind::Method
                && !is_static
                && !declaration_source.is_final,
            implicit_operation: None,
            explicit_operation: None,
            callable_family_complete: false,
            exact_return_classes: Vec::new(),
            signature,
            receiver: is_map_member.then_some(ReceiverFact { pointer: false }),
            extension_receiver,
            extension_receiver_constraints: Vec::new(),
            aliases: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: Locator::Source {
                path: entry_name.to_owned(),
                symbol: Some(declaration.fq_name()),
            },
        });
    }
    *semantic_loss |= owner_sides
        .iter()
        .any(|side| side.terms_open || side.declares_types);
    ScalaEntryFacts {
        types,
        members,
        hidden_types,
        hidden_members,
        additional_members,
        owner_sides,
        aliases,
        signature_scopes,
        extension_surfaces,
        type_scopes,
        constructor_names_by_owner,
    }
}

/// The shared Scala walker keeps the first declaration when a second type
/// has the same unit, before recording the second source occurrence. Check
/// named types in the same lexical and package scope in the parsed tree, and
/// refuse a receipt when a nonlocal type node has no mounted declaration.
/// Class/object companions occupy different sides.
fn duplicate_type_siblings(root: Node<'_>, source: &str, parsed: Option<&ParsedFile>) -> bool {
    let mut stack = vec![root];
    let mut first = brokk_bifrost_core::hash::HashSet::<(usize, &str, bool)>::default();
    let mut occurrences = Vec::new();
    let mut has_shared_name = false;
    let packages =
        brokk_bifrost_jvm::scala::graph::syntax::ScalaPackageContextIndex::new(root, source);
    let mounted = parsed.map(|parsed| {
        parsed
            .ranges
            .iter()
            .filter(|(unit, _)| unit.is_class())
            .flat_map(|(unit, ranges)| {
                ranges
                    .iter()
                    .map(|range| (range.start_byte, unit.package_name()))
            })
            .collect::<brokk_bifrost_core::hash::HashSet<_>>()
    });
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "class_definition" | "trait_definition" | "object_definition" | "enum_definition"
        ) && let Some(name) = node.child_by_field_name("name")
            && let Ok(name) = name.utf8_text(source.as_bytes())
        {
            // Classes inside method and value bodies are not declarations
            // in this producer's externally visible source projection.
            if std::iter::successors(node.parent(), |parent| parent.parent()).any(|parent| {
                matches!(
                    parent.kind(),
                    "function_definition"
                        | "function_declaration"
                        | "val_definition"
                        | "var_definition"
                )
            }) {
                continue;
            }
            if let Some(mounted) = &mounted {
                let lexical_package = packages
                    .prefixes_at(node.start_byte())
                    .last()
                    .map(String::as_str)
                    .unwrap_or("");
                if !mounted.contains(&(node.start_byte(), lexical_package)) {
                    return true;
                }
            }
            let owner = std::iter::successors(node.parent(), |parent| parent.parent())
                .find(|parent| {
                    matches!(
                        parent.kind(),
                        "class_definition"
                            | "trait_definition"
                            | "object_definition"
                            | "enum_definition"
                            | "instance_expression"
                    )
                })
                .map_or(0, |parent| parent.id());
            let key = (owner, name, node.kind() == "object_definition");
            has_shared_name |= !first.insert(key);
            occurrences.push((key, node.start_byte()));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    if !has_shared_name {
        return false;
    }
    let mut names = brokk_bifrost_core::hash::HashSet::default();
    occurrences.into_iter().any(|(key, byte)| {
        let package = packages
            .prefixes_at(byte)
            .last()
            .map(String::as_str)
            .unwrap_or("");
        !names.insert((key, package))
    })
}

/// A constructor a Scala class declares implicitly. Reaching it means writing
/// `new Widget` or `Widget(..)`, which spells the imported name, so it carries
/// no contextual role of its own.
fn empty_constructor_fact(owner: &TypeFact, name: String) -> MemberFact {
    MemberFact {
        target_independent: None,
        inherent_impl_self_arguments: None,
        inherent_impl_bounds: None,
        implemented_trait: None,
        self_form: None,
        non_overridable: None,
        ambient_use: Some(AmbientUseRole::NotAmbient),
        value_type: None,
        proxied_type: None,
        id: member_declaration_id(MemberIdentity {
            owner_id: &owner.id,
            kind: MemberKind::Constructor,
            is_static: false,
            parameter_arity: 0,
            name: &name,
            generic_arity: 0,
            parameter_types: &[],
            parameter_variadics: &[],
            extension_receiver: None,
            method_type_parameters: &[],
            type_parameter_bounds: &[],
            return_type: None,
        }),
        owner: owner.id.clone(),
        name,
        member_kind: MemberKind::Constructor,
        visibility: owner.visibility,
        is_static: false,
        is_abstract: false,
        is_virtual: false,
        implicit_operation: None,
        explicit_operation: None,
        callable_family_complete: false,
        exact_return_classes: Vec::new(),
        signature: Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: None,
        }),
        receiver: None,
        extension_receiver: None,
        extension_receiver_constraints: Vec::new(),
        aliases: Vec::new(),
        rust_stability: None,
        guard: None,
        locator: owner.locator.clone(),
    }
}

const SCALA_LIBRARY_COORDINATES: [&str; 2] = [
    "org.scala-lang:scala-library",
    "org.scala-lang:scala3-library_3",
];

/// Collection-flow facts are restricted to an exact Scala standard-library
/// artifact selector. A source declaration named Map in an application or
/// another library must not inherit the standard collection contract merely
/// because it has the same terminal name.
fn is_scala_standard_library_artifact(request: &ArtifactProductionRequest) -> bool {
    request.activation.iter().any(|selector| {
        selector.package.as_ref().is_some_and(|package| {
            SCALA_LIBRARY_COORDINATES.contains(&package.name.as_str()) && package.version.is_some()
        })
    })
}

fn effective_visibility(
    source_facts: &HashMap<&CodeUnit, &ScalaDeclarationSourceFact>,
    declaration: &CodeUnit,
    parents: &HashMap<CodeUnit, CodeUnit>,
) -> Option<Visibility> {
    let enclosing = std::iter::successors(Some(declaration), |candidate| parents.get(*candidate))
        .map(|candidate| {
            let fact = source_facts
                .get(candidate)
                .expect("Scala artifact owner has primary source facts");
            Some(match fact.visibility {
                ScalaDeclarationVisibility::Public => Visibility::Public,
                ScalaDeclarationVisibility::Protected => Visibility::Protected,
                ScalaDeclarationVisibility::NonApi => return None,
            })
        });
    restrict_effective_visibility(Visibility::Public, enclosing)
}

/// The visibility a non-API declaration declares for itself: a qualified
/// `private[pkg]` is package access, anything narrower is private.
fn declared_visibility(fact: &ScalaDeclarationSourceFact) -> Visibility {
    match fact.visibility {
        ScalaDeclarationVisibility::Public => Visibility::Public,
        ScalaDeclarationVisibility::Protected => Visibility::Protected,
        ScalaDeclarationVisibility::NonApi => match fact.access_boundary {
            Some(
                brokk_bifrost_core::analyzer::source_facts::DeclarationAccessBoundary::Package(_),
            ) => Visibility::Package,
            _ => Visibility::Private,
        },
    }
}

/// Whether a template's body has an `export` clause, whose aliases are terms
/// of the template that this producer does not publish.
fn declares_export(node: Node<'_>) -> bool {
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    body.named_children(&mut cursor)
        .any(|child| child.kind() == "export_declaration")
}

fn scala_type_kind(kind: ScalaDeclarationKind, type_alias: bool) -> TypeKind {
    if type_alias {
        return TypeKind::TypeAlias;
    }
    match kind {
        ScalaDeclarationKind::Trait => TypeKind::Trait,
        ScalaDeclarationKind::Object => TypeKind::Module,
        ScalaDeclarationKind::Enum | ScalaDeclarationKind::EnumCase => TypeKind::Enum,
        _ => TypeKind::Class,
    }
}

fn scala_member_kind(
    declaration: &CodeUnit,
    callable: Option<&ScalaCallableSourceAlternative>,
) -> MemberKind {
    if declaration.is_field() {
        return MemberKind::Property;
    }
    if callable.is_some_and(|callable| {
        matches!(
            callable.role,
            ScalaCallableRole::PrimaryConstructor | ScalaCallableRole::SecondaryConstructor
        )
    }) {
        MemberKind::Constructor
    } else {
        MemberKind::Method
    }
}

fn scala_signature(
    callable: &ScalaCallableSourceAlternative,
    callable_node: Node<'_>,
    source: &str,
    callable_generic_facts: Option<
        &brokk_bifrost_jvm::scala::graph::syntax::ScalaGenericOwnerSourceFacts,
    >,
    owner_type_parameters: &[String],
    extension_type_parameters: &[String],
) -> Option<Signature> {
    if callable.parameter_type_expressions.len() != callable.parameter_defaults.len() {
        return None;
    }
    // Scala desugars an extension method so that the extension clause's type
    // parameters lead its own; the flat signature keeps that order.
    let type_parameters = extension_type_parameters
        .iter()
        .chain(
            callable_generic_facts
                .into_iter()
                .flat_map(|facts| &facts.type_parameters),
        )
        .cloned()
        .collect::<Vec<_>>();
    let mut available_type_parameters = owner_type_parameters.to_vec();
    available_type_parameters.extend(type_parameters.iter().cloned());
    let expected_parameter_count = callable
        .parameter_type_expressions
        .iter()
        .map(Vec::len)
        .sum::<usize>();
    let parameter_names = formal_parameter_slots_for_owner(Language::Scala, callable_node, source)
        .and_then(|layout| {
            (layout.slots.len() == expected_parameter_count).then(|| {
                layout
                    .slots
                    .into_iter()
                    .map(|slot| slot.unique_name().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
        });
    let mut parameters = Vec::new();
    let mut ordinal = 0usize;
    for (list_index, paths) in callable.parameter_type_expressions.iter().enumerate() {
        let defaults = callable.parameter_defaults.get(list_index)?;
        if paths.len() != defaults.len() {
            return None;
        }
        let repeated = callable
            .shape
            .get(list_index)
            .is_some_and(|shape| shape.arity.is_repeated());
        for (parameter_index, path) in paths.iter().enumerate() {
            let path = path.as_ref()?;
            parameters.push(Parameter {
                name: parameter_names
                    .as_ref()
                    .and_then(|names| names.get(ordinal))
                    .cloned()
                    .flatten(),
                r#type: scala_type_ref(path, &available_type_parameters),
                optional: defaults[parameter_index],
                variadic: repeated && parameter_index + 1 == paths.len(),
                role: None,
                passing_mode: Default::default(),
            });
            ordinal += 1;
        }
    }
    let returns = callable
        .return_type_expression
        .as_ref()
        .map(|path| scala_type_ref(path, &available_type_parameters));
    Some(Signature {
        bounds: None,
        type_parameters,
        parameters,
        returns,
    })
}

fn scala_signature_has_unrepresentable_parameter_lists(
    callable: &ScalaCallableSourceAlternative,
) -> bool {
    callable
        .shape
        .iter()
        .enumerate()
        .any(|(list_index, parameter_list)| {
            parameter_list.arity.is_repeated() && list_index + 1 < callable.shape.len()
        })
}

pub(super) fn scala_type_ref(
    path: &ScalaTypeExpressionPath,
    type_parameters: &[String],
) -> TypeRef {
    if path.segments.len() == 1 && type_parameters.contains(&path.segments[0]) {
        return TypeRef::TypeParameter {
            name: path.segments[0].clone(),
        };
    }
    TypeRef::Named {
        name: path.segments.join("."),
        arguments: path
            .arguments
            .iter()
            .map(|argument| scala_type_ref(argument, type_parameters))
            .collect(),
        nullable: false,
    }
}

/// The weaker of two contextual claims that share one published name.
///
/// A companion `class` and `object` are two declarations one import binds
/// together, and this producer publishes them as a single named type record.
/// `NotAmbient` is therefore a claim about the name, not about one of the two
/// declarations, and it survives only when both make it: `class Widget` beside
/// `implicit object Widget` must keep the doubt the object introduces.
fn weaker_ambient_use(
    left: Option<AmbientUseRole>,
    right: Option<AmbientUseRole>,
) -> Option<AmbientUseRole> {
    let contextual = |role| matches!(role, Some(AmbientUseRole::Implicit | AmbientUseRole::Given));
    if contextual(left) {
        return left;
    }
    if contextual(right) {
        return right;
    }
    (left == Some(AmbientUseRole::NotAmbient) && right == Some(AmbientUseRole::NotAmbient))
        .then_some(AmbientUseRole::NotAmbient)
}

fn apply_extension_surfaces(types: &mut [TypeFact], surfaces: Vec<(Vec<String>, String)>) {
    let mut exact = HashMap::default();
    let mut by_short: HashMap<String, Vec<usize>> = HashMap::default();
    for (index, fact) in types.iter().enumerate() {
        exact.insert(fact.name.clone(), index);
        let short = fact
            .name
            .rsplit('.')
            .next()
            .unwrap_or(&fact.name)
            .to_owned();
        by_short.entry(short).or_default().push(index);
    }
    for (receiver, surface) in surfaces {
        let joined = receiver.join(".");
        let target = exact.get(&joined).copied().or_else(|| {
            receiver
                .last()
                .and_then(|short| by_short.get(short))
                .filter(|candidates| candidates.len() == 1)
                .and_then(|candidates| candidates.first().copied())
        });
        if let Some(target) = target {
            types[target].extension_surfaces.push(surface);
        }
    }
    for fact in types {
        fact.extension_surfaces.sort_unstable();
        fact.extension_surfaces.dedup();
    }
}

fn finish_production(
    request: &ArtifactProductionRequest,
    artifact_sha256: &str,
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    collection_flows: Vec<CollectionFlowFact>,
    mut diagnostics: BoundedProducerDiagnostics,
    mut semantic_loss: bool,
) -> ArtifactProduction {
    if types.is_empty() {
        semantic_loss = true;
        diagnostics.error(
            super::producer_codes::SCALA_ARCHIVE_NO_EXTERNAL_DECLARATIONS.code,
            None,
            "JAR contains no externally visible Scala declarations",
        );
    }
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    let shards = if types.is_empty() {
        Vec::new()
    } else {
        vec![AuthoredShard {
            id: "declarations.scala.external".to_owned(),
            activation: request.activation.clone(),
            payload: AuthoredPayload::DeclarationFacts {
                assembly_identity: None,
                type_forwards: Vec::new(),
                types,
                members,
                relations: Vec::new(),
            },
            runtime_values: None,
            runtime_contracts: None,
            collection_flows: (!collection_flows.is_empty()).then_some(CollectionFlowsPayload {
                flows: collection_flows,
            }),
            deferred_yields: None,
            conditional_type_refinements: None,
            callable_values: None,
            macro_effects: None,
        }]
    };
    let mut production = brokk_bifrost_semantic_model::analyzer::semantic_model::producer::finish_authored_pack_production(
        request,
        artifact_sha256,
        "bifrost-scala-source-jar",
        "scala",
        diagnostics,
        suppressed_diagnostics,
        shards,
    );
    semantic_loss |= production.pack.is_none();
    production.loss_report =
        brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProductionLossReport {
            exhaustive: !semantic_loss,
            losses: if semantic_loss {
                vec![brokk_bifrost_semantic_model::analyzer::semantic_model::producer::ProductionLoss::Unscoped]
            } else {
                Vec::new()
            },
        };
    production.completeness = if semantic_loss {
        brokk_bifrost_analysis::analyzer::semantic_model::Completeness::Partial
    } else {
        brokk_bifrost_analysis::analyzer::semantic_model::Completeness::Complete
    };
    if let Some(pack) = &mut production.pack {
        pack.schema_version = pack.schema_version.max(brokk_bifrost_analysis::analyzer::semantic_model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION);
        pack.producer.version = super::jvm_pack_producer_version().to_owned();
        pack.completeness = production.completeness;
    }
    production
}

#[cfg(test)]
mod tests {

    use crate::analyzer::jvm::scala_artifact::*;

    use brokk_bifrost_analysis::analyzer::semantic_model::Completeness;

    use crate::analyzer::jvm::scala_collection_contracts::{
        SCALA_MUTABLE_HASH_MAP, SCALA_MUTABLE_MAP,
    };

    use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::{
        CsmiCollectionFlowShape, CsmiCollectionFlowSubstitution, CsmiInputBoundaryRoot,
        CsmiInputParameterRoot, CsmiOutputBoundaryRoot, CsmiOutputPhase, CsmiOutputResultRoot,
        CsmiResultRootRole,
    };

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::CompilerOptions;

    use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

    use brokk_bifrost_semantic_model::analyzer::semantic_model::compiler::compile_pack;

    use brokk_bifrost_core::hash::HashSet;

    const SCALA_SOURCE: &str = r#"
package scala.sample

trait Base[A] {
  protected def transform(value: A): A
  def visible(value: A): A
  private def hidden(value: A): A
}

class Child extends Base[String] {
  override protected def transform(value: String): String = value
  val label: String = "child"
  def create: Child = this
}

object Child {
  def create: Child = new Child
  def `legal name`: String = "child"
}

trait Annotated[@specialized -A]
case class Data(value: Int)
sealed abstract class Family { final def stable(value: Int): Int = value }

object Syntax {
  extension (value: Child)
    def display: String = value.label
}
"#;

    fn request(path: std::path::PathBuf) -> ArtifactProductionRequest {
        request_for_version(path, "2.13.0")
    }

    fn request_for_version(path: std::path::PathBuf, version: &str) -> ArtifactProductionRequest {
        brokk_bifrost_analysis::test_support::jvm_source_jar_request(
            path,
            ExternalArtifactKind::ScalaSourceJar,
            "bifrost.scala.fixture",
            "scala",
            "org.scala-lang:scala-library",
            version,
            Vec::new(),
            Provenance {
                rust_artifact_approximation: None,
                source: "fixture source archive".to_owned(),
                revision: Some("fixture-v1".to_owned()),
            },
        )
    }

    fn source_jar(entries: &[(&str, &str)]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        brokk_bifrost_analysis::test_support::zip_helpers::write_zip_unwrap_to(
            file.as_file_mut(),
            entries,
            zip::write::SimpleFileOptions::default(),
        );
        file
    }

    #[test]
    fn scala_source_jar_produces_structured_public_and_protected_api() {
        let jar = source_jar(&[("scala/sample/Api.scala", SCALA_SOURCE)]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );

        // The case class has compiler-generated terms this source projection
        // does not enumerate.
        assert_eq!(production.completeness, Completeness::Partial);
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("Scala producer should emit declaration facts");
        };
        assert!(
            types
                .iter()
                .any(|fact| fact.name == "scala.sample.Base" && fact.type_kind == TypeKind::Trait)
        );
        let child = types
            .iter()
            .find(|fact| fact.name == "scala.sample.Child")
            .unwrap();
        assert_eq!(
            types
                .iter()
                .filter(|fact| fact.name == "scala.sample.Child")
                .count(),
            1,
            "class and companion should share one source-level type surface"
        );
        assert!(
            child
                .hierarchy
                .iter()
                .any(|fact| matches!(&fact.target, TypeRef::Named { name, .. } if name == "Base"))
        );
        assert!(
            child
                .extension_surfaces
                .iter()
                .any(|surface| surface == "scala.sample.Syntax"),
            "types={types:#?}; members={members:#?}"
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.name == "transform" && fact.visibility == Visibility::Protected)
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.name == "visible" && fact.visibility == Visibility::Public)
        );
        assert!(!members.iter().any(|fact| fact.name == "hidden"));
        assert!(types.iter().any(|fact| {
            fact.name == "scala.sample.Family" && fact.is_abstract && fact.is_sealed
        }));
        assert!(
            members
                .iter()
                .any(|fact| { fact.name == "stable" && !fact.is_virtual })
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.name == "label" && fact.member_kind == MemberKind::Property)
        );
        assert!(
            members
                .iter()
                .any(|fact| fact.name == "display" && fact.is_static)
        );
        let creates = members
            .iter()
            .filter(|fact| fact.owner == child.id && fact.name == "create")
            .collect::<Vec<_>>();
        assert_eq!(creates.len(), 2);
        assert!(creates.iter().any(|fact| fact.is_static));
        assert!(creates.iter().any(|fact| !fact.is_static));
        assert_ne!(creates[0].id, creates[1].id);
        assert!(members.iter().any(|fact| fact.name == "`legal name`"));
        let child_constructors = members
            .iter()
            .filter(|fact| fact.owner == child.id && fact.member_kind == MemberKind::Constructor)
            .collect::<Vec<_>>();
        assert_eq!(child_constructors.len(), 1);
        assert_eq!(
            child_constructors[0]
                .signature
                .as_ref()
                .expect("primary constructor signature")
                .parameters
                .len(),
            0
        );
        let annotated = types
            .iter()
            .find(|fact| fact.name == "scala.sample.Annotated")
            .unwrap();
        assert_eq!(annotated.type_parameters, ["A"]);
        let data = types
            .iter()
            .find(|fact| fact.name == "scala.sample.Data")
            .unwrap();
        assert!(members.iter().any(|fact| {
            fact.owner == data.id
                && fact.member_kind == MemberKind::Constructor
                && fact
                    .signature
                    .as_ref()
                    .is_some_and(|signature| signature.parameters.len() == 1)
        }));
        assert!(!members.iter().any(|fact| {
            fact.owner == data.id && matches!(fact.name.as_str(), "copy" | "productElement")
        }));
        compile_pack(&pack, &Default::default()).unwrap();
    }

    #[test]
    fn scala_receipt_and_facts_do_not_depend_on_diagnostic_cap() {
        let clean = "package sample\ntrait Good { def value: String }\n";
        for (entries, has_loss, has_diagnostic) in [
            (vec![("sample/Good.scala", clean)], false, false),
            (
                vec![(
                    "sample/Good.scala",
                    "package sample\ntrait Good { def value(x: String): String; def value(x: Int): Int }\n",
                )],
                false,
                false,
            ),
            (
                vec![
                    ("sample/Good.scala", clean),
                    ("sample/Bad.scala", "class {"),
                ],
                true,
                true,
            ),
            (
                vec![("sample/Good.scala", clean), ("sample/Other.scala", clean)],
                true,
                false,
            ),
            (
                vec![(
                    "sample/Good.scala",
                    "package sample\ntrait Good { def value: String; def value: String }\n",
                )],
                true,
                false,
            ),
            (
                vec![(
                    "sample/Good.scala",
                    "package sample\ntrait Good\ntrait Good\n",
                )],
                true,
                false,
            ),
            (
                vec![(
                    "sample/Good.scala",
                    "package sample { trait Good }\npackage sample { trait Good }\n",
                )],
                true,
                false,
            ),
            (
                vec![(
                    "sample/Good.scala",
                    "package a.b { trait Good }\npackage a { package b { trait Good } }\n",
                )],
                true,
                false,
            ),
            (
                vec![(
                    "sample/Good.scala",
                    "package alpha { trait Widget }\npackage beta { trait Widget }\n",
                )],
                true,
                false,
            ),
            (
                vec![(
                    "sample/Good.scala",
                    "package sample\ntrait Good extends Missing { def value: String }\n",
                )],
                true,
                false,
            ),
        ] {
            let jar = source_jar(&entries);
            let produce = |max_diagnostics| {
                ScalaSourceJarPackProducer.produce_exact_artifact(
                    &request(jar.path().to_owned()),
                    &ArtifactProducerLimits {
                        max_diagnostics,
                        ..ArtifactProducerLimits::default()
                    },
                )
            };
            let normal = produce(256);
            let quiet = produce(0);
            assert_eq!(
                normal.completeness,
                if has_loss {
                    Completeness::Partial
                } else {
                    Completeness::Complete
                },
                "source entries: {entries:?}"
            );
            assert_eq!(normal.completeness, quiet.completeness);
            assert_eq!(normal.loss_report, quiet.loss_report);
            assert_eq!(normal.loss_report.exhaustive, !has_loss);
            assert_eq!(normal.loss_report.losses.is_empty(), !has_loss);
            assert_eq!(format!("{:?}", normal.pack), format!("{:?}", quiet.pack));
            let pack = normal
                .pack
                .as_ref()
                .expect("valid sibling remains available");
            assert!(pack.schema_version >= brokk_bifrost_analysis::analyzer::semantic_model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION);
            if has_diagnostic {
                assert!(!normal.diagnostics.is_empty());
                assert!(quiet.diagnostics.is_empty());
                assert!(quiet.suppressed_diagnostics.total() > 0);
            }
        }
    }

    #[test]
    fn scala_companion_and_overloads_keep_their_emitted_facts() {
        let source = "package sample\nclass Widget\nobject Widget { def select(x: String): String = x; def select(x: Int): Int = x }\n";
        let jar = source_jar(&[("sample/Widget.scala", source)]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.expect("companion pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declarations")
        };
        assert!(types.iter().any(|fact| fact.name == "sample.Widget"));
        let overloads = members
            .iter()
            .filter(|fact| fact.name == "select")
            .collect::<Vec<_>>();
        assert_eq!(overloads.len(), 2);
        assert_ne!(overloads[0].id, overloads[1].id);
    }

    #[test]
    fn scala_equal_type_names_in_distinct_packages_stay_complete() {
        let jar = source_jar(&[
            ("alpha/Widget.scala", "package alpha\ntrait Widget\n"),
            ("beta/Widget.scala", "package beta\ntrait Widget\n"),
        ]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:?}",
            production.diagnostics
        );
        assert!(production.loss_report.exhaustive);
        let pack = production.pack.expect("package-scoped types");
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("declarations")
        };
        assert!(types.iter().any(|fact| fact.name == "alpha.Widget"));
        assert!(types.iter().any(|fact| fact.name == "beta.Widget"));
    }

    #[test]
    fn scala_sibling_package_misattribution_keeps_receipt_open() {
        let jar = source_jar(&[(
            "Widget.scala",
            "package alpha { trait Widget }\npackage beta { trait Widget }\n",
        )]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(!production.loss_report.exhaustive);
        let pack = production.pack.expect("first package remains available");
        let AuthoredPayload::DeclarationFacts { types, .. } = &pack.shards[0].payload else {
            panic!("declarations")
        };
        assert!(types.iter().any(|fact| fact.name == "alpha.Widget"));
        assert!(!types.iter().any(|fact| fact.name == "alpha.beta.Widget"));
    }

    #[test]
    fn duplicate_type_check_respects_packages_companions_and_local_classes() {
        let check = |source| {
            let tree = crate::analyzer::jvm::parse_source_tree(
                language::LANGUAGE.into(),
                source,
                "scala fixture grammar",
            )
            .unwrap();
            assert!(!tree.root_node().has_error());
            duplicate_type_siblings(tree.root_node(), source, None)
        };
        assert!(check(
            "package a.b { trait Widget }\npackage a { package b { trait Widget } }\n"
        ));
        assert!(!check(
            "package a { trait Widget }\npackage b { trait Widget }\n"
        ));
        assert!(!check("package a\nclass Widget\nobject Widget\n"));
        assert!(!check(
            "package a\nobject Outer { def f(): Unit = { class Local; () }; def g(): Unit = { class Local; () } }\n"
        ));
        assert!(!check(
            "package a\nobject Outer { val f = { class Local; 1 }; val g = { class Local; 2 } }\n"
        ));
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#1547: Tree-sitter Scala source with compound and by-name/variadic signatures must yield distinct callable identities"
    )]
    fn scala_source_jar_preserves_compound_and_variadic_overload_identity() {
        let source = r#"
package sample
trait Overloads[A] {
  def select(value: List[A]): A
  def select(value: Vector[A]): A
  def append(value: A): Unit
  def append(values: A*): Unit
  def ensuring(cond: Boolean, msg: => Any): A
  def ensuring(cond: A => Boolean, msg: => Any): A
}
"#;
        let jar = source_jar(&[("sample/Overloads.scala", source)]);
        let pack = ScalaSourceJarPackProducer
            .produce_exact_artifact(
                &request(jar.path().to_owned()),
                &ArtifactProducerLimits::default(),
            )
            .pack
            .unwrap();
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("Scala producer should emit declaration facts");
        };

        for name in ["select", "append", "ensuring"] {
            let overloads = members
                .iter()
                .filter(|member| member.name == name)
                .collect::<Vec<_>>();
            assert_eq!(overloads.len(), 2, "members={members:#?}");
            assert_ne!(overloads[0].id, overloads[1].id);
            assert!(overloads.iter().all(|member| member.signature.is_some()));
        }
        compile_pack(&pack, &Default::default()).unwrap();
    }

    /// Reduced from `scala/IArray.scala` in the released
    /// scala3-library_3-3.3.5-sources.jar.
    const IARRAY_EXTENSIONS: &str = r#"package scala
import reflect.ClassTag

opaque type IArray[+T] = Array[_ <: T]

object IArray:
  extension (arr: IArray[Byte]) def length: Int = arr.asInstanceOf[Array[Byte]].length
  extension (arr: IArray[Object]) def length: Int = arr.asInstanceOf[Array[Object]].length
  extension [T](arr: IArray[T]) def length: Int = arr.asInstanceOf[Array[T]].length

  def apply[T](xs: T*)(using ct: ClassTag[T]): IArray[T] = Array(xs: _*)
  def apply(x: Byte, xs: Byte*): IArray[Byte] = Array(x, xs: _*)
  def apply(x: Short, xs: Short*): IArray[Short] = Array(x, xs: _*)

  extension [T, U >: T: ClassTag](prefix: IterableOnce[T])
    def ++:(arr: IArray[U]): IArray[U] = genericArrayOps(arr).prependedAll(prefix)

  extension [T, U >: T: ClassTag](prefix: IArray[T])
    def ++:(arr: IArray[U]): IArray[U] = genericArrayOps(arr).prependedAll(prefix)
end IArray
"#;

    /// The same declarations with each receiver type laid out differently.
    const IARRAY_EXTENSIONS_RESPELLED: &str = r#"package scala
import reflect.ClassTag

opaque type IArray[+T] = Array[_ <: T]

object IArray:
  extension (arr: IArray[ Byte ]) def length: Int = arr.asInstanceOf[Array[Byte]].length
  extension (arr:  IArray[Object
    ]) def length: Int = arr.asInstanceOf[Array[Object]].length
  extension [T](arr: IArray [T]) def length: Int = arr.asInstanceOf[Array[T]].length

  def apply[T](xs: T*)(using ct: ClassTag[T]): IArray[T] = Array(xs: _*)
  def apply(x: Byte, xs: Byte*): IArray[Byte] = Array(x, xs: _*)
  def apply(x: Short, xs: Short*): IArray[Short] = Array(x, xs: _*)

  extension [T, U >: T: ClassTag](prefix:
      IterableOnce[
        T
      ])
    def ++:(arr: IArray[U]): IArray[U] = genericArrayOps(arr).prependedAll(prefix)

  extension [T, U >: T: ClassTag](prefix: IArray[T] )
    def ++:(arr: IArray[U]): IArray[U] = genericArrayOps(arr).prependedAll(prefix)
end IArray
"#;

    #[test]
    #[hardwon(
        "#5997: Scala 3 IArray `++:` extensions on IterableOnce[T] and IArray[T] shared one member id and panicked the producer"
    )]
    fn scala_source_jar_keeps_extension_receivers_in_member_identity() {
        let other = ("scala/Other.scala", "package scala\nobject Other\n");
        let produce = |entries: &[(&str, &str)]| {
            let jar = source_jar(entries);
            let production = ScalaSourceJarPackProducer.produce_exact_artifact(
                &request(jar.path().to_owned()),
                &ArtifactProducerLimits::default(),
            );
            let pack = production.pack.expect("Scala extension pack");
            compile_pack(&pack, &Default::default()).expect("member ids are distinct");
            let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
            else {
                panic!("Scala producer should emit declaration facts");
            };
            let owner = types
                .iter()
                .find(|fact| fact.name == "scala.IArray")
                .expect("IArray owner")
                .id
                .clone();
            let mut identities = members
                .iter()
                .filter(|member| member.owner == owner)
                .map(|member| {
                    (
                        member.id.clone(),
                        member.name.clone(),
                        member.extension_receiver.clone(),
                        member.signature.clone(),
                    )
                })
                .collect::<Vec<_>>();
            identities.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            (owner, identities, production.diagnostics)
        };
        let (owner, identities, diagnostics) =
            produce(&[("scala/IArray.scala", IARRAY_EXTENSIONS), other]);

        let named = |name: &str, arguments: Vec<TypeRef>| TypeRef::Named {
            name: name.to_owned(),
            arguments,
            nullable: false,
        };
        let type_parameter = |name: &str| TypeRef::TypeParameter {
            name: name.to_owned(),
        };
        let receivers_of = |name: &str| {
            let members = identities
                .iter()
                .filter(|(_, member, _, _)| member == name)
                .collect::<Vec<_>>();
            assert_eq!(
                members
                    .iter()
                    .map(|(id, ..)| id)
                    .collect::<HashSet<_>>()
                    .len(),
                members.len(),
                "{name} members={members:#?}"
            );
            members
                .iter()
                .map(|(_, _, receiver, _)| receiver.clone().expect("extension receiver"))
                .collect::<HashSet<_>>()
        };
        // Receivers are qualified like signature types: `IArray` is declared
        // in the artifact, `IterableOnce`, `Byte` and `Object` are not.
        assert_eq!(
            receivers_of("++:"),
            HashSet::from_iter([
                named("IterableOnce", vec![type_parameter("T")]),
                named("scala.IArray", vec![type_parameter("T")]),
            ])
        );
        assert_eq!(
            receivers_of("length"),
            HashSet::from_iter([
                named("scala.IArray", vec![named("Byte", Vec::new())]),
                named("scala.IArray", vec![named("Object", Vec::new())]),
                named("scala.IArray", vec![type_parameter("T")]),
            ])
        );
        // The extension clause's type parameters lead the signature's type
        // parameters, and both `++:` share that signature.
        let prepend_array = named("scala.IArray", vec![type_parameter("U")]);
        for (_, _, _, signature) in identities.iter().filter(|(_, name, ..)| name == "++:") {
            let signature = signature.as_ref().expect("`++:` signature");
            assert_eq!(signature.type_parameters, ["T", "U"]);
            assert_eq!(
                signature
                    .parameters
                    .iter()
                    .map(|parameter| (parameter.name.as_deref(), &parameter.r#type))
                    .collect::<Vec<_>>(),
                [(Some("arr"), &prepend_array)]
            );
            assert_eq!(signature.returns.as_ref(), Some(&prepend_array));
        }

        // Ordinary members keep the identity they had before receivers
        // entered it, and the curried repeated list stays withheld.
        let byte = named("Byte", Vec::new());
        let ordinary_apply = member_declaration_id(MemberIdentity {
            owner_id: &owner,
            kind: MemberKind::Method,
            is_static: true,
            parameter_arity: 2,
            name: "apply",
            generic_arity: 0,
            parameter_types: &[byte.clone(), byte.clone()],
            parameter_variadics: &[false, true],
            extension_receiver: None,
            method_type_parameters: &[],
            type_parameter_bounds: &[],
            return_type: Some(&named("IArray", vec![byte])),
        });
        let applies = identities
            .iter()
            .filter(|(_, name, ..)| name == "apply")
            .collect::<Vec<_>>();
        assert_eq!(applies.len(), 3, "applies={applies:#?}");
        assert!(applies.iter().all(|(_, _, receiver, _)| receiver.is_none()));
        assert!(applies.iter().any(|(id, ..)| *id == ordinary_apply));
        assert_eq!(
            applies
                .iter()
                .filter(|(_, _, _, signature)| signature.is_none())
                .count(),
            1
        );
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "scala.signature.repeated_parameter_list"
                && diagnostic.declaration.as_deref() == Some("scala.IArray$.apply")
        }));

        // Identity is semantic: archive order, entry path and receiver
        // spelling do not move it.
        for entries in [
            vec![other, ("scala/IArray.scala", IARRAY_EXTENSIONS)],
            vec![("renamed/ImmutableArray.scala", IARRAY_EXTENSIONS), other],
            vec![("scala/IArray.scala", IARRAY_EXTENSIONS_RESPELLED), other],
        ] {
            assert_eq!(produce(&entries).1, identities, "entries={entries:?}");
        }
    }

    /// The members the Scala producer publishes on `owner` for one source
    /// file. Compiling the pack checks that member ids are distinct.
    fn scala_owner_members(source: &str, owner: &str) -> Vec<MemberFact> {
        let jar = source_jar(&[("sample/Forwarders.scala", source)]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.expect("Scala forwarder pack");
        compile_pack(&pack, &Default::default()).expect("member ids are distinct");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("Scala producer should emit declaration facts");
        };
        let owner_id = &types
            .iter()
            .find(|fact| fact.name == owner)
            .unwrap_or_else(|| panic!("{owner} owner in {types:#?}"))
            .id;
        members
            .iter()
            .filter(|member| member.owner == *owner_id)
            .cloned()
            .collect()
    }

    #[test]
    #[hardwon(
        "#12189: object forwarder shadowing compared type parameters by source name, so a renamed own term left a spurious inherited overload"
    )]
    fn scala_object_forwarders_compare_type_parameters_by_position() {
        let members = scala_owner_members(
            r#"
package sample

trait Ops:
  def first[T](xs: Seq[T]): T = xs.head
  extension [T](xs: Seq[T]) def second: T = xs(1)
  def scale[T](x: T): T = x
  extension [T](xs: Array[T]) def tag: Int = 0

object O extends Ops:
  def first[U](xs: Seq[U]): U = xs.head
  extension [U](xs: Seq[U]) def second: U = xs(1)
  def scale[T](x: Int): Int = x
  extension (xs: Array[Int]) def tag: Int = xs.length
"#,
            "sample.O",
        );
        let named = |name: &str, arguments: Vec<TypeRef>| TypeRef::Named {
            name: name.to_owned(),
            arguments,
            nullable: false,
        };
        let type_parameter = |name: &str| TypeRef::TypeParameter {
            name: name.to_owned(),
        };
        // Each term of `O` as its type parameters, receiver and parameter
        // types, spelled as the declaration that published it spells them.
        let terms_of = |name: &str| {
            let mut terms = members
                .iter()
                .filter(|member| member.name == name)
                .map(|member| {
                    let signature = member.signature.as_ref().expect("signature");
                    (
                        signature.type_parameters.clone(),
                        member.extension_receiver.clone(),
                        signature
                            .parameters
                            .iter()
                            .map(|parameter| parameter.r#type.clone())
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<Vec<_>>();
            terms.sort_by_key(|term| format!("{term:?}"));
            terms
        };
        let t = || vec!["T".to_owned()];

        // A renamed type parameter is the same term, for an ordinary parameter
        // and for an extension receiver, so only the own declaration remains.
        assert_eq!(
            terms_of("first"),
            [(
                vec!["U".to_owned()],
                None,
                vec![named("Seq", vec![type_parameter("U")])]
            )]
        );
        assert_eq!(
            terms_of("second"),
            [(
                vec!["U".to_owned()],
                Some(named("Seq", vec![type_parameter("U")])),
                Vec::new()
            )]
        );
        // A concrete type where the inherited term has a type parameter is a
        // genuine overload, so the inherited term stays as a forwarder.
        let mut scale = vec![
            (t(), None, vec![named("Int", Vec::new())]),
            (t(), None, vec![type_parameter("T")]),
        ];
        scale.sort_by_key(|term| format!("{term:?}"));
        assert_eq!(terms_of("scale"), scale);
        let mut tag = vec![
            (
                Vec::new(),
                Some(named("Array", vec![named("Int", Vec::new())])),
                Vec::new(),
            ),
            (
                t(),
                Some(named("Array", vec![type_parameter("T")])),
                Vec::new(),
            ),
        ];
        tag.sort_by_key(|term| format!("{term:?}"));
        assert_eq!(terms_of("tag"), tag);
    }

    #[test]
    #[hardwon(
        "#12375: an object's swap[B <: String, A](x: A, y: B) and the forwarder of an inherited swap[A <: String, B](x: A, y: B) shared one spelled member id"
    )]
    fn scala_object_forwarders_keep_swapped_type_parameter_overloads_distinct() {
        let members = scala_owner_members(
            r#"
package sample

trait Generic:
  def swap[A <: String, B](x: A, y: B): Int = 0

object O extends Generic:
  def swap[B <: String, A](x: A, y: B): Int = 1
"#,
            "sample.O",
        );
        let swaps = members
            .iter()
            .filter(|member| member.name == "swap")
            .collect::<Vec<_>>();
        // By position these are different overloads: the bounded type
        // parameter types `x` in one and `y` in the other. The forwarder keeps
        // the trait's spelling and the own term keeps its own.
        assert_eq!(swaps.len(), 2, "swaps={swaps:#?}");
        assert_ne!(swaps[0].id, swaps[1].id, "swaps={swaps:#?}");
        let mut type_parameters = swaps
            .iter()
            .map(|member| {
                let signature = member.signature.as_ref().expect("swap signature");
                assert_eq!(
                    signature
                        .parameters
                        .iter()
                        .map(|parameter| (parameter.name.as_deref(), &parameter.r#type))
                        .collect::<Vec<_>>(),
                    [
                        (
                            Some("x"),
                            &TypeRef::TypeParameter {
                                name: "A".to_owned()
                            }
                        ),
                        (
                            Some("y"),
                            &TypeRef::TypeParameter {
                                name: "B".to_owned()
                            }
                        ),
                    ],
                    "swap={member:#?}"
                );
                signature.type_parameters.clone()
            })
            .collect::<Vec<_>>();
        type_parameters.sort();
        assert_eq!(type_parameters, [["A", "B"], ["B", "A"]]);
    }

    #[test]
    #[hardwon(
        "#4709: curried Scala `xs: T*)(y: U)` flattened into a positional formal after a vararg and failed native pack validation"
    )]
    fn scala_source_jar_withholds_unrepresentable_repeated_parameter_lists() {
        let source = r#"
package sample
trait RepeatedLists {
  def ordinaryAfter(values: String*)(suffix: String): String = suffix
  def contextualAfter(values: String*)(implicit suffix: String): String = suffix
  def finalVararg(values: String*): String = ""
  def ordinary(value: String, suffix: String): String = value
}
"#;
        let jar = source_jar(&[("sample/RepeatedLists.scala", source)]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );

        assert_eq!(production.completeness, Completeness::Partial);
        assert_eq!(
            production
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == "scala.signature.repeated_parameter_list")
                .count(),
            2
        );
        for declaration in [
            "sample.RepeatedLists.ordinaryAfter",
            "sample.RepeatedLists.contextualAfter",
        ] {
            let diagnostic = production
                .diagnostics
                .iter()
                .find(|diagnostic| diagnostic.declaration.as_deref() == Some(declaration))
                .expect("unrepresentable signature warning");
            assert!(diagnostic.source_entry.is_none());
            assert_eq!(
                diagnostic.location.as_deref(),
                Some("sample/RepeatedLists.scala")
            );
        }

        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("Scala producer should emit declaration facts");
        };
        let owner = types
            .iter()
            .find(|fact| fact.name == "sample.RepeatedLists")
            .expect("RepeatedLists owner");
        let ordinary_after = members
            .iter()
            .find(|member| member.name == "ordinaryAfter")
            .expect("ordinaryAfter member");
        assert!(ordinary_after.signature.is_none());
        assert!(
            members
                .iter()
                .find(|member| member.name == "contextualAfter")
                .expect("contextualAfter member")
                .signature
                .is_none()
        );

        let string_type = || TypeRef::Named {
            name: "String".to_owned(),
            arguments: Vec::new(),
            nullable: false,
        };
        let parameter_types = [string_type(), string_type()];
        let return_type = string_type();
        assert_eq!(
            ordinary_after.id,
            member_declaration_id(MemberIdentity {
                owner_id: &owner.id,
                kind: MemberKind::Method,
                is_static: false,
                parameter_arity: 2,
                name: "ordinaryAfter",
                generic_arity: 0,
                parameter_types: &parameter_types,
                parameter_variadics: &[true, false],
                extension_receiver: None,
                method_type_parameters: &[],
                type_parameter_bounds: &[],
                return_type: Some(&return_type),
            })
        );

        for name in ["finalVararg", "ordinary"] {
            let member = members
                .iter()
                .find(|member| member.name == name)
                .expect("positive-control member");
            assert!(member.signature.is_some(), "{name} signature");
        }
        compile_pack(&pack, &Default::default()).unwrap();
    }

    #[test]
    fn scala_source_jar_does_not_emit_flow_for_withheld_signature() {
        let source = r#"
package scala.collection.mutable
trait Map[K, V] {
  def apply(keys: K*)(key: K): V = ???
}
"#;
        let jar = source_jar(&[("scala/collection/mutable/Map.scala", source)]);
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request(jar.path().to_owned()),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.unwrap();
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("Scala producer should emit declaration facts");
        };
        assert!(
            members
                .iter()
                .find(|member| member.name == "apply")
                .is_some_and(|member| member.signature.is_none())
        );
        assert!(pack.shards[0].collection_flows.is_none());
        compile_pack(&pack, &Default::default()).unwrap();
    }

    #[test]
    fn scala_source_jar_preserves_infix_type_overloads_in_anonymous_class() {
        let source = r#"
package sample
trait Evidence
new Evidence {
  def compose[C](value: C <:< Any): C = value
  def compose[C](value: C =:= Any): C = value
}
"#;
        let jar = source_jar(&[("sample/Evidence.scala", source)]);
        let pack = ScalaSourceJarPackProducer
            .produce_exact_artifact(
                &request(jar.path().to_owned()),
                &ArtifactProducerLimits::default(),
            )
            .pack
            .unwrap();
        let AuthoredPayload::DeclarationFacts { members, .. } = &pack.shards[0].payload else {
            panic!("Scala producer should emit declaration facts");
        };
        let overloads = members
            .iter()
            .filter(|member| member.name == "compose")
            .collect::<Vec<_>>();

        assert_eq!(overloads.len(), 2, "members={members:#?}");
        assert_ne!(overloads[0].id, overloads[1].id);
        assert!(overloads.iter().all(|member| member.signature.is_some()));
        compile_pack(&pack, &Default::default()).unwrap();
    }

    #[test]
    fn scala_source_jar_is_deterministic_across_archive_order_and_path() {
        let first = source_jar(&[
            ("z/Second.scala", "package sample\nclass Second"),
            ("a/First.scala", "package sample\nclass First"),
        ]);
        let mut second = tempfile::NamedTempFile::new().unwrap();
        std::io::copy(&mut std::fs::File::open(first.path()).unwrap(), &mut second).unwrap();
        let first_pack = ScalaSourceJarPackProducer
            .produce_exact_artifact(
                &request(first.path().to_owned()),
                &ArtifactProducerLimits::default(),
            )
            .pack
            .unwrap();
        let second_pack = ScalaSourceJarPackProducer
            .produce_exact_artifact(
                &request(second.path().to_owned()),
                &ArtifactProducerLimits::default(),
            )
            .pack
            .unwrap();
        let first_compiled = compile_pack(&first_pack, &Default::default()).unwrap();
        let second_compiled = compile_pack(&second_pack, &Default::default()).unwrap();

        assert_eq!(
            first_compiled.manifest.semantic_sha256,
            second_compiled.manifest.semantic_sha256
        );
        assert_eq!(
            first_compiled.manifest_bytes,
            second_compiled.manifest_bytes
        );
        assert_eq!(first_compiled.shards, second_compiled.shards);
    }

    #[test]
    #[ignore = "requires BIFROST_SCALA_STDLIB_SOURCE_JAR pointing to a pinned source JAR"]
    fn pinned_scala_standard_library_source_smoke() {
        let path = std::env::var_os("BIFROST_SCALA_STDLIB_SOURCE_JAR")
            .map(std::path::PathBuf::from)
            .expect("set BIFROST_SCALA_STDLIB_SOURCE_JAR");
        let version = std::env::var("BIFROST_SCALA_STDLIB_VERSION")
            .expect("set BIFROST_SCALA_STDLIB_VERSION");
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request_for_version(path, &version),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.expect("real Scala source JAR pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("Scala source producer must emit declaration facts");
        };
        let compiled = compile_pack(&pack, &CompilerOptions::default()).unwrap_or_else(|errors| {
            for error in &errors {
                if let Some(index) = error
                    .path
                    .strip_prefix("$.shards[0].payload.members[")
                    .and_then(|path| path.split(']').next())
                    .and_then(|index| index.parse::<usize>().ok())
                {
                    eprintln!("invalid member: {:#?}", members[index]);
                }
                if let Some(index) = error
                    .path
                    .strip_prefix("$.shards[0].payload.types[")
                    .and_then(|path| path.split(']').next())
                    .and_then(|index| index.parse::<usize>().ok())
                {
                    eprintln!("invalid type: {:#?}", types[index]);
                }
            }
            panic!("pack compilation failed: {errors:#?}");
        });
        eprintln!(
            "Scala source smoke: types={}, members={}, stored_bytes={}, raw_bytes={}, completeness={:?}, diagnostics={:#?}",
            types.len(),
            members.len(),
            compiled
                .shards
                .iter()
                .map(|shard| shard.descriptor.stored_size)
                .sum::<u64>(),
            compiled
                .shards
                .iter()
                .map(|shard| shard.descriptor.raw_size)
                .sum::<u64>(),
            production.completeness,
            production.diagnostics
        );
        for expected in [
            "scala.Any",
            "scala.AnyRef",
            "scala.AnyVal",
            "scala.Predef",
            "scala.collection.Iterable",
        ] {
            assert!(
                types.iter().any(|fact| fact.name == expected),
                "missing {expected}; diagnostics={:#?}",
                production.diagnostics
            );
        }
        assert!(
            members.iter().any(|fact| fact.name == "hashCode"),
            "scala.Any.hashCode should come from source; diagnostics={:#?}",
            production.diagnostics
        );
    }

    #[test]
    fn malformed_scala_map_protocol_is_an_explicit_loss_at_any_display_cap() {
        let source = r#"
package scala.collection.mutable
trait Map[K, V] {
  def apply(key: String): V
  def update(key: K, value: V): Unit
  def foreach[U](f: ((K, V)) => U): Unit
}
"#;
        let jar = source_jar(&[("scala/collection/mutable/Map.scala", source)]);
        let produce = |max_diagnostics| {
            ScalaSourceJarPackProducer.produce_exact_artifact(
                &request(jar.path().to_owned()),
                &ArtifactProducerLimits {
                    max_diagnostics,
                    ..ArtifactProducerLimits::default()
                },
            )
        };
        let normal = produce(256);
        let quiet = produce(0);
        assert!(normal.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "scala.collection_flow.unproven"
                && diagnostic.declaration.as_deref() == Some("scala.collection.mutable.Map.apply")
        }));
        assert!(!normal.loss_report.exhaustive);
        assert_eq!(normal.loss_report, quiet.loss_report);
        assert_eq!(normal.completeness, quiet.completeness);
        assert_eq!(format!("{:?}", normal.pack), format!("{:?}", quiet.pack));
        assert!(quiet.suppressed_diagnostics.total() > 0);
    }

    #[test]
    fn scala_standard_library_map_emits_collection_flow_contracts() {
        let source = r#"
package scala.collection.mutable
trait Map[K, V] {
  def apply(key: K): V
  def update(key: K, value: V): Unit
  def foreach[U](f: ((K, V)) => U): Unit
}
"#;
        let jar = source_jar(&[("scala/collection/mutable/Map.scala", source)]);
        let pack = ScalaSourceJarPackProducer
            .produce_exact_artifact(
                &request(jar.path().to_owned()),
                &ArtifactProducerLimits::default(),
            )
            .pack
            .unwrap();
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("Scala producer should emit declaration facts");
        };
        let map = types
            .iter()
            .find(|fact| fact.name == SCALA_MUTABLE_MAP)
            .expect("exact standard Map declaration");
        assert_eq!(map.type_parameters, ["K", "V"]);
        let map_members = members
            .iter()
            .filter(|member| member.owner == map.id)
            .collect::<Vec<_>>();
        assert!(
            map_members
                .iter()
                .filter(|member| matches!(member.name.as_str(), "apply" | "update" | "foreach"))
                .all(|member| member.receiver.is_some())
        );
        let parameter_names = |name: &str| {
            map_members
                .iter()
                .find(|member| member.name == name)
                .and_then(|member| member.signature.as_ref())
                .map(|signature| {
                    signature
                        .parameters
                        .iter()
                        .map(|parameter| parameter.name.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_else(|| panic!("missing structured signature for {name}"))
        };
        assert_eq!(
            parameter_names("update"),
            [Some("key".to_owned()), Some("value".to_owned())]
        );
        assert_eq!(parameter_names("foreach"), [Some("f".to_owned())]);

        let flows = pack.shards[0]
            .collection_flows
            .as_ref()
            .expect("standard Map gets collection-flow facts");
        assert_eq!(flows.flows.len(), 3, "flows={flows:#?}");
        // `Map` is the declared receiver type, which an implementation may
        // override, so its contracts never select a dispatch target.
        assert!(
            flows
                .flows
                .iter()
                .all(|flow| flow.coverage == Some(Completeness::Partial)),
            "flows={flows:#?}"
        );
        let flow = |name: &str| {
            let member = map_members
                .iter()
                .find(|member| member.name == name)
                .expect("modeled Map member");
            flows
                .flows
                .iter()
                .find(|flow| flow.callable == member.id)
                .unwrap_or_else(|| panic!("missing collection flow for {name}"))
        };

        let apply = flow("apply");
        assert_eq!(
            apply.payload.receiver_substitution,
            Some(CsmiCollectionFlowSubstitution::ReceiverArguments {
                declaration: map.id.clone()
            })
        );
        assert_eq!(apply.payload.transfers.len(), 1);
        assert_eq!(
            apply.payload.transfers[0].destination.root,
            CsmiOutputBoundaryRoot::Result(CsmiOutputResultRoot {
                phase: CsmiOutputPhase::Output,
                role: CsmiResultRootRole::Result,
                position: 0,
            })
        );
        assert_eq!(
            apply.payload.transfers[0]
                .source
                .projection
                .as_ref()
                .unwrap()
                .steps
                .iter()
                .map(|step| step.kind.as_str())
                .collect::<Vec<_>>(),
            ["entry", "entry-value"]
        );

        let update = flow("update");
        assert_eq!(update.payload.transfers.len(), 1);
        assert!(matches!(
            update.payload.transfers[0].source.root,
            CsmiInputBoundaryRoot::Parameter(CsmiInputParameterRoot { position: 1, .. })
        ));
        assert!(matches!(
            update.payload.transfers[0].destination.root,
            CsmiOutputBoundaryRoot::Receiver(_)
        ));

        let foreach = flow("foreach");
        let invocation = foreach
            .payload
            .invocations
            .first()
            .expect("foreach publishes a callback boundary");
        assert_eq!(invocation.parameters.len(), 1);
        assert!(matches!(
            invocation.parameters[0],
            CsmiCollectionFlowShape::Product { ref components }
                if components.len() == 2
        ));
        assert_eq!(invocation.arguments.len(), 1);
        assert_eq!(
            invocation.arguments[0]
                .source
                .projection
                .as_ref()
                .unwrap()
                .steps[0]
                .args,
            Some(serde_json::json!({"key": {"kind": "all"}}))
        );
        compile_pack(&pack, &Default::default()).unwrap();
    }

    #[test]
    fn scala_non_library_map_does_not_inherit_standard_collection_flow() {
        let source = r#"
package example
trait Map[K, V] {
  def apply(key: K): V
  def update(key: K, value: V): Unit
  def foreach[U](f: ((K, V)) => U): Unit
}
"#;
        let jar = source_jar(&[("example/Map.scala", source)]);
        let mut request = request(jar.path().to_owned());
        request.activation[0]
            .package
            .as_mut()
            .expect("fixture package selector")
            .name = "com.example:maps".to_owned();
        let pack = ScalaSourceJarPackProducer
            .produce_exact_artifact(&request, &ArtifactProducerLimits::default())
            .pack
            .unwrap();
        assert!(pack.shards[0].collection_flows.is_none());
    }

    /// The released scala-library sources, not a reduced fixture: the
    /// protocol `mutable.Map` inherits, the `HashMap` overrides its factory
    /// dispatches to, and the factory result are all read from the archive.
    #[test]
    #[ignore = "requires BIFROST_SCALA_STDLIB_SOURCE_JAR pointing to scala-library-2.13.16-sources.jar"]
    #[brokk_bifrost_test_macros::hardwon(
        "#3130: the real scala-library inherits the Map protocol, so the producer published no contracts"
    )]
    fn scala_library_sources_publish_hash_map_dispatch_contracts() {
        let path = std::env::var_os("BIFROST_SCALA_STDLIB_SOURCE_JAR")
            .map(std::path::PathBuf::from)
            .expect("set BIFROST_SCALA_STDLIB_SOURCE_JAR");
        let production = ScalaSourceJarPackProducer.produce_exact_artifact(
            &request_for_version(path, "2.13.16"),
            &ArtifactProducerLimits::default(),
        );
        let pack = production.pack.expect("scala-library pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("Scala producer should emit declaration facts");
        };
        let type_id = |name: &str| {
            types
                .iter()
                .find(|fact| fact.name == name)
                .map(|fact| fact.id.clone())
                .unwrap_or_else(|| panic!("{name} declaration"))
        };
        let (map, hash_map) = (type_id(SCALA_MUTABLE_MAP), type_id(SCALA_MUTABLE_HASH_MAP));
        let flows = &pack.shards[0]
            .collection_flows
            .as_ref()
            .expect("scala-library publishes collection flows")
            .flows;
        let mut published = flows
            .iter()
            .map(|flow| {
                let member = members
                    .iter()
                    .find(|member| member.id == flow.callable)
                    .expect("flow callable is a published member");
                let owner = if member.owner == map {
                    "Map"
                } else if member.owner == hash_map {
                    "HashMap"
                } else {
                    "other"
                };
                (owner, member.name.as_str(), flow.coverage)
            })
            .collect::<Vec<_>>();
        published.sort_unstable_by_key(|(owner, name, _)| (*owner, *name));
        // `update` is declared by `mutable.MapOps`, ahead of every parent the
        // artifact cannot read. `apply` and `foreach` come after
        // `scala.Cloneable`, an alias of `java.lang.Cloneable`, so the
        // projection withholds them rather than assume that parent is empty.
        assert_eq!(
            published,
            [
                ("HashMap", "apply", Some(Completeness::Complete)),
                ("HashMap", "foreach", Some(Completeness::Complete)),
                ("HashMap", "update", Some(Completeness::Complete)),
                ("Map", "update", Some(Completeness::Partial)),
            ]
        );
        // Each withheld declaration is its own declaration gap (#8324): a
        // reject without one is unaccounted, and release verification refuses
        // the partial scala-library pack.
        let mut withheld = production
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "scala.collection_flow.unproven")
            .map(|diagnostic| {
                (
                    diagnostic.declaration.as_deref(),
                    diagnostic.source_entry.as_deref(),
                )
            })
            .collect::<Vec<_>>();
        withheld.sort_unstable();
        assert_eq!(
            withheld,
            [
                (Some("scala.collection.mutable.Map.apply"), None),
                (Some("scala.collection.mutable.Map.foreach"), None),
            ]
        );
        let factory = members
            .iter()
            .find(|member| member.owner == map && member.is_static && member.name == "apply")
            .expect("the mutable.Map factory apply");
        assert_eq!(
            factory.exact_return_classes,
            [TypeRef::Declared {
                id: hash_map.clone(),
                arguments: Vec::new(),
                nullable: false,
            }]
        );
        // The real pack is partial, so a call binds only through a complete
        // callable family: the factory and each HashMap protocol member.
        assert!(factory.callable_family_complete);
        for name in ["apply", "update", "foreach"] {
            assert!(
                members
                    .iter()
                    .filter(|member| member.owner == hash_map && member.name == name)
                    .any(|member| member.callable_family_complete),
                "HashMap.{name} is a complete callable family"
            );
        }
        assert_eq!(production.completeness, Completeness::Partial);
        compile_pack(&pack, &Default::default()).unwrap();
    }

    #[test]
    fn scala_visibility_uses_access_modifier_nodes() {
        let source = "class Surface { protected def inherited: Int = 1; private def hidden: Int = 2; def public: Int = 3 }";
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&language::LANGUAGE.into()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        let file = ProjectFile::new(std::env::temp_dir(), "Visibility.scala");
        let parsed = parse_scala_file(&file, source, &tree);
        let visibility = parsed
            .source_facts
            .as_ref()
            .unwrap()
            .scala
            .as_ref()
            .unwrap()
            .declarations
            .iter()
            .filter(|fact| fact.callable.is_some())
            .map(|fact| fact.visibility)
            .collect::<HashSet<_>>();
        assert!(visibility.contains(&ScalaDeclarationVisibility::Public));
        assert!(visibility.contains(&ScalaDeclarationVisibility::Protected));
        assert!(visibility.contains(&ScalaDeclarationVisibility::NonApi));
    }
}
