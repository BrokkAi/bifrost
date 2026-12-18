//! Shared Java declaration staging and semantic fact conversion.
use super::identity::{MemberIdentity, TypeIdentity, member_declaration_id, type_declaration_id};
use super::model::{GenericTraitBound, ImplementedTraitFact};
use super::producer::{
    ArtifactProducerLimits, ArtifactProduction, ArtifactProductionRequest, ExternalArtifactKind,
};
use super::producer::{BoundedProducerDiagnostics, ProductionLoss, ProductionLossReport};
use super::{AuthoredPayload, AuthoredShard};
use crate::analyzer::semantic_model::classfile::{MAX_CLASS_ENTRY_BYTES, zip::ZipArchive};
use crate::analyzer::semantic_model::classfile::{
    attributes::{Attribute, NestedClassFlags},
    class_file::{ClassFile, ClassFlags},
    constant_pool::ConstantPool,
    fields::{FieldFlags, FieldInfo},
    methods::{MethodFlags, MethodInfo},
};
pub use crate::analyzer::semantic_model::classfile::{
    class_entry_matches_binary, class_name_at, utf8_at,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_semantic_api::analyzer::semantic_model::Completeness;
use brokk_bifrost_semantic_api::analyzer::semantic_model::{
    HierarchyKind, Parameter, ParameterPassingMode, WildcardVariance,
};
use std::collections::BTreeSet;
use std::io::Read;

use brokk_bifrost_semantic_api::analyzer::semantic_model::{
    HierarchyFact, Locator, MemberFact, MemberKind, Signature, TypeFact, TypeKind, TypeRef,
    Visibility,
};

#[derive(Debug)]
pub struct JavaApiType {
    pub name: String,
    pub package_name: String,
    pub enclosing: Vec<String>,
    pub type_kind: TypeKind,
    pub visibility: Visibility,
    pub declared_visibility: Visibility,
    pub hierarchy_unknown_candidates: Vec<String>,
    pub hierarchy_unknown_unbounded: bool,
    pub hierarchy_unknown_truncated: bool,
    // Extraction-only: independent of callable-family completeness.
    pub source_hierarchy_complete: bool,
    pub hierarchy_unknown_edges: Vec<Option<SourceHierarchyUnknown>>,
    pub is_abstract: bool,
    pub is_sealed: bool,
    pub is_final: Option<bool>,
    pub callable_surface_complete: bool,
    pub jvm_inventory:
        Option<Box<brokk_bifrost_semantic_api::analyzer::semantic_model::JvmOwnerInventory>>,
    pub hidden_jvm_inventory:
        Option<Box<brokk_bifrost_semantic_api::analyzer::semantic_model::JvmOwnerInventory>>,
    pub type_parameters: Vec<String>,
    pub enclosing_type_parameters: Vec<String>,
    pub type_parameter_constraints:
        Vec<brokk_bifrost_semantic_api::analyzer::semantic_model::TypeParameterConstraint>,
    pub hierarchy: Vec<HierarchyFact>,
    pub locator: Box<Locator>,
    pub members: Vec<JavaApiMember>,
}

#[derive(Debug)]
pub struct SourceHierarchyUnknown {
    pub candidates: Vec<String>,
    pub unbounded: bool,
    pub argument_candidates: Vec<String>,
    pub argument_unbounded: bool,
    pub argument_truncated: bool,
}

#[derive(Debug)]
pub struct JavaApiMember {
    pub name: String,
    pub member_kind: MemberKind,
    pub visibility: Visibility,
    pub is_static: bool,
    pub is_abstract: bool,
    pub is_virtual: bool,
    pub non_overridable:
        Option<brokk_bifrost_semantic_api::analyzer::semantic_model::NonOverridableEvidence>,
    /// Whether the producer accounted for this member's complete owner/name
    /// callable family; set by `CallableFamilyCoverage::certify`.
    pub callable_family_complete: bool,
    pub signature: Option<Signature>,
    /// The declared bounds of this member's own type parameters, one entry per
    /// parameter and positionally aligned with `signature.type_parameters`,
    /// each holding that parameter's conjuncts in declared order.
    ///
    /// Kept beside the signature rather than derived from it: `Signature.bounds`
    /// is withheld when a bound names a type variable of an enclosing scope the
    /// producer could not read, and it also omits every `java.lang.Object`
    /// conjunct, while the identity of the member needs the dense declared
    /// form (#19009).
    pub type_parameter_bounds: Vec<Vec<TypeRef>>,
    pub locator: Locator,
}

/// Which owner/name callable families one owner's producer accounted for.
///
/// A family is complete when the owner's declarations were read in full and
/// no declaration with that name failed to decode. Both the class-file and the
/// source producers record failures here and certify members through
/// `certify`, so a family claim means the same thing in either kind of pack.
/// A declaration the producer omits on purpose (a synthetic or bridge method,
/// or a source member outside the public API surface) is not a failure: it is
/// not part of the family that callers outside the owner can select.
#[derive(Default)]
pub struct CallableFamilyCoverage {
    pub owner_incomplete: bool,
    pub incomplete_names: HashSet<String>,
}

impl CallableFamilyCoverage {
    /// The owner's declarations could not all be read, so no family is known.
    pub fn mark_owner_incomplete(&mut self) {
        self.owner_incomplete = true;
    }

    /// A declaration named `name` could not be represented.
    pub fn mark_name_incomplete(&mut self, name: &str) {
        self.incomplete_names.insert(name.to_owned());
    }

    pub fn is_complete(&self) -> bool {
        !self.owner_incomplete && self.incomplete_names.is_empty()
    }

    /// Certifies each member whose family is complete. A truncated record
    /// budget leaves every family open.
    pub fn certify(&self, members: &mut [JavaApiMember], record_limit_hit: bool) {
        let owner_complete = !self.owner_incomplete && !record_limit_hit;
        for member in members {
            member.callable_family_complete =
                owner_complete && !self.incomplete_names.contains(&member.name);
        }
    }
}

#[derive(Debug)]
pub struct SourceLossBudget {
    pub remaining: usize,
    pub remaining_bytes: usize,
    pub exhausted: bool,
}

impl SourceLossBudget {
    pub fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            remaining_bytes: 16 * 1024 * 1024,
            exhausted: false,
        }
    }

    pub fn record(
        &mut self,
        report: &mut ProductionLossReport,
        loss: ProductionLoss,
        additional_bytes: usize,
    ) -> Option<usize> {
        if self.exhausted {
            return None;
        }
        let payload = match &loss {
            ProductionLoss::VerifiedDeclaration { key, reason } => {
                key.as_str().len().saturating_add(reason.len())
            }
            ProductionLoss::MissingEntry {
                source_entry,
                reason,
            } => source_entry.len().saturating_add(reason.len()),
            ProductionLoss::Unscoped => 0,
        };
        let bytes = std::mem::size_of::<ProductionLoss>()
            .saturating_add(payload)
            .saturating_add(additional_bytes);
        if !self.reserve(report, bytes) {
            return None;
        }
        let index = report.losses.len();
        report.losses.push(loss);
        Some(index)
    }

    /// Reserve one bounded auxiliary item without creating a loss event.
    pub fn reserve(&mut self, report: &mut ProductionLossReport, bytes: usize) -> bool {
        if self.exhausted {
            return false;
        }
        if self.remaining == 0 || bytes > self.remaining_bytes {
            self.exhausted = true;
            report.losses.push(ProductionLoss::Unscoped);
            return false;
        }
        self.remaining -= 1;
        self.remaining_bytes -= bytes;
        true
    }
}

pub fn source_record_loss(
    report: &mut Option<&mut ProductionLossReport>,
    budget: &mut Option<&mut SourceLossBudget>,
    loss: ProductionLoss,
    additional_bytes: usize,
) -> Option<usize> {
    let report = report.as_deref_mut()?;
    if let Some(budget) = budget.as_deref_mut() {
        budget.record(report, loss, additional_bytes)
    } else {
        let index = report.losses.len();
        report.losses.push(loss);
        Some(index)
    }
}

pub fn source_open_loss(
    report: &mut Option<&mut ProductionLossReport>,
    budget: &mut Option<&mut SourceLossBudget>,
) {
    source_open_loss_with_context(report, budget, 0);
}

pub fn source_open_loss_with_context(
    report: &mut Option<&mut ProductionLossReport>,
    budget: &mut Option<&mut SourceLossBudget>,
    context_bytes: usize,
) {
    // Account for the diagnostic retained alongside this loss as well as the
    // ledger entry, including repeated paths and fixed diagnostic metadata.
    source_record_loss(
        report,
        budget,
        ProductionLoss::Unscoped,
        context_bytes.saturating_add(4096),
    );
}

pub fn source_loss_exhausted(budget: &Option<&mut SourceLossBudget>) -> bool {
    budget.as_deref().is_some_and(|budget| budget.exhausted)
}

pub fn java_api_facts(
    declarations: Vec<JavaApiType>,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    java_api_facts_with_loss_report(declarations, max_records, diagnostics, None)
}

pub fn java_api_facts_with_loss_report(
    declarations: Vec<JavaApiType>,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    loss_report: Option<&mut ProductionLossReport>,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    java_api_facts_with_loss_budget(declarations, max_records, diagnostics, loss_report, None)
}

pub fn jdk_curated_java_api_facts_with_loss_budget(
    declarations: Vec<JavaApiType>,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    loss_report: Option<&mut ProductionLossReport>,
    budget: Option<&mut SourceLossBudget>,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    lower_java_api_facts(
        declarations,
        max_records,
        diagnostics,
        loss_report,
        budget,
        |member, curated| member.callable_family_complete || curated.is_some(),
    )
}

pub fn java_api_facts_with_loss_budget(
    declarations: Vec<JavaApiType>,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    loss_report: Option<&mut ProductionLossReport>,
    budget: Option<&mut SourceLossBudget>,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    lower_java_api_facts(
        declarations,
        max_records,
        diagnostics,
        loss_report,
        budget,
        |member, _| member.callable_family_complete,
    )
}

fn lower_java_api_facts(
    declarations: Vec<JavaApiType>,
    max_records: usize,
    diagnostics: &mut BoundedProducerDiagnostics,
    mut loss_report: Option<&mut ProductionLossReport>,
    mut budget: Option<&mut SourceLossBudget>,
    family_complete: fn(&JavaApiMember, Option<&str>) -> bool,
) -> (Vec<TypeFact>, Vec<MemberFact>) {
    let mut type_ids = HashMap::default();
    for declaration in &declarations {
        type_ids.insert(
            declaration.name.clone(),
            type_declaration_id(TypeIdentity {
                ecosystem: "jvm",
                name: &declaration.name,
            }),
        );
    }
    let mut types = Vec::new();
    let mut members: Vec<MemberFact> = Vec::new();
    for declaration in declarations {
        if types.len().saturating_add(members.len()) >= max_records {
            source_open_loss(&mut loss_report, &mut budget);
            diagnostics.warning(
                "limit.records",
                None,
                format!("producer stopped after {} declaration records", max_records),
            );
            break;
        }
        let owner_name = declaration.name.clone();
        let type_id = type_ids
            .get(&declaration.name)
            .expect("parsed Java type receives an id")
            .clone();
        types.push(TypeFact {
            jvm_hierarchy_only: None,
            type_parameter_kinds: Vec::new(),
            alias_target: None,
            tuple_fields: None,
            implemented_traits_complete: false,
            generic_trait_impls_complete: false,
            jvm_inventory: declaration.jvm_inventory.map(|inventory| *inventory),
            type_parameter_defaults: Vec::new(),
            implemented_traits: Vec::new(),
            generic_trait_impls: Vec::new(),
            runtime_bases: None,
            ambient_use: None,
            id: type_id.clone(),
            name: declaration.name,
            type_kind: declaration.type_kind,
            visibility: declaration.visibility,
            is_abstract: declaration.is_abstract,
            is_final: declaration.is_final,
            is_sealed: declaration.is_sealed,
            callable_surface_complete: declaration.callable_surface_complete
                && declaration.members.len()
                    < max_records.saturating_sub(types.len() + members.len()),
            has_explicit_type_terms: false,
            type_parameters: declaration.type_parameters,
            type_parameter_constraints: declaration.type_parameter_constraints,
            enclosing_type_parameters: declaration.enclosing_type_parameters,
            declaration_type_parameter_bounds: None,
            underlying_type: None,
            value_semantics: None,
            embedded_types: Vec::new(),
            hierarchy: declaration.hierarchy,
            aliases: Vec::new(),
            extension_surfaces: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: *declaration.locator,
        });
        for mut member in declaration.members {
            if types.len().saturating_add(members.len()) >= max_records {
                let owner = types.last_mut().expect("owner fact precedes its members");
                owner.callable_surface_complete = false;
                if let Some(inventory) = &mut owner.jvm_inventory {
                    inventory.callables_complete = false;
                    inventory.values_complete = false;
                    inventory.types_complete = false;
                    inventory.supertypes_complete = false;
                    for member in &mut inventory.additional_members {
                        member.callable_family_complete = false;
                    }
                }
                for member in members.iter_mut().filter(|member| member.owner == type_id) {
                    member.callable_family_complete = false;
                }
                source_open_loss(&mut loss_report, &mut budget);
                diagnostics.warning(
                    "limit.records",
                    None,
                    format!("producer stopped after {} declaration records", max_records),
                );
                break;
            }
            let parameter_types = member
                .signature
                .as_ref()
                .map(|signature| {
                    signature
                        .parameters
                        .iter()
                        .map(|parameter| parameter.r#type.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let generic_arity = member
                .signature
                .as_ref()
                .map_or(0, |signature| signature.type_parameters.len());
            let method_type_parameters: &[String] = member
                .signature
                .as_ref()
                .map_or(&[], |signature| signature.type_parameters.as_slice());
            // For a certified Java self-return, hash the outer return type by
            // the owning class's canonical JVM name, as binary lowering does
            // before certification. The signature keeps the declared type.
            // This is the Java-source case of #21630's rule that a declared
            // type hashes by its canonical name.
            let identity_return = member.signature.as_ref().and_then(|signature| {
                signature.returns.as_ref().map(|returns| match returns {
                    TypeRef::Declared {
                        id,
                        arguments,
                        nullable,
                    } if id == &type_id => TypeRef::Named {
                        name: owner_name.clone(),
                        arguments: arguments.clone(),
                        nullable: *nullable,
                    },
                    other => other.clone(),
                })
            });
            let id = member_declaration_id(MemberIdentity {
                owner_id: &type_id,
                kind: member.member_kind,
                is_static: member.is_static,
                parameter_arity: parameter_types.len(),
                name: &member.name,
                generic_arity,
                parameter_types: &parameter_types,
                parameter_variadics: &[],
                extension_receiver: None,
                return_type: identity_return.as_ref(),
                method_type_parameters,
                type_parameter_bounds: &member.type_parameter_bounds,
            });
            let curated_member_id = curated_jdk_member_ids(
                &owner_name,
                member.member_kind,
                member.is_static,
                &member.name,
                &parameter_types,
            );
            let aliases = curated_member_id.into_iter().map(str::to_owned).collect();
            if let (Some(formal_name), Some(signature)) = (
                curated_jdk_formal_name(
                    &owner_name,
                    member.member_kind,
                    member.is_static,
                    &member.name,
                    &parameter_types,
                ),
                member.signature.as_mut(),
            ) {
                debug_assert_eq!(signature.parameters.len(), 1);
                signature.parameters[0].name = Some(formal_name.to_owned());
            }
            let family_complete = family_complete(&member, curated_member_id);
            let fact = MemberFact {
                target_independent: None,
                inherent_impl_self_arguments: None,
                inherent_impl_bounds: None,
                implemented_trait: None,
                self_form: None,
                non_overridable: member.non_overridable,
                ambient_use: None,
                value_type: None,
                proxied_type: None,
                id,
                owner: type_id.clone(),
                name: member.name,
                member_kind: member.member_kind,
                visibility: member.visibility,
                is_static: member.is_static,
                is_abstract: member.is_abstract,
                is_virtual: member.is_virtual,
                implicit_operation: None,
                explicit_operation: None,
                callable_family_complete: family_complete
                    && matches!(
                        member.member_kind,
                        MemberKind::Constructor | MemberKind::Method
                    )
                    && member.signature.is_some(),
                exact_return_classes: Vec::new(),
                signature: member.signature,
                receiver: None,
                extension_receiver: None,
                extension_receiver_constraints: Vec::new(),
                aliases,
                rust_stability: None,
                guard: None,
                locator: member.locator,
            };
            if matches!(fact.visibility, Visibility::Public | Visibility::Protected) {
                members.push(fact);
            } else {
                types
                    .last_mut()
                    .expect("owner fact precedes its members")
                    .jvm_inventory
                    .as_mut()
                    .expect("class-file inventory carries non-public members")
                    .additional_members
                    .push(fact);
            }
        }
    }
    (types, members)
}

pub fn curated_jdk_formal_name(
    owner: &str,
    kind: MemberKind,
    is_static: bool,
    name: &str,
    parameter_types: &[TypeRef],
) -> Option<&'static str> {
    match curated_jdk_member_ids(owner, kind, is_static, name, parameter_types)? {
        "member.system.getenv-string" => Some("name"),
        "member.runtime.exec-string" => Some("command"),
        "member.statement.execute" | "member.statement.executequery" => Some("sql"),
        "member.files.delete-if-exists-path" => Some("path"),
        "member.string.trim" | "member.string.strip" => None,
        _ => unreachable!("reviewed JDK member IDs have reviewed formal names"),
    }
}

pub fn curated_jdk_member_ids(
    owner: &str,
    kind: MemberKind,
    is_static: bool,
    name: &str,
    parameter_types: &[TypeRef],
) -> Option<&'static str> {
    if kind != MemberKind::Method {
        return None;
    }
    if parameter_types.is_empty() {
        // Java SE 21 declares exactly these no-argument String families. Keep
        // the review attached to the owner, receiver form, and arity; source
        // parsing alone cannot certify a complete overload family.
        return match (owner, is_static, name) {
            ("java.lang.String", false, "trim") => Some("member.string.trim"),
            ("java.lang.String", false, "strip") => Some("member.string.strip"),
            _ => None,
        };
    }
    if parameter_types.len() != 1 {
        return None;
    }
    let TypeRef::Named {
        name: parameter_type,
        arguments,
        ..
    } = &parameter_types[0]
    else {
        return None;
    };
    if !arguments.is_empty() {
        return None;
    }
    match (owner, is_static, name, parameter_type.as_str()) {
        ("java.lang.System", true, "getenv", "java.lang.String") => {
            Some("member.system.getenv-string")
        }
        ("java.lang.Runtime", false, "exec", "java.lang.String") => {
            Some("member.runtime.exec-string")
        }
        ("java.sql.Statement", false, "execute", "java.lang.String") => {
            Some("member.statement.execute")
        }
        ("java.sql.Statement", false, "executeQuery", "java.lang.String") => {
            Some("member.statement.executequery")
        }
        ("java.nio.file.Files", true, "deleteIfExists", "java.nio.file.Path") => {
            Some("member.files.delete-if-exists-path")
        }
        _ => None,
    }
}

#[allow(clippy::large_enum_variant)] // A class entry is consumed immediately; avoid allocating each declaration.
pub enum ClassEntryResult {
    Declaration(JavaApiType),
    Excluded,
    Skipped,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnclosingScope {
    pub class: String,
    /// Method name followed by its descriptor, as `EnclosingMethod` names it.
    /// `None` for a member class, and for a local or anonymous class declared
    /// in an initializer (`method_index` 0).
    pub method: Option<String>,
}

/// The scope whose type variables a class's signatures may name. A local or
/// anonymous class sees its enclosing method's type parameters and, unless
/// that method is static, its enclosing class's chain; a non-static member
/// class sees its outer class's chain; a static member or top-level class
/// sees none.
pub fn enclosing_scope(class: &ClassFile) -> Option<EnclosingScope> {
    if let Some((class_index, method_index)) =
        class
            .attributes()
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::EnclosingMethod {
                    class_index,
                    method_index,
                } => Some((*class_index, *method_index)),
                _ => None,
            })
    {
        let method = match class.constant_pool().get(method_index as usize) {
            Some(ConstantPool::NameAndType {
                name_index,
                descriptor_index,
            }) => Some(format!(
                "{}{}",
                utf8_at(class, *name_index)?,
                utf8_at(class, *descriptor_index)?
            )),
            _ => None,
        };
        return Some(EnclosingScope {
            class: class_name_at(class, class_index)?,
            method,
        });
    }
    let name = class_name_at(class, class.this_class())?;
    class.attributes().iter().find_map(|attribute| {
        let Attribute::InnerClasses { classes } = attribute else {
            return None;
        };
        classes.iter().find_map(|entry| {
            (class_name_at(class, entry.inner_class_info_index()).as_deref() == Some(&name)
                && entry.outer_class_info_index() != 0
                && !entry
                    .inner_class_access_flags()
                    .contains(NestedClassFlags::ACC_STATIC))
            .then(|| class_name_at(class, entry.outer_class_info_index()))
            .flatten()
            .map(|class| EnclosingScope {
                class,
                method: None,
            })
        })
    })
}

#[allow(clippy::too_many_arguments)]
pub fn class_api_type(
    jar_name: &str,
    class_entry: &str,
    bytes: &[u8],
    resolve_enclosing: &mut dyn FnMut(&EnclosingScope) -> Option<Vec<String>>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> ClassEntryResult {
    if *remaining_records == 0 {
        *record_limit_hit = true;
        return ClassEntryResult::Skipped;
    }
    let Ok(class_file) = crate::analyzer::semantic_model::classfile::class_file::parse(bytes)
    else {
        take_record(remaining_records, record_limit_hit);
        return ClassEntryResult::Invalid;
    };
    class_api_type_decoded(
        jar_name,
        class_entry,
        &class_file,
        resolve_enclosing,
        max_depth,
        remaining_records,
        record_limit_hit,
        diagnostics,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn class_api_type_decoded(
    jar_name: &str,
    class_entry: &str,
    class_file: &ClassFile,
    resolve_enclosing: &mut dyn FnMut(&EnclosingScope) -> Option<Vec<String>>,
    max_depth: usize,
    remaining_records: &mut usize,
    record_limit_hit: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> ClassEntryResult {
    if !take_record(remaining_records, record_limit_hit) {
        return ClassEntryResult::Skipped;
    }
    let Some(enclosing_names) = BinaryEnclosingNames::new(class_file) else {
        return ClassEntryResult::Invalid;
    };
    let flags = class_file.access_flags();
    // #10572: impossible class-finality claims must not enter generated packs.
    let has_permitted_subclasses = class_file
        .attributes()
        .iter()
        .any(|attribute| matches!(attribute, Attribute::PermittedSubclasses));
    if invalid_class_finality(
        flags.contains(ClassFlags::ACC_FINAL),
        flags.contains(ClassFlags::ACC_INTERFACE),
        has_permitted_subclasses,
    ) {
        return ClassEntryResult::Invalid;
    }
    match crate::analyzer::semantic_model::classfile::module_class_status(class_entry, class_file) {
        crate::analyzer::semantic_model::classfile::ModuleClassStatus::Descriptor => {
            return ClassEntryResult::Excluded;
        }
        crate::analyzer::semantic_model::classfile::ModuleClassStatus::Invalid => {
            return ClassEntryResult::Invalid;
        }
        crate::analyzer::semantic_model::classfile::ModuleClassStatus::Ordinary => {}
    }
    let Some(internal_name) = class_name_at(class_file, class_file.this_class()) else {
        return ClassEntryResult::Invalid;
    };
    // An unreadable enclosing chain leaves the class's scope unknown: its
    // signatures may name type variables nobody can account for, so no family
    // of this owner is certified. The resolver's caller reports the class it
    // could not reread.
    let (enclosing_type_parameters, enclosing_scope_known) =
        match enclosing_scope(class_file).map(|scope| resolve_enclosing(&scope)) {
            Some(Some(parameters)) => (parameters, true),
            Some(None) => (Vec::new(), false),
            None => (Vec::new(), true),
        };
    let name = enclosing_names.name(&internal_name);
    let visibility = binary_class_visibility(class_file, &internal_name);
    // A generic Signature is a projection of the class-file header, not an
    // independent list of ancestors. Retain the raw JVM identities until the
    // whole ordered list (including an interface's Object superclass) agrees.
    let header = classfile_raw_hierarchy(class_file, &internal_name);
    let signature_count = class_file
        .attributes()
        .iter()
        .filter(|attribute| matches!(attribute, Attribute::Signature { .. }))
        .count();
    let signature = signature_attribute(class_file.attributes(), class_file);
    let parsed_signature = signature.and_then(|signature| {
        let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
        cursor
            .parse_class_signature_with_binary_names()
            .filter(|_| cursor.at_end())
    });
    let signature_matches = match (&header, &parsed_signature, signature_count) {
        (Some(_), None, 0) => true,
        (Some(header), Some((_, edges, binary_names)), 1) => {
            header.len() == edges.len()
                && header
                    .iter()
                    .zip(edges.iter().zip(binary_names))
                    .all(|((kind, name), (edge, raw))| *kind == edge.hierarchy_kind && name == raw)
        }
        _ => false,
    };
    let mut scope_parameters = enclosing_type_parameters.to_vec();
    if signature_matches && let Some((parameters, _, _)) = &parsed_signature {
        scope_parameters.extend(parameters.iter().cloned());
    }
    let hierarchy_unresolved = parsed_signature
        .as_ref()
        .filter(|_| signature_matches)
        .and_then(|(_, hierarchy, _)| {
            unresolved_type_variable(
                hierarchy.iter().map(|relation| &relation.target),
                &[&scope_parameters],
            )
        })
        .map(str::to_owned);
    if let Some(parameter) = &hierarchy_unresolved {
        report_unresolved_parameter(class_file, class_entry, &name, parameter, diagnostics);
    }
    let mut callable_families = CallableFamilyCoverage::default();
    if !signature_matches || hierarchy_unresolved.is_some() || !enclosing_scope_known {
        callable_families.mark_owner_incomplete();
    }
    if !signature_matches {
        diagnostics.warning_for_declaration(
            "java.class.unsupported_signature",
            Some(class_entry.to_owned()),
            &name,
            "class signature and erased superclass/interface list cannot be reconciled",
        );
    }
    let supertypes_complete =
        signature_matches && hierarchy_unresolved.is_none() && enclosing_scope_known;
    let (type_parameters, inventory_hierarchy, generic_hierarchy) =
        match (header.as_ref(), parsed_signature) {
            (Some(_), Some((parameters, mut edges, binary_names)))
                if signature_matches && hierarchy_unresolved.is_none() =>
            {
                for (edge, raw) in edges.iter_mut().zip(binary_names) {
                    // Set the outer identity from the proven raw class-file name;
                    // normalize only the generic arguments independently.
                    if let TypeRef::Named {
                        name, arguments, ..
                    } = &mut edge.target
                    {
                        *name = enclosing_names.name(&raw);
                        for argument in arguments {
                            normalize_binary_type_ref(argument, &enclosing_names);
                        }
                    }
                }
                (parameters, edges, true)
            }
            (Some(header), Some((parameters, _, _))) if signature_matches => (
                parameters,
                header
                    .iter()
                    .map(|(kind, raw)| HierarchyFact {
                        hierarchy_kind: *kind,
                        target: TypeRef::named(enclosing_names.name(raw)),
                        declaration_ordinal: None,
                    })
                    .collect(),
                false,
            ),
            (Some(header), None) if signature_matches => (
                Vec::new(),
                header
                    .iter()
                    .map(|(kind, raw)| HierarchyFact {
                        hierarchy_kind: *kind,
                        target: TypeRef::named(enclosing_names.name(raw)),
                        declaration_ordinal: None,
                    })
                    .collect(),
                false,
            ),
            _ => (Vec::new(), Vec::new(), false),
        };
    let mut hierarchy = inventory_hierarchy.clone();
    if let Some((_, raw)) = header.as_ref().and_then(|header| header.first())
        && (raw == "java/lang/Object"
            || (!generic_hierarchy
                && matches!(raw.as_str(), "java/lang/Enum" | "java/lang/Record")))
        && !hierarchy.is_empty()
    {
        hierarchy.remove(0);
    }
    let mut members = Vec::new();
    let mut field_types_complete = true;
    for field in class_file.fields() {
        if let Some(member) = class_field_member(
            jar_name,
            class_entry,
            &name,
            &scope_parameters,
            class_file,
            &enclosing_names,
            field,
            max_depth,
            &mut field_types_complete,
            diagnostics,
        ) {
            if !take_record(remaining_records, record_limit_hit) {
                break;
            }
            members.push(member);
        }
    }
    for method in class_file.methods() {
        if *record_limit_hit {
            break;
        }
        if let Some(member) = class_method_member(
            jar_name,
            class_entry,
            &name,
            &scope_parameters,
            class_file,
            &enclosing_names,
            method,
            max_depth,
            &mut callable_families,
            diagnostics,
        ) {
            if !take_record(remaining_records, record_limit_hit) {
                break;
            }
            members.push(member);
        }
    }
    callable_families.certify(&mut members, *record_limit_hit);
    let type_kind = if class_file
        .attributes()
        .iter()
        .any(|attribute| matches!(attribute, Attribute::Record))
    {
        TypeKind::Record
    } else if flags.contains(ClassFlags::ACC_ANNOTATION) {
        TypeKind::Annotation
    } else if flags.contains(ClassFlags::ACC_ENUM) {
        TypeKind::Enum
    } else if flags.contains(ClassFlags::ACC_INTERFACE) {
        TypeKind::Interface
    } else {
        TypeKind::Class
    };
    // Count declarations selectable from Java source. JLS 13.1 distinguishes
    // synthetic constructs from implicit declarations, and javac excludes
    // synthetic symbols from member lookup. Keep mandated/implicit members
    // (default constructors, enum values/valueOf, record accessors) counted.
    // Kotlin's @JvmSynthetic is a known exception: a real declaration hidden
    // from Java. Kotlin/Scala producers currently emit jvm_inventory = None;
    // revisit this rule before a Kotlin viewer consumes this inventory.
    // Decode failures and exhausted budgets still leave the namespace open.
    let values_complete = field_types_complete
        && !*record_limit_hit
        && members
            .iter()
            .filter(|member| matches!(member.member_kind, MemberKind::Field | MemberKind::Constant))
            .count()
            == class_file
                .fields()
                .iter()
                .filter(|field| !field.access_flags().contains(FieldFlags::ACC_SYNTHETIC))
                .count();
    let callables_complete = !*record_limit_hit
        && callable_families.is_complete()
        && members
            .iter()
            .filter(|member| {
                matches!(
                    member.member_kind,
                    MemberKind::Method | MemberKind::Constructor
                )
            })
            .count()
            == class_file
                .methods()
                .iter()
                .filter(|method| {
                    !method
                        .access_flags()
                        .intersects(MethodFlags::ACC_SYNTHETIC | MethodFlags::ACC_BRIDGE)
                        && utf8_at(class_file, method.name_index()) != Some("<clinit>")
                })
                .count();
    let mut nested_types = Vec::new();
    let mut types_complete = true;
    for attribute in class_file.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for inner in classes {
            if class_name_at(class_file, inner.outer_class_info_index()).as_deref()
                != Some(internal_name.as_str())
            {
                continue;
            }
            match (
                utf8_at(class_file, inner.inner_name_index()),
                class_name_at(class_file, inner.inner_class_info_index()),
            ) {
                (Some(simple), Some(binary)) => nested_types.push(
                    brokk_bifrost_semantic_api::analyzer::semantic_model::JvmNestedType {
                        name: simple.to_owned(),
                        owner_fqn: enclosing_names.name(&binary),
                        visibility: nested_visibility(inner.inner_class_access_flags()),
                        is_static: inner
                            .inner_class_access_flags()
                            .contains(NestedClassFlags::ACC_STATIC),
                    },
                ),
                _ => types_complete = false,
            }
        }
    }
    let jvm_inventory = Some(Box::new(
        brokk_bifrost_semantic_api::analyzer::semantic_model::JvmOwnerInventory {
            enclosing_type_parameters: Vec::new(),
            callables_complete,
            values_complete,
            types_complete,
            supertypes_complete,
            supertypes: inventory_hierarchy,
            nested_types,
            additional_members: Vec::new(),
        },
    ));
    ClassEntryResult::Declaration(JavaApiType {
        enclosing_type_parameters: enclosing_type_parameters
            .iter()
            .filter(|parameter| !type_parameters.contains(parameter))
            .cloned()
            .collect(),
        name: name.clone(),
        package_name: internal_name
            .rsplit_once('/')
            .map_or_else(String::new, |(package, _)| package.replace('/', ".")),
        enclosing: Vec::new(),
        type_kind,
        visibility,
        declared_visibility: visibility,
        hierarchy_unknown_candidates: Vec::new(),
        hierarchy_unknown_unbounded: false,
        hierarchy_unknown_truncated: false,
        source_hierarchy_complete: false,
        hierarchy_unknown_edges: Vec::new(),
        is_abstract: flags.contains(ClassFlags::ACC_ABSTRACT),
        is_final: Some(flags.contains(ClassFlags::ACC_FINAL)),
        is_sealed: has_permitted_subclasses,
        callable_surface_complete: false,
        jvm_inventory,
        hidden_jvm_inventory: None,
        type_parameters,
        type_parameter_constraints: Vec::new(),
        hierarchy,
        locator: Box::new(Locator::Artifact {
            path: jar_name.to_owned(),
            symbol: class_entry.to_owned(),
        }),
        members,
    })
}

/// Validate and retain the exact erased class-file parent list. Duplicate
/// superclass/interface identities cannot certify a complete JVM hierarchy.
fn classfile_raw_hierarchy(
    class_file: &ClassFile,
    this_name: &str,
) -> Option<Vec<(HierarchyKind, String)>> {
    let mut result = Vec::new();
    let mut seen = HashSet::default();
    let valid = |name: &str| {
        !name.contains(['.', ';', '[', '\\', '\0']) && !name.split('/').any(str::is_empty)
    };
    if class_file.super_class() == 0 {
        if this_name != "java/lang/Object"
            || class_file
                .access_flags()
                .contains(ClassFlags::ACC_INTERFACE)
        {
            return None;
        }
    } else {
        let parent = class_name_at(class_file, class_file.super_class())?;
        if class_file
            .access_flags()
            .contains(ClassFlags::ACC_INTERFACE)
            && parent != "java/lang/Object"
        {
            return None;
        }
        if !valid(&parent) || !seen.insert(parent.clone()) {
            return None;
        }
        result.push((HierarchyKind::Extends, parent));
    }
    for interface in class_file.interfaces() {
        let name = class_name_at(class_file, *interface)?;
        if !valid(&name) || !seen.insert(name.clone()) {
            return None;
        }
        result.push((HierarchyKind::Implements, name));
    }
    Some(result)
}

pub fn unresolved_type_variable<'a>(
    types: impl IntoIterator<Item = &'a TypeRef>,
    scopes: &[&[String]],
) -> Option<&'a str> {
    let mut pending = types.into_iter().collect::<Vec<_>>();
    while let Some(r#type) = pending.pop() {
        match r#type {
            TypeRef::TypeParameter { name } => {
                if !scopes.iter().any(|scope| scope.contains(name)) {
                    return Some(name);
                }
            }
            TypeRef::Projection { .. } | TypeRef::Unknown => {}
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments);
            }
            TypeRef::Array { element }
            | TypeRef::ByRef { element, .. }
            | TypeRef::Pointer { element }
            | TypeRef::Slice { element }
            | TypeRef::FixedArray { element, .. }
            | TypeRef::Channel { element, .. } => pending.push(element),
            TypeRef::Map { key, value } => pending.extend([&**key, &**value]),
            TypeRef::Wildcard { bound, .. } => pending.extend(bound.as_deref()),
            TypeRef::Tuple { elements } => pending.extend(elements),
            TypeRef::Function { parameters, result } => {
                pending.extend(parameters.iter().map(|parameter| &parameter.r#type));
                pending.extend(result.as_deref());
            }
        }
    }
    None
}

fn report_unresolved_parameter(
    class: &ClassFile,
    class_entry: &str,
    declaration: &str,
    parameter: &str,
    diagnostics: &mut BoundedProducerDiagnostics,
) {
    let enclosing = class
        .attributes()
        .iter()
        .find_map(|attribute| {
            let Attribute::EnclosingMethod {
                class_index,
                method_index,
            } = attribute
            else {
                return None;
            };
            let owner = class_name_at(class, *class_index).unwrap_or_default();
            let method = match class.constant_pool().get(*method_index as usize) {
                Some(ConstantPool::NameAndType { name_index, .. }) => {
                    utf8_at(class, *name_index).unwrap_or("<unknown>")
                }
                _ => "<initializer>",
            };
            Some(format!(
                "; local or anonymous class enclosed by {owner}.{method}"
            ))
        })
        .unwrap_or_default();
    diagnostics.warning_for_declaration(
        "java.class.unresolved_type_parameter", Some(class_entry.to_owned()), declaration,
        format!("{declaration}: unresolved type parameter {parameter}{enclosing}; erased signature retained"),
    );
}

#[allow(clippy::too_many_arguments)]
fn class_field_member(
    jar_name: &str,
    class_entry: &str,
    owner_name: &str,
    owner_type_parameters: &[String],
    class_file: &ClassFile,
    enclosing_names: &BinaryEnclosingNames,
    field: &FieldInfo,
    max_depth: usize,
    field_types_complete: &mut bool,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<JavaApiMember> {
    let flags = field.access_flags();
    let visibility = field_visibility(flags);
    if flags.contains(FieldFlags::ACC_SYNTHETIC) {
        return None;
    }
    let Some(name) = utf8_at(class_file, field.name_index()) else {
        *field_types_complete = false;
        diagnostics.warning_for_declaration(
            "java.class.unsupported_field_signature",
            Some(class_entry.to_owned()),
            owner_name,
            "could not decode field name",
        );
        return None;
    };
    let name = name.to_owned();
    let Some(descriptor) = utf8_at(class_file, field.descriptor_index()) else {
        *field_types_complete = false;
        diagnostics.warning_for_declaration(
            "java.class.unsupported_field_signature",
            Some(class_entry.to_owned()),
            format!("{owner_name}.{name}"),
            "could not read field descriptor",
        );
        return None;
    };
    let signature_count = field
        .attributes()
        .iter()
        .filter(|attribute| matches!(attribute, Attribute::Signature { .. }))
        .count();
    let parsed_generic =
        signature_attribute(field.attributes(), class_file).and_then(|signature| {
            let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
            cursor.parse_type(0).filter(|_| cursor.at_end())
        });
    if signature_count != 0 && (signature_count != 1 || parsed_generic.is_none()) {
        *field_types_complete = false;
        diagnostics.warning_for_declaration(
            "java.class.unsupported_field_signature",
            Some(class_entry.to_owned()),
            format!("{owner_name}.{name}"),
            "could not fully decode generic field signature",
        );
    }
    let mut decoded = (signature_count == 1)
        .then_some(parsed_generic)
        .flatten()
        .filter(|field_type| {
            if let Some(parameter) =
                unresolved_type_variable([field_type], &[owner_type_parameters])
            {
                *field_types_complete = false;
                report_unresolved_parameter(
                    class_file,
                    class_entry,
                    &format!("{owner_name}.{name}"),
                    parameter,
                    diagnostics,
                );
                false
            } else {
                true
            }
        });
    if decoded.is_none() {
        let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
        decoded = cursor.parse_type(0).filter(|_| cursor.at_end());
    }
    let Some(mut field_type) = decoded else {
        *field_types_complete = false;
        diagnostics.warning_for_declaration(
            "java.class.unsupported_field_signature",
            Some(class_entry.to_owned()),
            format!("{owner_name}.{name}"),
            format!("could not decode field signature for {owner_name}.{name}"),
        );
        return None;
    };
    normalize_binary_type_ref(&mut field_type, enclosing_names);
    Some(JavaApiMember {
        non_overridable: None,
        name: name.clone(),
        member_kind: if flags.contains(FieldFlags::ACC_FINAL)
            && flags.contains(FieldFlags::ACC_STATIC)
        {
            MemberKind::Constant
        } else {
            MemberKind::Field
        },
        visibility,
        is_static: flags.contains(FieldFlags::ACC_STATIC),
        is_abstract: false,
        is_virtual: false,
        callable_family_complete: false,
        signature: Some(Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: Some(field_type),
        }),
        type_parameter_bounds: Vec::new(),
        locator: Locator::Artifact {
            path: jar_name.to_owned(),
            symbol: format!("{class_entry}#{name}:{descriptor}"),
        },
    })
}

/// Recover erased parameter identities from a class member's artifact locator.
/// Offline model expansion needs JVM erasure rather than generic type variables.
pub fn erased_class_method_parameters(locator: &Locator, max_depth: usize) -> Option<Vec<TypeRef>> {
    erased_class_method_descriptor(locator, max_depth).map(|(parameters, _)| parameters)
}

/// Recover the full erased JVM descriptor, including the return type.
pub fn erased_class_method_descriptor(
    locator: &Locator,
    max_depth: usize,
) -> Option<(Vec<TypeRef>, Option<TypeRef>)> {
    let Locator::Artifact { symbol, .. } = locator else {
        return None;
    };
    let (_, method) = symbol.split_once('#')?;
    let descriptor = &method[method.find('(')?..];
    let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
    let parsed = cursor.parse_method_descriptor()?;
    cursor.at_end().then_some(parsed)
}

/// Whether a declared bound conjunct is exactly `java.lang.Object`.
pub fn is_java_lang_object_bound(bound: &TypeRef) -> bool {
    matches!(bound, TypeRef::Named { name, .. } if name == "java.lang.Object")
}

/// Drop an implicit `java.lang.Object` bound, but only when it is a type
/// parameter's sole conjunct.
///
/// javac writes `Ljava/lang/Object;` for an unbounded parameter, and source
/// writes `<T>` or `<T extends Object>` for the same declaration, so a sole
/// Object conjunct says nothing and both producers must agree to omit it.
/// A leading Object in an intersection does say something: `<T extends Object &
/// Comparable<T>>` erases `T` to `Object`, while `<T extends Comparable<T>>`
/// erases it to `Comparable`. Stripping that conjunct while parsing collapsed
/// the two into one member identity (#19009), so it is retained here and only
/// `Signature.bounds` keeps filtering every Object conjunct (#17522).
pub fn drop_sole_object_bound(conjuncts: Vec<TypeRef>) -> Vec<TypeRef> {
    match conjuncts.as_slice() {
        [sole] if is_java_lang_object_bound(sole) => Vec::new(),
        _ => conjuncts,
    }
}

/// One predicate per declared conjunct, in declared order: `T extends A & B`
/// gives `T: A` and `T: B`. Explicit `java.lang.Object` conjuncts are omitted
/// from the published signature bounds, which is what keeps a source pack and a
/// binary pack of the same declaration comparable (#17522).
pub fn method_bound_predicates(
    type_parameters: &[String],
    bounds: Vec<Vec<TypeRef>>,
) -> Vec<GenericTraitBound> {
    debug_assert_eq!(type_parameters.len(), bounds.len());
    type_parameters
        .iter()
        .zip(bounds)
        .flat_map(|(name, bounds)| {
            bounds
                .into_iter()
                .filter(|bound| !is_java_lang_object_bound(bound))
                .map(move |trait_type| GenericTraitBound {
                    subject: TypeRef::TypeParameter { name: name.clone() },
                    bound: ImplementedTraitFact {
                        rust_stability: None,
                        trait_type,
                        is_negative: false,
                        type_parameters: Vec::new(),
                        self_pattern: None,
                        bounds: Vec::new(),
                        associated_types: Vec::new(),
                    },
                    maybe: false,
                })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn class_method_member(
    jar_name: &str,
    class_entry: &str,
    owner_name: &str,
    owner_type_parameters: &[String],
    class_file: &ClassFile,
    enclosing_names: &BinaryEnclosingNames,
    method: &MethodInfo,
    max_depth: usize,
    callable_families: &mut CallableFamilyCoverage,
    diagnostics: &mut BoundedProducerDiagnostics,
) -> Option<JavaApiMember> {
    let flags = method.access_flags();
    let visibility = method_visibility(flags);
    if flags.intersects(MethodFlags::ACC_SYNTHETIC | MethodFlags::ACC_BRIDGE) {
        return None;
    }
    let Some(binary_name) = utf8_at(class_file, method.name_index()) else {
        callable_families.mark_owner_incomplete();
        diagnostics.warning_for_declaration(
            "java.class.unsupported_method_name",
            Some(class_entry.to_owned()),
            owner_name,
            format!("could not decode a method name declared by {owner_name}"),
        );
        return None;
    };
    if binary_name == "<clinit>" {
        return None;
    }
    let Some(descriptor) = utf8_at(class_file, method.descriptor_index()) else {
        callable_families.mark_name_incomplete(binary_name);
        diagnostics.warning_for_declaration(
            "java.class.unsupported_method_signature",
            Some(class_entry.to_owned()),
            format!("{owner_name}.{binary_name}"),
            format!("could not read method signature for {owner_name}.{binary_name}"),
        );
        return None;
    };
    let signature_count = method
        .attributes()
        .iter()
        .filter(|attribute| matches!(attribute, Attribute::Signature { .. }))
        .count();
    let parsed_generic =
        signature_attribute(method.attributes(), class_file).and_then(|signature| {
            let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
            cursor.parse_method_signature().filter(|_| cursor.at_end())
        });
    if signature_count != 0 && (signature_count != 1 || parsed_generic.is_none()) {
        callable_families.mark_name_incomplete(binary_name);
        diagnostics.warning_for_declaration(
            "java.class.unsupported_method_signature",
            Some(class_entry.to_owned()),
            format!("{owner_name}.{binary_name}"),
            "could not fully decode generic method signature",
        );
    }
    let generic = (signature_count == 1)
        .then_some(parsed_generic)
        .flatten()
        .filter(|(type_parameters, _, parameters, returns)| {
            if let Some(parameter) = unresolved_type_variable(
                parameters.iter().chain(returns),
                &[owner_type_parameters, type_parameters],
            ) {
                callable_families.mark_name_incomplete(binary_name);
                report_unresolved_parameter(
                    class_file,
                    class_entry,
                    &format!("{owner_name}.{binary_name}"),
                    parameter,
                    diagnostics,
                );
                false
            } else {
                true
            }
        });
    let (type_parameters, type_parameter_bounds, mut parameter_types, mut returns) = match generic {
        Some(value) => value,
        None => {
            let mut cursor = SignatureCursor::new(descriptor.as_bytes(), max_depth);
            let Some((parameters, returns)) =
                cursor.parse_method_descriptor().filter(|_| cursor.at_end())
            else {
                callable_families.mark_name_incomplete(binary_name);
                diagnostics.warning_for_declaration(
                    "java.class.unsupported_method_signature",
                    Some(class_entry.to_owned()),
                    format!("{owner_name}.{binary_name}"),
                    format!("could not decode method signature for {owner_name}.{binary_name}"),
                );
                return None;
            };
            (Vec::new(), Vec::new(), parameters, returns)
        }
    };
    // The signature parser returns every written conjunct; an implicit or
    // explicit sole `java.lang.Object` bound is dropped here so source and
    // binary agree, while a leading Object in an intersection is retained.
    let mut type_parameter_bounds = type_parameter_bounds
        .into_iter()
        .map(drop_sole_object_bound)
        .collect::<Vec<_>>();
    // A bound can name a type variable that neither the owner nor the method
    // declares, for example `<U extends T>` in a non-static inner class whose
    // enclosing scope is not recorded. The pack validator rejects such a bound
    // and with it the whole pack, so the bounds of this method become unknown
    // (the fail-closed state) while its signature is kept.
    let unresolved_bound = unresolved_type_variable(
        type_parameter_bounds.iter().flatten(),
        &[owner_type_parameters, type_parameters.as_slice()],
    );
    if let Some(parameter) = unresolved_bound {
        callable_families.mark_name_incomplete(binary_name);
        report_unresolved_parameter(
            class_file,
            class_entry,
            &format!("{owner_name}.{binary_name}"),
            parameter,
            diagnostics,
        );
    }
    let bounds_known = unresolved_bound.is_none();
    for bound in type_parameter_bounds.iter_mut().flatten() {
        normalize_binary_type_ref(bound, enclosing_names);
    }
    for parameter in &mut parameter_types {
        normalize_binary_type_ref(parameter, enclosing_names);
    }
    if let Some(returns) = &mut returns {
        normalize_binary_type_ref(returns, enclosing_names);
    }
    let parameter_names = method
        .attributes()
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::MethodParameters { parameters } => Some(
                parameters
                    .iter()
                    .map(|parameter| {
                        (parameter.name_index() != 0)
                            .then(|| utf8_at(class_file, parameter.name_index()).map(str::to_owned))
                            .flatten()
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .unwrap_or_default();
    let parameter_count = parameter_types.len();
    let parameters = parameter_types
        .into_iter()
        .enumerate()
        .map(|(index, r#type)| Parameter {
            name: parameter_names.get(index).cloned().flatten(),
            r#type,
            optional: false,
            variadic: flags.contains(MethodFlags::ACC_VARARGS) && index + 1 == parameter_count,
            role: None,
            passing_mode: ParameterPassingMode::PositionalOnly,
        })
        .collect();
    let constructor = binary_name == "<init>";
    Some(JavaApiMember {
        non_overridable: (!constructor
            && !flags.contains(MethodFlags::ACC_STATIC)
            && flags.contains(MethodFlags::ACC_FINAL))
        .then_some(brokk_bifrost_semantic_api::analyzer::semantic_model::NonOverridableEvidence::JavaFinalMethod),
        name: binary_name.to_owned(),
        member_kind: if constructor {
            MemberKind::Constructor
        } else {
            MemberKind::Method
        },
        visibility,
        is_static: flags.contains(MethodFlags::ACC_STATIC),
        is_abstract: flags.contains(MethodFlags::ACC_ABSTRACT),
        is_virtual: !constructor
            && !flags.contains(MethodFlags::ACC_STATIC)
            && !flags.contains(MethodFlags::ACC_FINAL),
        callable_family_complete: false,
        signature: Some(Signature {
            bounds: (!type_parameters.is_empty() && bounds_known)
                .then(|| method_bound_predicates(&type_parameters, type_parameter_bounds.clone())),
            type_parameters,
            parameters,
            returns,
        }),
        type_parameter_bounds,
        locator: Locator::Artifact {
            path: jar_name.to_owned(),
            symbol: format!("{class_entry}#{binary_name}{descriptor}"),
        },
    })
}

pub fn signature_attribute<'a>(
    attributes: &[Attribute],
    class_file: &'a ClassFile,
) -> Option<&'a str> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::Signature { signature_index } => utf8_at(class_file, *signature_index),
        _ => None,
    })
}

pub const MAX_BINARY_ENCLOSING_DEPTH: usize = 256;

pub fn binary_enclosing_links(class_file: &ClassFile) -> Option<HashMap<String, (String, String)>> {
    let mut links = HashMap::default();
    for attribute in class_file.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for class in classes {
            if class.outer_class_info_index() == 0 || class.inner_name_index() == 0 {
                continue;
            }
            let inner = class_name_at(class_file, class.inner_class_info_index())?;
            let outer = class_name_at(class_file, class.outer_class_info_index())?;
            let simple = utf8_at(class_file, class.inner_name_index())?;
            if simple.is_empty() || links.insert(inner, (outer, simple.to_owned())).is_some() {
                return None;
            }
        }
    }
    Some(links)
}

/// Validated links are retained for one class extraction, so each type or
/// nested member does not rebuild the whole InnerClasses table.
pub struct BinaryEnclosingNames {
    links: HashMap<String, (String, String)>,
}

/// Validate an erased JVM method descriptor without allocating type trees.
pub fn enclosing_method_descriptor_valid(name: &str, descriptor: &str) -> bool {
    if name.is_empty() || (name != "<init>" && name.contains(['.', ';', '[', '/', '<', '>', '\0']))
    {
        return false;
    }
    fn field_type(bytes: &[u8], position: &mut usize) -> Option<usize> {
        let mut rank = 0usize;
        while bytes.get(*position) == Some(&b'[') {
            rank += 1;
            if rank > 255 {
                return None;
            }
            *position += 1;
        }
        let kind = *bytes.get(*position)?;
        *position += 1;
        match kind {
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => {}
            b'L' => {
                let mut segment_len = 0usize;
                loop {
                    let byte = *bytes.get(*position)?;
                    *position += 1;
                    match byte {
                        b';' if segment_len > 0 => break,
                        b'/' if segment_len > 0 => segment_len = 0,
                        b';' | b'/' | b'.' | b'[' => return None,
                        _ => segment_len += 1,
                    }
                }
            }
            _ => return None,
        }
        Some(if rank == 0 && matches!(kind, b'J' | b'D') {
            2
        } else {
            1
        })
    }
    let bytes = descriptor.as_bytes();
    if bytes.first() != Some(&b'(') {
        return false;
    }
    let mut position = 1usize;
    let mut slots = 0usize;
    while bytes.get(position).is_some_and(|&byte| byte != b')') {
        let Some(count) = field_type(bytes, &mut position) else {
            return false;
        };
        slots += count;
        if slots > if name == "<init>" { 254 } else { 255 } {
            return false;
        }
    }
    if bytes.get(position) != Some(&b')') {
        return false;
    }
    position += 1;
    if bytes.get(position) == Some(&b'V') {
        position += 1;
    } else if name == "<init>" || field_type(bytes, &mut position).is_none() {
        return false;
    }
    position == bytes.len()
}

pub fn valid_enclosing_method(class_file: &ClassFile, class_index: u16, method_index: u16) -> bool {
    let Some(owner) = class_name_at(class_file, class_index) else {
        return false;
    };
    let Some(this) = class_name_at(class_file, class_file.this_class()) else {
        return false;
    };
    if owner.is_empty() || owner == this {
        return false;
    }
    if method_index == 0 {
        return true;
    }
    let Some(ConstantPool::NameAndType {
        name_index,
        descriptor_index,
    }) = class_file.constant_pool().get(method_index as usize)
    else {
        return false;
    };
    let (Some(name), Some(descriptor)) = (
        utf8_at(class_file, *name_index),
        utf8_at(class_file, *descriptor_index),
    ) else {
        return false;
    };
    enclosing_method_descriptor_valid(name, descriptor)
}

impl BinaryEnclosingNames {
    pub fn new(class_file: &ClassFile) -> Option<Self> {
        // Validate structured metadata independently of producer-specific
        // restrictions on which local classes can anchor ancestry proofs.
        let mut seen_enclosing_method = false;
        for attribute in class_file.attributes() {
            if let Attribute::EnclosingMethod {
                class_index,
                method_index,
            } = attribute
            {
                if seen_enclosing_method {
                    return None;
                }
                seen_enclosing_method = true;
                if !valid_enclosing_method(class_file, *class_index, *method_index) {
                    return None;
                }
            }
        }
        let links = binary_enclosing_links(class_file)?;
        for start in links.keys() {
            let mut visited = HashSet::default();
            let mut current = start.as_str();
            while let Some((outer, _)) = links.get(current) {
                if visited.len() >= MAX_BINARY_ENCLOSING_DEPTH || !visited.insert(current) {
                    return None;
                }
                current = outer;
            }
        }
        Some(Self { links })
    }

    pub fn name(&self, internal_name: &str) -> String {
        let mut current = internal_name;
        let mut enclosing_names = Vec::new();
        while let Some((outer, simple)) = self.links.get(current) {
            enclosing_names.push(simple.as_str());
            current = outer;
        }
        let mut result = current.replace('/', ".");
        for name in enclosing_names.into_iter().rev() {
            result.push('.');
            result.push_str(name);
        }
        result
    }
}

pub fn binary_enclosing_metadata_valid(class_file: &ClassFile) -> bool {
    BinaryEnclosingNames::new(class_file).is_some()
}

pub fn normalize_binary_type_ref(r#type: &mut TypeRef, enclosing_names: &BinaryEnclosingNames) {
    match r#type {
        TypeRef::Named {
            name, arguments, ..
        } => {
            let internal_name = name.replace('.', "/");
            *name = enclosing_names.name(&internal_name);
            for argument in arguments {
                normalize_binary_type_ref(argument, enclosing_names);
            }
        }
        TypeRef::Array { element }
        | TypeRef::ByRef { element, .. }
        | TypeRef::Pointer { element }
        | TypeRef::Slice { element }
        | TypeRef::FixedArray { element, .. }
        | TypeRef::Channel { element, .. } => {
            normalize_binary_type_ref(element, enclosing_names);
        }
        TypeRef::Map { key, value } => {
            normalize_binary_type_ref(key, enclosing_names);
            normalize_binary_type_ref(value, enclosing_names);
        }
        TypeRef::Wildcard { bound, .. } => {
            if let Some(bound) = bound {
                normalize_binary_type_ref(bound, enclosing_names);
            }
        }
        TypeRef::Tuple { elements } => {
            for element in elements {
                normalize_binary_type_ref(element, enclosing_names);
            }
        }
        TypeRef::Function { parameters, result } => {
            for parameter in parameters {
                normalize_binary_type_ref(&mut parameter.r#type, enclosing_names);
            }
            if let Some(result) = result {
                normalize_binary_type_ref(result, enclosing_names);
            }
        }
        TypeRef::Projection { .. }
        | TypeRef::Unknown
        | TypeRef::Declared { .. }
        | TypeRef::TypeParameter { .. } => {}
    }
}

pub fn binary_class_visibility(class_file: &ClassFile, internal_name: &str) -> Visibility {
    let mut visibility = if class_file.access_flags().contains(ClassFlags::ACC_PUBLIC) {
        Visibility::Public
    } else {
        Visibility::Package
    };
    for attribute in class_file.attributes() {
        let Attribute::InnerClasses { classes } = attribute else {
            continue;
        };
        for class in classes {
            let Some(inner_name) = class_name_at(class_file, class.inner_class_info_index()) else {
                continue;
            };
            if internal_name.starts_with(&format!("{inner_name}$"))
                && nested_visibility(class.inner_class_access_flags()) == Visibility::Private
            {
                return Visibility::Private;
            }
            if inner_name == internal_name {
                visibility = nested_visibility(class.inner_class_access_flags());
            }
        }
    }
    visibility
}

pub fn invalid_class_finality(
    is_final: bool,
    is_interface: bool,
    has_permitted_subclasses: bool,
) -> bool {
    is_final && (has_permitted_subclasses || is_interface)
}

pub fn nested_visibility(flags: &NestedClassFlags) -> Visibility {
    visibility_from_java_access_flags(
        flags.contains(NestedClassFlags::ACC_PUBLIC),
        flags.contains(NestedClassFlags::ACC_PROTECTED),
        flags.contains(NestedClassFlags::ACC_PRIVATE),
    )
}

pub fn field_visibility(flags: &FieldFlags) -> Visibility {
    visibility_from_java_access_flags(
        flags.contains(FieldFlags::ACC_PUBLIC),
        flags.contains(FieldFlags::ACC_PROTECTED),
        flags.contains(FieldFlags::ACC_PRIVATE),
    )
}

pub fn method_visibility(flags: &MethodFlags) -> Visibility {
    visibility_from_java_access_flags(
        flags.contains(MethodFlags::ACC_PUBLIC),
        flags.contains(MethodFlags::ACC_PROTECTED),
        flags.contains(MethodFlags::ACC_PRIVATE),
    )
}

use crate::analyzer::semantic_model::classfile::RawSignatureType;

pub type ParsedMethodSignature = (
    Vec<String>,
    Vec<Vec<TypeRef>>,
    Vec<TypeRef>,
    Option<TypeRef>,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignatureType {
    pub rendered: TypeRef,
    pub raw: RawSignatureType,
}

pub type ParsedClassSignatureWithRaw = (Vec<String>, Vec<(HierarchyFact, RawSignatureType)>);

pub type ParsedMethodSignatureWithRaw = (
    Vec<String>,
    Vec<Vec<ParsedSignatureType>>,
    Vec<ParsedSignatureType>,
    Option<ParsedSignatureType>,
);

fn semantic_parsed_type(
    value: (
        crate::analyzer::semantic_model::classfile::TypeRef,
        RawSignatureType,
    ),
) -> ParsedSignatureType {
    ParsedSignatureType {
        rendered: semantic_binary_type(value.0),
        raw: value.1,
    }
}

pub(crate) fn semantic_binary_type(
    value: crate::analyzer::semantic_model::classfile::TypeRef,
) -> TypeRef {
    use crate::analyzer::semantic_model::classfile::{
        TypeRef as Raw, WildcardVariance as Variance,
    };
    match value {
        Raw::Named {
            name,
            arguments,
            nullable,
        } => TypeRef::Named {
            name,
            arguments: arguments.into_iter().map(semantic_binary_type).collect(),
            nullable,
        },
        Raw::TypeParameter { name } => TypeRef::TypeParameter { name },
        Raw::Array { element } => TypeRef::Array {
            element: Box::new(semantic_binary_type(*element)),
        },
        Raw::Wildcard { variance, bound } => TypeRef::Wildcard {
            variance: match variance {
                Variance::Any => WildcardVariance::Any,
                Variance::Extends => WildcardVariance::Extends,
                Variance::Super => WildcardVariance::Super,
            },
            bound: bound.map(|v| Box::new(semantic_binary_type(*v))),
        },
    }
}
pub(crate) fn semantic_binary_hierarchy(
    value: crate::analyzer::semantic_model::classfile::HierarchyFact,
) -> HierarchyFact {
    use crate::analyzer::semantic_model::classfile::HierarchyKind as Raw;
    HierarchyFact {
        hierarchy_kind: match value.hierarchy_kind {
            Raw::Extends => HierarchyKind::Extends,
            Raw::Implements => HierarchyKind::Implements,
        },
        target: semantic_binary_type(value.target),
        declaration_ordinal: value.declaration_ordinal,
    }
}
pub struct SignatureCursor<'a>(crate::analyzer::semantic_model::classfile::SignatureCursor<'a>);
impl<'a> SignatureCursor<'a> {
    pub fn new(bytes: &'a [u8], max_depth: usize) -> Self {
        Self(crate::analyzer::semantic_model::classfile::SignatureCursor::new(bytes, max_depth))
    }
    pub fn at_end(&self) -> bool {
        self.0.at_end()
    }
    pub fn parse_type(&mut self, depth: usize) -> Option<TypeRef> {
        self.0.parse_type(depth).map(semantic_binary_type)
    }
    pub fn parse_type_with_raw(&mut self, depth: usize) -> Option<ParsedSignatureType> {
        self.0.parse_type_with_raw(depth).map(semantic_parsed_type)
    }
    pub fn parse_class_signature(&mut self) -> Option<(Vec<String>, Vec<HierarchyFact>)> {
        let (p, h) = self.0.parse_class_signature()?;
        Some((p, h.into_iter().map(semantic_binary_hierarchy).collect()))
    }
    pub fn parse_class_signature_with_binary_names(
        &mut self,
    ) -> Option<(Vec<String>, Vec<HierarchyFact>, Vec<String>)> {
        let (p, h, n) = self.0.parse_class_signature_with_binary_names()?;
        Some((p, h.into_iter().map(semantic_binary_hierarchy).collect(), n))
    }
    pub fn parse_class_signature_with_raw(&mut self) -> Option<ParsedClassSignatureWithRaw> {
        let (p, h) = self.0.parse_class_signature_with_raw()?;
        Some((
            p,
            h.into_iter()
                .map(|(h, raw)| (semantic_binary_hierarchy(h), raw))
                .collect(),
        ))
    }
    pub fn parse_method_descriptor(&mut self) -> Option<(Vec<TypeRef>, Option<TypeRef>)> {
        let (p, r) = self.0.parse_method_descriptor()?;
        Some((
            p.into_iter().map(semantic_binary_type).collect(),
            r.map(semantic_binary_type),
        ))
    }
    pub fn parse_method_descriptor_with_raw(
        &mut self,
    ) -> Option<(Vec<ParsedSignatureType>, Option<ParsedSignatureType>)> {
        let (p, r) = self.0.parse_method_descriptor_with_raw()?;
        Some((
            p.into_iter().map(semantic_parsed_type).collect(),
            r.map(semantic_parsed_type),
        ))
    }
    pub fn parse_method_signature(&mut self) -> Option<ParsedMethodSignature> {
        let (p, b, a, r) = self.0.parse_method_signature()?;
        Some((
            p,
            b.into_iter()
                .map(|v| v.into_iter().map(semantic_binary_type).collect())
                .collect(),
            a.into_iter().map(semantic_binary_type).collect(),
            r.map(semantic_binary_type),
        ))
    }
    pub fn parse_method_signature_with_raw(&mut self) -> Option<ParsedMethodSignatureWithRaw> {
        let (p, b, a, r) = self.0.parse_method_signature_with_raw()?;
        Some((
            p,
            b.into_iter()
                .map(|v| v.into_iter().map(semantic_parsed_type).collect())
                .collect(),
            a.into_iter().map(semantic_parsed_type).collect(),
            r.map(semantic_parsed_type),
        ))
    }
}

pub fn take_record(remaining: &mut usize, record_limit_hit: &mut bool) -> bool {
    if *remaining == 0 {
        *record_limit_hit = true;
        return false;
    }
    *remaining -= 1;
    true
}
pub fn visibility_from_java_access_flags(
    public: bool,
    protected: bool,
    private: bool,
) -> Visibility {
    if public {
        Visibility::Public
    } else if protected {
        Visibility::Protected
    } else if private {
        Visibility::Private
    } else {
        Visibility::Package
    }
}

/// Withdraw a scope whose structural enclosing chain could not be retained.
/// Java producer bounds contain only a subject and the directly written trait
/// type; method binders shadow same-named enclosing binders.
pub fn withhold_enclosing_scope(fact: &mut TypeFact, members: &mut Vec<MemberFact>) {
    let removed = std::mem::take(&mut fact.enclosing_type_parameters);
    let uses_removed = |roots: Vec<&TypeRef>, local: &[String]| {
        let mut found = false;
        brokk_bifrost_semantic_api::analyzer::semantic::common::visit_type_refs(roots, |ty| {
            if let TypeRef::TypeParameter { name } = ty {
                found |= removed.contains(name) && !local.contains(name);
            }
        });
        found
    };
    fact.hierarchy
        .retain(|edge| !uses_removed(vec![&edge.target], &[]));
    fact.type_parameter_constraints.retain(|constraint| {
        !uses_removed(constraint.constraint.referenced_types.iter().collect(), &[])
    });
    fact.callable_surface_complete = false;
    let owner_id = &fact.id;
    let mut retain_member = |member: &mut MemberFact| {
        if &member.owner != owner_id {
            return true;
        }
        member.callable_family_complete = false;
        let Some(signature) = &member.signature else {
            return true;
        };
        let roots = signature
            .parameters
            .iter()
            .map(|parameter| &parameter.r#type)
            .chain(signature.returns.iter())
            .chain(
                signature
                    .bounds
                    .iter()
                    .flatten()
                    .flat_map(|bound| [&bound.subject, &bound.bound.trait_type]),
            )
            .collect();
        !uses_removed(roots, &signature.type_parameters)
    };
    members.retain_mut(&mut retain_member);
    if let Some(inventory) = &mut fact.jvm_inventory {
        inventory.callables_complete = false;
        inventory.values_complete = false;
        inventory.types_complete = false;
        inventory.supertypes_complete = false;
        inventory
            .supertypes
            .retain(|edge| !uses_removed(vec![&edge.target], &[]));
        inventory.additional_members.retain_mut(&mut retain_member);
    }
}

/// Select only hidden declarations reachable from ordinary exported roots. A
/// duplicate spelling is never evidence of a unique provider-local target.
/// Candidates carry their exact producer-extracted scope; this routine does not
/// reconstruct package or nesting from a display name.
pub fn selected_hidden_ancestor_indices(
    candidates: &[(
        TypeFact,
        Vec<MemberFact>,
        Option<brokk_bifrost_semantic_api::analyzer::semantic_model::JvmHierarchyOnly>,
    )],
) -> BTreeSet<usize> {
    let mut ids: HashMap<String, Vec<usize>> = HashMap::default();
    for (index, (fact, _, _)) in candidates.iter().enumerate() {
        ids.entry(fact.id.clone()).or_default().push(index);
    }
    let mut pending = BTreeSet::new();
    let mut selected = BTreeSet::new();
    for (index, (_, _, hidden)) in candidates.iter().enumerate() {
        if hidden.is_none() {
            pending.insert(index);
        }
    }
    while let Some(index) = pending.pop_first() {
        if !selected.insert(index) {
            continue;
        }
        let (fact, _, hidden) = &candidates[index];
        // The producer extracted these nesting segments from declaration
        // structure; do not infer type ownership from a dotted display name.
        if !fact.enclosing_type_parameters.is_empty()
            && let Some(hidden) = hidden
        {
            let mut outer = hidden.package.clone();
            for part in &hidden.enclosing {
                if !outer.is_empty() {
                    outer.push('.');
                }
                outer.push_str(part);
                let id = type_declaration_id(TypeIdentity {
                    ecosystem: "jvm",
                    name: &outer,
                });
                if let Some(indices) = ids.get(&id)
                    && indices.len() == 1
                {
                    pending.insert(indices[0]);
                }
            }
        }
        let targets = fact.hierarchy.iter().chain(
            fact.jvm_inventory
                .iter()
                .flat_map(|inventory| inventory.supertypes.iter()),
        );
        for edge in targets {
            if let TypeRef::Declared { id, .. } = &edge.target
                && let Some(indices) = ids.get(id)
                && indices.len() == 1
            {
                pending.insert(indices[0]);
            }
        }
    }
    selected
}

pub fn select_hidden_ancestors(
    candidates: &mut Vec<(
        TypeFact,
        Vec<MemberFact>,
        Option<brokk_bifrost_semantic_api::analyzer::semantic_model::JvmHierarchyOnly>,
    )>,
) {
    let selected = selected_hidden_ancestor_indices(candidates);
    let mut index = 0;
    candidates.retain_mut(|(fact, _, hidden)| {
        let keep = selected.contains(&index);
        index += 1;
        if keep {
            fact.jvm_hierarchy_only = hidden.take();
        }
        keep
    });
}

/// Raw class-file identities used only while certifying provider-local edges.
#[derive(Clone)]
pub struct BinaryHierarchyEvidence {
    pub binary_name: String,
    pub enclosing_targets: Vec<String>,
    pub enclosing_chain_known: bool,
    pub targets: Vec<(String, String)>,
    pub returns: Vec<(String, String, String)>,
    pub external_names: HashSet<String>,
}

impl BinaryHierarchyEvidence {
    pub fn binary_name(&self) -> &str {
        &self.binary_name
    }
    pub fn targets(&self) -> impl Iterator<Item = &str> {
        self.targets.iter().map(|(_, raw)| raw.as_str())
    }
    pub fn enclosing_targets(&self) -> impl Iterator<Item = &str> {
        self.enclosing_targets.iter().map(String::as_str)
    }
}

pub fn binary_hierarchy_evidence(bytes: &[u8]) -> Option<BinaryHierarchyEvidence> {
    let class = crate::analyzer::semantic_model::classfile::class_file::parse(bytes).ok()?;
    binary_hierarchy_evidence_decoded(&class)
}

pub fn binary_hierarchy_evidence_decoded(class: &ClassFile) -> Option<BinaryHierarchyEvidence> {
    let enclosing_names = BinaryEnclosingNames::new(class)?;
    let binary_name = class_name_at(class, class.this_class())?;
    let mut enclosing_targets = Vec::new();
    let mut current = binary_name.as_str();
    while let Some((outer, _)) = enclosing_names.links.get(current) {
        enclosing_targets.push(outer.clone());
        current = outer;
    }
    let mut targets = Vec::new();
    if class.super_class() != 0 {
        let raw = class_name_at(class, class.super_class())?;
        targets.push((enclosing_names.name(&raw), raw));
    }
    for index in class.interfaces() {
        let raw = class_name_at(class, *index)?;
        targets.push((enclosing_names.name(&raw), raw));
    }
    let mut returns = Vec::new();
    for method in class.methods() {
        let Some(name) = utf8_at(class, method.name_index()) else {
            continue;
        };
        let Some(descriptor) = utf8_at(class, method.descriptor_index()) else {
            continue;
        };
        let mut cursor = SignatureCursor::new(descriptor.as_bytes(), 256);
        let Some((_, Some(TypeRef::Named { name: raw_name, .. }))) =
            cursor.parse_method_descriptor()
        else {
            continue;
        };
        if !cursor.at_end() {
            continue;
        }
        let raw = raw_name.replace('.', "/");
        let display = enclosing_names.name(&raw);
        returns.push((format!("#{name}{descriptor}"), display, raw));
    }
    // Only the referencing class's table can witness an external target. Keep
    // incomplete and repeated entries as blockers, including local/anonymous
    // entries which the display-name builder deliberately ignores.
    let mut entries = HashMap::<String, usize>::default();
    let mut inner_attributes = 0usize;
    for attribute in class.attributes() {
        if let Attribute::InnerClasses { classes } = attribute {
            inner_attributes += 1;
            for entry in classes {
                let inner = class_name_at(class, entry.inner_class_info_index())?;
                *entries.entry(inner).or_default() += 1;
            }
        }
    }
    let external_names = targets
        .iter()
        .filter_map(|(_, raw)| {
            let mut current = raw.as_str();
            while let Some((outer, simple)) = enclosing_names.links.get(current) {
                if inner_attributes != 1
                    || entries.get(current) != Some(&1)
                    || simple.is_empty()
                    || simple.contains(['/', '.', ';', '[', '\\', '\0'])
                    || current != format!("{outer}${simple}")
                {
                    return None;
                }
                current = outer;
            }
            // A dollar in an unwitnessed root may itself be a missing link. A
            // local/anonymous root or a duplicate entry also cannot close a chain.
            (!current.is_empty()
                && !current.split('/').any(str::is_empty)
                && !binary_simple_name_contains_dollar(current)
                && !entries.contains_key(current))
            .then(|| raw.clone())
        })
        .collect();
    Some(BinaryHierarchyEvidence {
        external_names,
        binary_name,
        enclosing_chain_known: class_exact_enclosing_decoded(class).is_some(),
        enclosing_targets,
        targets,
        returns,
    })
}

/// Find selected binary owners whose exact InnerClasses chain was not retained.
pub fn missing_binary_enclosing_scope_indices(
    candidates: &[(
        TypeFact,
        Vec<MemberFact>,
        Option<brokk_bifrost_semantic_api::analyzer::semantic_model::JvmHierarchyOnly>,
    )],
    selected: &BTreeSet<usize>,
    evidence: &[BinaryHierarchyEvidence],
) -> Vec<usize> {
    if candidates.len() != evidence.len() {
        return selected
            .iter()
            .copied()
            .filter(|&i| !candidates[i].0.enclosing_type_parameters.is_empty())
            .collect();
    }
    let mut raw = HashMap::<&str, Vec<usize>>::default();
    for (index, item) in evidence.iter().enumerate() {
        raw.entry(item.binary_name()).or_default().push(index);
    }
    selected
        .iter()
        .copied()
        .filter(|&index| {
            let fact = &candidates[index].0;
            if fact.enclosing_type_parameters.is_empty() {
                return false;
            }
            let chain = &evidence[index].enclosing_targets;
            !evidence[index].enclosing_chain_known
                || chain.is_empty()
                || chain.iter().any(|owner| {
                    !raw.get(owner.as_str()).is_some_and(
                        |indices| matches!(indices.as_slice(), [only] if selected.contains(only)),
                    )
                })
        })
        .collect()
}

/// Certify only edges whose raw binary identity and extracted declaration are
/// both unique. Any mismatch between symbolic and decoded names stays open.
pub fn certify_binary_hierarchy(
    candidates: &mut [(
        TypeFact,
        Vec<MemberFact>,
        Option<brokk_bifrost_semantic_api::analyzer::semantic_model::JvmHierarchyOnly>,
    )],
    evidence: &[BinaryHierarchyEvidence],
) {
    assert_eq!(candidates.len(), evidence.len());
    let mut binary: HashMap<&str, Vec<usize>> = HashMap::default();
    let mut ids: HashMap<String, usize> = HashMap::default();
    let mut id_indices: HashMap<String, usize> = HashMap::default();
    let mut local_names = HashSet::default();
    for (index, ((fact, _, _), item)) in candidates.iter().zip(evidence).enumerate() {
        binary.entry(&item.binary_name).or_default().push(index);
        *ids.entry(fact.id.clone()).or_default() += 1;
        id_indices.insert(fact.id.clone(), index);
        local_names.insert(fact.name.clone());
    }
    let mut edges = Vec::with_capacity(evidence.len());
    for item in evidence {
        let mut mapped = HashMap::default();
        let mut external = HashSet::default();
        let mut displays: HashMap<&str, usize> = HashMap::default();
        for (display, _) in &item.targets {
            *displays.entry(display.as_str()).or_default() += 1;
        }
        for (display, raw) in &item.targets {
            if displays.get(display.as_str()) != Some(&1) {
                continue;
            }
            if let Some(indices) = binary.get(raw.as_str())
                && indices.len() == 1
            {
                let fact = &candidates[indices[0]].0;
                if fact.name == *display && ids.get(fact.id.as_str()) == Some(&1) {
                    mapped.insert(display.clone(), fact.id.clone());
                }
            } else if !binary.contains_key(raw.as_str())
                && !local_names.contains(display)
                && !raw.contains(['.', ';', '[', '\\', '\0'])
                && !raw.split('/').any(str::is_empty)
                && item.external_names.contains(raw)
            {
                // The classfile enumerated an external name, not its binding.
                // Ambiguous nested binary spellings remain open.
                external.insert(display.clone());
            }
        }
        edges.push((mapped, external));
    }
    for ((fact, _, _), (mapped, external)) in candidates.iter_mut().zip(edges) {
        let normalize = |target: &mut TypeRef| {
            if let TypeRef::Named {
                name,
                arguments,
                nullable,
            } = target
                && let Some(id) = mapped.get(name)
            {
                *target = TypeRef::Declared {
                    id: id.clone(),
                    arguments: std::mem::take(arguments),
                    nullable: *nullable,
                };
            }
        };
        for edge in &mut fact.hierarchy {
            normalize(&mut edge.target);
        }
        if let Some(inventory) = &mut fact.jvm_inventory {
            for edge in &mut inventory.supertypes {
                normalize(&mut edge.target);
            }
            inventory.supertypes_complete &=
                inventory.supertypes.iter().all(|edge| match &edge.target {
                    TypeRef::Declared { .. } => true,
                    TypeRef::Named { name, .. } => external.contains(name),
                    _ => false,
                });
        }
    }
    // Only declarations retained by the hierarchy closure can be named by a
    // provider-local return ID. A return type alone must not publish a hidden
    // class outside that closure.
    let mut reachable = BTreeSet::new();
    let mut pending = BTreeSet::new();
    for (index, (_, _, hidden)) in candidates.iter().enumerate() {
        if hidden.is_none() {
            pending.insert(index);
        }
    }
    while let Some(index) = pending.pop_first() {
        if !reachable.insert(index) {
            continue;
        }
        let fact = &candidates[index].0;
        for edge in fact
            .hierarchy
            .iter()
            .chain(fact.jvm_inventory.iter().flat_map(|i| i.supertypes.iter()))
        {
            if let TypeRef::Declared { id, .. } = &edge.target
                && ids.get(id.as_str()) == Some(&1)
                && let Some(target) = id_indices.get(id)
            {
                pending.insert(*target);
            }
        }
    }
    let return_maps: Vec<_> = evidence
        .iter()
        .enumerate()
        .map(|(owner_index, item)| {
            item.returns
                .iter()
                .filter_map(|(symbol, display, raw)| {
                    let indices = binary.get(raw.as_str())?;
                    if indices.len() != 1
                        || !reachable.contains(&indices[0])
                        || (indices[0] != owner_index
                            && (candidates[owner_index].2.is_none()
                                || candidates[indices[0]].2.is_none()))
                    {
                        return None;
                    }
                    let fact = &candidates[indices[0]].0;
                    (fact.name == *display && ids.get(fact.id.as_str()) == Some(&1))
                        .then(|| (symbol.clone(), display.clone(), fact.id.clone()))
                })
                .collect::<Vec<_>>()
        })
        .collect();
    for ((_, members, _), mapped) in candidates.iter_mut().zip(return_maps) {
        for member in members {
            let Locator::Artifact { symbol, .. } = &member.locator else {
                continue;
            };
            let Some((_, display, id)) = mapped
                .iter()
                .find(|(suffix, _, _)| symbol.ends_with(suffix))
            else {
                continue;
            };
            let Some(target) = member.signature.as_mut().and_then(|s| s.returns.as_mut()) else {
                continue;
            };
            if let TypeRef::Named {
                name,
                arguments,
                nullable,
            } = target
                && name == display
            {
                *target = TypeRef::Declared {
                    id: id.clone(),
                    arguments: std::mem::take(arguments),
                    nullable: *nullable,
                };
            }
        }
    }
}

/// Versioned entries cannot be selected without runtime and manifest proof.
#[derive(Default)]
pub struct VersionedJarSelection {
    shadowed: HashSet<String>,
    listing_incomplete: bool,
    has_versioned: bool,
}

impl VersionedJarSelection {
    /// Record a path from the listing; returns true for a versioned class.
    pub fn observe_entry(&mut self, entry: &str) -> bool {
        if crate::analyzer::semantic_model::classfile::is_module_descriptor_entry(entry) {
            return false;
        }
        let Some(suffix) = entry.strip_prefix("META-INF/versions/") else {
            return false;
        };
        if !entry.ends_with(".class") {
            return false;
        }
        self.has_versioned = true;
        if let Some((release, path)) = suffix.split_once('/')
            && crate::analyzer::semantic_model::classfile::is_valid_versioned_release(release)
            && !path.contains(['\\', '\0'])
            && !path
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
        {
            self.shadowed.insert(path.to_owned());
        } else {
            self.listing_incomplete = true;
        }
        true
    }

    pub fn mark_listing_incomplete(&mut self) {
        self.listing_incomplete = true;
    }

    pub fn allows_base(&self, entry: &str) -> bool {
        !self.listing_incomplete
            && !entry.starts_with("META-INF/versions/")
            && !self.shadowed.contains(entry)
    }

    /// Without a complete cross-class witness, nested declarations in a
    /// versioned archive cannot be selected from the base entries.
    pub fn allows_class(&self, entry: &str, bytes: &[u8]) -> bool {
        if !self.allows_base(entry) {
            return false;
        }
        let Ok(class) = crate::analyzer::semantic_model::classfile::class_file::parse(bytes) else {
            return false;
        };
        let enclosing = if self.has_versioned {
            class_exact_enclosing_decoded(&class)
        } else {
            None
        };
        self.allows_decoded_class(entry, &class, enclosing.as_deref())
    }

    /// Select a class already decoded by the archive visitor, using its
    /// previously established lexical chain when versioned entries exist.
    pub fn allows_decoded_class(
        &self,
        entry: &str,
        class: &ClassFile,
        enclosing: Option<&[String]>,
    ) -> bool {
        if !self.allows_base(entry)
            || !crate::analyzer::semantic_model::classfile::class_entry_matches_decoded(
                entry, class, false,
            )
        {
            return false;
        }
        if !self.has_versioned {
            return true;
        }
        // A child's table does not prove that its outer's own table has no
        // additional enclosing links. Until a full cross-class witness exists,
        // a versioned archive cannot certify any nested base declaration.
        enclosing.is_some_and(|owners| owners.is_empty())
    }

    pub fn has_versioned(&self) -> bool {
        self.has_versioned
    }

    pub fn is_listing_incomplete(&self) -> bool {
        self.listing_incomplete
    }
}

pub fn apply_enclosing_visibility(declarations: &mut [JavaApiType]) {
    let visibility_by_name = declarations
        .iter()
        .map(|declaration| (declaration.name.clone(), declaration.visibility))
        .collect::<HashMap<_, _>>();
    for declaration in declarations {
        let mut current = declaration.name.as_str();
        while let Some((owner, _)) = current.rsplit_once('.') {
            let Some(visibility) = visibility_by_name.get(owner).copied() else {
                break;
            };
            declaration.visibility = restrict_visibility(declaration.visibility, visibility);
            current = owner;
        }
    }
}

#[allow(clippy::too_many_arguments)] // Production needs its evidence, diagnostic and loss budget state.
pub fn finish_production(
    request: &ArtifactProductionRequest,
    limits: &ArtifactProducerLimits,
    artifact_sha256: &str,
    producer_version: &str,
    declarations: Vec<JavaApiType>,
    binary_evidence: Option<Vec<BinaryHierarchyEvidence>>,
    mut diagnostics: BoundedProducerDiagnostics,
    source_losses: &mut ProductionLossReport,
    source_loss_budget: &mut SourceLossBudget,
) -> ArtifactProduction {
    match request.artifact_kind {
        // Class jars retain their current local and cross-class certification.
        ExternalArtifactKind::JavaClassJar => {}
        // Not yet audited; legacy rule, #21145.
        ExternalArtifactKind::JavaSourceJar
        | ExternalArtifactKind::JdkSourceZip
        | ExternalArtifactKind::JdkJmodSet
        | ExternalArtifactKind::ScalaSourceJar
        | ExternalArtifactKind::KotlinSourceJar => {}
        ExternalArtifactKind::NpmPackageManifest
        | ExternalArtifactKind::TypeScriptDeclarationFile
        | ExternalArtifactKind::DotNetAssembly
        | ExternalArtifactKind::RustdocJson
        | ExternalArtifactKind::RustdocJsonSet
        | ExternalArtifactKind::TypeScriptLibrarySet
        | ExternalArtifactKind::GoSourceSet
        | ExternalArtifactKind::PythonStub
        | ExternalArtifactKind::PythonSource
        | ExternalArtifactKind::RubyGemArchive
        | ExternalArtifactKind::ComposerPackageSourceSet
        | ExternalArtifactKind::PhpDeclarationStub
        | ExternalArtifactKind::CppHeaderSourceSet => {
            unreachable!("non-JVM artifact in Java producer")
        }
    }
    let mut binary_inventory_exhaustive = binary_evidence.is_some();
    let mut lowering_losses = ProductionLossReport::default();
    let enclosing_chains: HashMap<String, Vec<String>> = declarations
        .iter()
        .filter(|declaration| !declaration.enclosing_type_parameters.is_empty())
        .map(|declaration| {
            let id = type_declaration_id(TypeIdentity {
                ecosystem: "jvm",
                name: &declaration.name,
            });
            let mut name = declaration.package_name.clone();
            let chain = declaration
                .enclosing
                .iter()
                .map(|part| {
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(part);
                    type_declaration_id(TypeIdentity {
                        ecosystem: "jvm",
                        name: &name,
                    })
                })
                .collect();
            (id, chain)
        })
        .collect();
    let (mut types, mut members) = if let Some(evidence) = binary_evidence {
        let mut candidates = Vec::new();
        for declaration in declarations {
            let mut hidden = (!matches!(
                declaration.visibility,
                Visibility::Public | Visibility::Protected
            ))
            .then(|| {
                brokk_bifrost_semantic_api::analyzer::semantic_model::JvmHierarchyOnly {
                    module: None,
                    package: declaration.package_name.clone(),
                    enclosing: declaration.enclosing.clone(),
                    declaration: String::new(),
                }
            });
            let (mut types, members) = java_api_facts_with_loss_report(
                vec![declaration],
                limits.max_records,
                &mut diagnostics,
                Some(&mut lowering_losses),
            );
            if let Some(fact) = types.pop() {
                if let Some(marker) = &mut hidden {
                    marker.declaration = fact.id.clone();
                }
                candidates.push((fact, members, hidden));
            }
        }
        if candidates.len() == evidence.len() {
            certify_binary_hierarchy(&mut candidates, &evidence);
            let mut ids = HashSet::default();
            let mut binary_names = HashSet::default();
            binary_inventory_exhaustive &=
                candidates.iter().all(|(fact, _, _)| ids.insert(&fact.id))
                    && evidence
                        .iter()
                        .all(|item| binary_names.insert(&item.binary_name));
            binary_inventory_exhaustive &= candidates.iter().all(|(fact, _, _)| {
                fact.jvm_inventory
                    .as_ref()
                    .is_some_and(|inventory| inventory.supertypes_complete)
            });
        } else {
            binary_inventory_exhaustive = false;
        }
        let selected = selected_hidden_ancestor_indices(&candidates);
        for index in missing_binary_enclosing_scope_indices(&candidates, &selected, &evidence) {
            let (fact, members, _) = &mut candidates[index];
            withhold_enclosing_scope(fact, members);
            source_record_loss(
                &mut Some(&mut lowering_losses),
                &mut None,
                ProductionLoss::Unscoped,
                0,
            );
            binary_inventory_exhaustive = false;
        }
        select_hidden_ancestors(&mut candidates);
        let mut types = Vec::new();
        let mut members = Vec::new();
        for (fact, owned_members, _) in candidates {
            types.push(fact);
            members.extend(owned_members);
        }
        (types, members)
    } else if request.artifact_kind == ExternalArtifactKind::JavaSourceJar {
        java_api_facts_with_loss_budget(
            declarations,
            limits.max_records,
            &mut diagnostics,
            Some(&mut *source_losses),
            Some(&mut *source_loss_budget),
        )
    } else {
        java_api_facts_with_loss_report(
            declarations,
            limits.max_records,
            &mut diagnostics,
            Some(&mut lowering_losses),
        )
    };
    let mut retained_counts = HashMap::<String, usize>::default();
    for fact in &types {
        *retained_counts.entry(fact.id.clone()).or_default() += 1;
    }
    let missing: HashSet<String> = types
        .iter()
        .filter(|fact| {
            !fact.enclosing_type_parameters.is_empty()
                && !enclosing_chains.get(&fact.id).is_some_and(|chain| {
                    !chain.is_empty() && chain.iter().all(|id| retained_counts.get(id) == Some(&1))
                })
        })
        .map(|fact| fact.id.clone())
        .collect();
    if !missing.is_empty() {
        let mut grouped = HashMap::<String, Vec<MemberFact>>::default();
        members = std::mem::take(&mut members)
            .into_iter()
            .filter_map(|member| {
                if missing.contains(&member.owner) {
                    grouped
                        .entry(member.owner.clone())
                        .or_default()
                        .push(member);
                    None
                } else {
                    Some(member)
                }
            })
            .collect();
        for fact in &mut types {
            if missing.contains(&fact.id) {
                let mut owned = grouped.remove(&fact.id).unwrap_or_default();
                withhold_enclosing_scope(fact, &mut owned);
                members.extend(owned);
                if request.artifact_kind == ExternalArtifactKind::JavaSourceJar {
                    source_loss_budget.record(source_losses, ProductionLoss::Unscoped, 0);
                } else {
                    lowering_losses.losses.push(ProductionLoss::Unscoped);
                    binary_inventory_exhaustive = false;
                }
            }
        }
    }
    if types.is_empty() {
        diagnostics.error(
            "java.archive.no_external_declarations",
            None,
            "JAR contains no externally visible Java declarations",
        );
    }
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    let shards = if types.is_empty() {
        Vec::new()
    } else {
        vec![AuthoredShard {
            id: "declarations.external".to_owned(),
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
            collection_flows: None,
            deferred_yields: None,
            conditional_type_refinements: None,
            callable_values: None,
            macro_effects: None,
        }]
    };
    let mut production = super::producer::finish_authored_pack_production(
        request,
        artifact_sha256,
        "bifrost-java-jar",
        "java",
        diagnostics,
        suppressed_diagnostics,
        shards,
    );
    if let Some(pack) = &mut production.pack {
        pack.schema_version = pack
            .schema_version
            .max(super::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION);
        pack.producer.version = producer_version.to_owned();
    }
    if request.artifact_kind == ExternalArtifactKind::JavaSourceJar {
        if production.pack.is_none() && source_losses.losses.is_empty() {
            source_loss_budget.record(source_losses, ProductionLoss::Unscoped, 0);
        }
        source_losses.exhaustive = !source_loss_budget.exhausted && production.pack.is_some();
        production.loss_report = std::mem::take(source_losses);
        production.completeness =
            if production.loss_report.exhaustive && production.loss_report.losses.is_empty() {
                Completeness::Complete
            } else {
                Completeness::Partial
            };
        if let Some(pack) = &mut production.pack {
            pack.completeness = production.completeness;
        }
    }
    if request.artifact_kind == ExternalArtifactKind::JavaClassJar {
        let exhaustive = binary_inventory_exhaustive
            && production.pack.is_some()
            && lowering_losses.losses.is_empty();
        production.loss_report = ProductionLossReport {
            exhaustive,
            losses: if exhaustive {
                Vec::new()
            } else {
                vec![ProductionLoss::Unscoped]
            },
        };
        production.completeness = if exhaustive {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        if let Some(pack) = &mut production.pack {
            pack.completeness = production.completeness;
        }
    }
    production
}

/// One class read by the resolver: its own type parameters, the scope it is
/// itself declared in, and the methods that can enclose a local class with
/// scope effects (a generic method declares type parameters; a static method
/// hides the class's).
pub struct ResolvedScope {
    type_parameters: Vec<String>,
    parent: Option<EnclosingScope>,
    methods: HashMap<String, (Vec<String>, bool)>,
}

/// Artifact-local memo of lexical generic scopes. Never retained by the index.
///
/// An outer class that cannot be reread leaves its nested classes' scopes
/// unknown. The resolver remembers it, answers `None` for every scope chain
/// through it, and names it in the diagnostics its caller emits, whatever the
/// budget.
#[derive(Default)]
pub struct EnclosingScopeResolver {
    /// `None` memoizes an outer class whose reread failed or was refused.
    scopes: HashMap<String, Option<ResolvedScope>>,
    budget: RereadBudget,
    pub limit_hit: BTreeSet<String>,
    pub failed: BTreeSet<String>,
}

/// Decoded bytes the resolver may spend rereading outer classes. Each reread
/// is also bounded by `MAX_CLASS_ENTRY_BYTES`.
#[derive(Default)]
enum RereadBudget {
    #[default]
    Unlimited,
    Remaining(u64),
}

impl EnclosingScopeResolver {
    pub fn has_unread(&self) -> bool {
        !self.limit_hit.is_empty() || !self.failed.is_empty()
    }
    /// JMOD reads have already spent their main class-output budget. Charge
    /// outer-class fallback reads to its remainder instead of allowing an
    /// unbounded series of repeated decompressions.
    pub fn limit_rereads_to(&mut self, remaining: u64) {
        self.budget = RereadBudget::Remaining(remaining);
    }

    pub fn remaining_bytes(&self) -> Option<u64> {
        match &self.budget {
            RereadBudget::Unlimited => None,
            RereadBudget::Remaining(remaining) => Some(*remaining),
        }
    }

    pub fn charge_bytes(&mut self, bytes: u64) -> bool {
        match &mut self.budget {
            RereadBudget::Unlimited => true,
            RereadBudget::Remaining(remaining) if *remaining >= bytes => {
                *remaining -= bytes;
                true
            }
            RereadBudget::Remaining(_) => false,
        }
    }

    /// Report every outer class this artifact could not reread. `read_code`
    /// is the caller's archive entry-read code.
    pub fn report_unread(
        &self,
        diagnostics: &mut BoundedProducerDiagnostics,
        location: Option<&str>,
        read_code: &str,
    ) {
        if !self.limit_hit.is_empty() {
            diagnostics.warning(
                "limit.archive_bytes",
                location.map(str::to_owned),
                format!(
                    "enclosing-class rereads exceeded the decoded-byte budget: {:?}",
                    self.limit_hit
                ),
            );
        }
        if !self.failed.is_empty() {
            diagnostics.warning(
                read_code,
                location.map(str::to_owned),
                format!(
                    "could not read bounded enclosing-class bytes: {:?}",
                    self.failed
                ),
            );
        }
    }

    /// The type parameters `scope` makes visible, innermost first, or `None`
    /// when some class on its enclosing chain could not be reread.
    pub fn parameters<R: std::io::Read + std::io::Seek>(
        &mut self,
        scope: &EnclosingScope,
        archive: &mut ZipArchive<R>,
        prefix: &str,
        max_depth: usize,
    ) -> Option<Vec<String>> {
        let mut next = Some(scope.clone());
        let mut names = Vec::new();
        let mut visited = HashSet::default();
        while let Some(scope) = next {
            if !visited.insert(scope.class.clone()) {
                break;
            }
            if !self.scopes.contains_key(&scope.class) {
                let resolved = self.read_scope(&scope.class, archive, prefix, max_depth);
                self.scopes.insert(scope.class.clone(), resolved);
            }
            let resolved = self.scopes[&scope.class].as_ref()?;
            let method = scope
                .method
                .as_ref()
                .and_then(|method| resolved.methods.get(method));
            let class_parameters = match method {
                Some((parameters, is_static)) => {
                    for parameter in parameters {
                        if !names.contains(parameter) {
                            names.push(parameter.clone());
                        }
                    }
                    // A static method's body sees no instance type variables
                    // of its class or of the classes enclosing it.
                    if *is_static {
                        break;
                    }
                    &resolved.type_parameters
                }
                None => &resolved.type_parameters,
            };
            for parameter in class_parameters {
                if !names.contains(parameter) {
                    names.push(parameter.clone());
                }
            }
            next = resolved.parent.clone();
        }
        Some(names)
    }

    pub fn read_scope<R: std::io::Read + std::io::Seek>(
        &mut self,
        name: &str,
        archive: &mut ZipArchive<R>,
        prefix: &str,
        max_depth: usize,
    ) -> Option<ResolvedScope> {
        let Ok(mut entry) = archive.by_name(&format!("{prefix}{name}.class")) else {
            self.failed.insert(name.to_owned());
            return None;
        };
        let allowed = match self.budget {
            RereadBudget::Unlimited => MAX_CLASS_ENTRY_BYTES,
            RereadBudget::Remaining(remaining) => remaining.min(MAX_CLASS_ENTRY_BYTES),
        };
        let expected = entry.size();
        if allowed == 0 || expected >= allowed {
            self.limit_hit.insert(name.to_owned());
            return None;
        }
        let mut bytes = Vec::new();
        let read = entry.by_ref().take(allowed).read_to_end(&mut bytes);
        if let RereadBudget::Remaining(remaining) = &mut self.budget {
            *remaining = remaining.saturating_sub(bytes.len() as u64);
        }
        if read.is_err() {
            self.failed.insert(name.to_owned());
            return None;
        }
        if bytes.len() as u64 != expected {
            self.failed.insert(name.to_owned());
            return None;
        }
        let Ok(class) = crate::analyzer::semantic_model::classfile::class_file::parse(&bytes)
        else {
            self.failed.insert(name.to_owned());
            return None;
        };
        if !binary_enclosing_metadata_valid(&class) {
            self.failed.insert(name.to_owned());
            return None;
        }
        if class_name_at(&class, class.this_class()).as_deref() != Some(name) {
            self.failed.insert(name.to_owned());
            return None;
        }
        let class_signatures = class
            .attributes()
            .iter()
            .filter(|attribute| matches!(attribute, Attribute::Signature { .. }))
            .count();
        let parsed_class = signature_attribute(class.attributes(), &class).and_then(|signature| {
            let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
            cursor.parse_class_signature().filter(|_| cursor.at_end())
        });
        if class_signatures > 1 || (class_signatures == 1 && parsed_class.is_none()) {
            self.failed.insert(name.to_owned());
            return None;
        }
        let type_parameters = parsed_class
            .map(|(parameters, _)| parameters)
            .unwrap_or_default();
        let mut methods = HashMap::default();
        for method in class.methods() {
            let is_static = method.access_flags().contains(MethodFlags::ACC_STATIC);
            let parameters = signature_attribute(method.attributes(), &class)
                .and_then(|signature| {
                    let mut cursor = SignatureCursor::new(signature.as_bytes(), max_depth);
                    cursor.parse_method_signature().filter(|_| cursor.at_end())
                })
                .map(|(parameters, _, _, _)| parameters)
                .unwrap_or_default();
            if !is_static && parameters.is_empty() {
                continue;
            }
            let (Some(method_name), Some(descriptor)) = (
                utf8_at(&class, method.name_index()),
                utf8_at(&class, method.descriptor_index()),
            ) else {
                continue;
            };
            methods.insert(
                format!("{method_name}{descriptor}"),
                (parameters, is_static),
            );
        }
        Some(ResolvedScope {
            type_parameters,
            parent: enclosing_scope(&class),
            methods,
        })
    }
}

#[allow(clippy::too_many_arguments)]
/// Validate archive-entry identity before using its locator as binary evidence.
/// The caller supplies the archive layout. Versioned JAR entries are not
/// eligible without runtime and manifest selection evidence.
/// Positive classfile evidence only; malformed or missing scope remains unknown.
pub fn class_is_local_or_anonymous(bytes: &[u8]) -> bool {
    let Ok(class) = crate::analyzer::semantic_model::classfile::class_file::parse(bytes) else {
        return false;
    };
    class_is_local_or_anonymous_decoded(&class)
}

pub fn class_is_local_or_anonymous_decoded(class: &ClassFile) -> bool {
    if !binary_enclosing_metadata_valid(class) {
        return false;
    }
    let Some(this) = class_name_at(class, class.this_class()) else {
        return false;
    };
    if !class
        .attributes()
        .iter()
        .any(|attribute| matches!(attribute, Attribute::EnclosingMethod { .. }))
    {
        return false;
    }
    let mut own = Vec::new();
    for attribute in class.attributes() {
        if let Attribute::InnerClasses { classes } = attribute {
            own.extend(classes.iter().filter(|entry| {
                class_name_at(class, entry.inner_class_info_index()).as_deref()
                    == Some(this.as_str())
            }));
        }
    }
    own.len() <= 1
        && own
            .first()
            .is_none_or(|entry| entry.outer_class_info_index() == 0)
}

/// Exact lexical owner chain from InnerClasses. Local and anonymous classes
/// cannot serve as a named provider-local ancestor.
pub fn class_exact_enclosing(bytes: &[u8]) -> Option<Vec<String>> {
    let class = crate::analyzer::semantic_model::classfile::class_file::parse(bytes).ok()?;
    class_exact_enclosing_decoded(&class)
}

fn binary_simple_name_contains_dollar(name: &str) -> bool {
    name.rsplit('/')
        .next()
        .is_some_and(|simple| simple.contains('$'))
}

pub fn class_exact_enclosing_decoded(class: &ClassFile) -> Option<Vec<String>> {
    if !binary_enclosing_metadata_valid(class) {
        return None;
    }
    if class
        .attributes()
        .iter()
        .any(|a| matches!(a, Attribute::EnclosingMethod { .. }))
    {
        return None;
    }
    let mut current = class_name_at(class, class.this_class())?;
    let mut seen = HashSet::default();
    let mut owners = Vec::new();
    while seen.len() < MAX_BINARY_ENCLOSING_DEPTH && seen.insert(current.clone()) {
        let mut matching = Vec::new();
        for attr in class.attributes() {
            if let Attribute::InnerClasses { classes } = attr {
                for entry in classes {
                    if class_name_at(class, entry.inner_class_info_index()).as_deref()
                        == Some(&current)
                    {
                        matching.push(entry);
                    }
                }
            }
        }
        if matching.is_empty() {
            // `$` is legal in a top-level Java name, but without a self entry
            // it can also indicate missing nested-class metadata. Neither
            // interpretation is proved by the spelling alone.
            if binary_simple_name_contains_dollar(&current) {
                return None;
            }
            owners.reverse();
            return Some(owners);
        }
        if matching.len() != 1 {
            return None;
        }
        let entry = matching[0];
        if entry.outer_class_info_index() == 0 || entry.inner_name_index() == 0 {
            return None;
        }
        let outer = class_name_at(class, entry.outer_class_info_index())?;
        let simple = if let Some((_, leaf)) = outer.rsplit_once('/') {
            leaf
        } else {
            outer.as_str()
        };
        // InnerClasses also contains the outer's own entry; use its declared
        // simple name when it is itself nested.
        let simple = class
            .attributes()
            .iter()
            .find_map(|attr| {
                if let Attribute::InnerClasses { classes } = attr {
                    classes.iter().find_map(|entry| {
                        (class_name_at(class, entry.inner_class_info_index()).as_deref()
                            == Some(&outer))
                        .then(|| utf8_at(class, entry.inner_name_index()))
                        .flatten()
                    })
                } else {
                    None
                }
            })
            .unwrap_or(simple);
        owners.push(simple.to_owned());
        current = outer;
    }
    None
}

// Bound adversarial InnerClasses chains independently of signature depth.

pub fn restrict_visibility(declared: Visibility, enclosing: Visibility) -> Visibility {
    match (declared, enclosing) {
        (Visibility::Private, _) | (_, Visibility::Private) => Visibility::Private,
        (Visibility::Package, _) | (_, Visibility::Package) => Visibility::Package,
        (Visibility::Protected, _) | (_, Visibility::Protected) => Visibility::Protected,
        _ => Visibility::Public,
    }
}
