//! Source-local property facts for Kotlin's instance member identity.

use crate::analyzer::jvm::field_identity::UniqueDeclarations;
use crate::analyzer::jvm::name_scopes::NameScopes;
use crate::analyzer::kotlin::semantic::syntax::*;
use crate::analyzer::kotlin::semantic::*;
use brokk_bifrost_analysis::analyzer::semantic::inventory::{
    ProcedureInventoryPrepassStop, charge_prepass,
};
use brokk_bifrost_jvm::kotlin::declarations::kotlin_identifier_text;
use brokk_bifrost_jvm::kotlin::syntax::kotlin_scalar_type_name;

#[derive(Clone, Copy)]
pub(super) struct PropertyFact<'tree> {
    pub anchor: SourceAnchor,
    pub declaration: Node<'tree>,
    pub owner: Node<'tree>,
    pub mutable: bool,
    pub declared_type: Option<Node<'tree>>,
    initializer: Option<Node<'tree>>,
    pub is_lateinit: bool,
    pub default_getter_eligible: bool,
    setter_default: bool,
    setter_private: bool,
}

impl PropertyFact<'_> {
    pub fn default_setter_eligible(&self, use_site: Node<'_>) -> bool {
        self.mutable
            && self.setter_default
            && (!self.setter_private || {
                let mut current = use_site.parent();
                let mut inside = false;
                while let Some(node) = current {
                    if node.id() == self.owner.id() {
                        inside = true;
                        break;
                    }
                    if matches!(
                        node.kind(),
                        "class_declaration" | "object_declaration" | "companion_object"
                    ) {
                        break;
                    }
                    current = node.parent();
                }
                inside
            })
    }
}

pub(super) struct PropertyIndex<'tree> {
    entries: UniqueDeclarations<(usize, Box<str>), PropertyFact<'tree>>,
    types: UniqueDeclarations<Box<str>, Node<'tree>>,
    top_level_values: UniqueDeclarations<Box<str>, Node<'tree>>,
    pub type_names: TypeNames,
    blocked_type_names: HashSet<Box<str>>,
    declaration_counts: HashMap<Box<str>, usize>,
    names: HashSet<Box<str>>,
}

impl<'tree> PropertyIndex<'tree> {
    pub fn get(&self, owner: Node<'tree>, name: &str) -> Option<&PropertyFact<'tree>> {
        self.entries.get(&(owner.id(), name.into()))
    }

    /// Whether any indexed property in the file has this name.
    pub fn declares_name(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// One unambiguous top-level property declaration in this source file.
    pub fn top_level_value(&self, name: &str) -> Option<Node<'tree>> {
        self.top_level_values.get(&name.into()).copied()
    }

    /// Whether an import could compete with a same-spelled package property.
    pub fn import_may_bind_name(&self, name: &str) -> bool {
        self.type_names.has_wildcard_import || self.type_names.imports_name(name)
    }

    /// Whether a same-spelled type declaration or import could shadow a
    /// Kotlin built-in type name in this file.
    pub fn builtin_type_name_may_be_shadowed(&self, name: &str) -> bool {
        self.import_may_bind_name(name) || self.type_names.declared_anywhere(name)
    }
}

/// The type names a Kotlin file binds itself, which can stop a written
/// built-in spelling such as `Int` from meaning `kotlin.Int`.
///
/// This is a file-local veto, not a proof: same-package declarations in other
/// files, star imports and inherited nested types need resolution outside the
/// file.
#[derive(Default)]
pub(in crate::analyzer::kotlin) struct TypeNames {
    /// Type names declared outside every executable body and every generic
    /// declaration, visible anywhere in the file.
    declared_type_names: HashSet<Box<str>>,
    /// Type names whose scope is one byte range, each with the ranges of its
    /// declarations: the innermost executable body for a local class, object or
    /// alias, and the whole owning declaration (signature, body and members)
    /// for a type parameter.
    scoped_type_names: NameScopes,
    /// Names bound by an import other than a plain `import kotlin.<scalar>`.
    imported_names: HashSet<Box<str>>,
    /// Scalar names a plain `import kotlin.<scalar>` binds. It selects the
    /// built-in, so it does not veto a written scalar unless the file rebinds
    /// `kotlin`; it still binds the name for package-property competition.
    builtin_scalar_imports: HashSet<Box<str>>,
    has_wildcard_import: bool,
}

impl TypeNames {
    /// Collect every name the whole file binds. The cached per-file index and
    /// the lowerer's property pass both answer a use site by its byte range,
    /// so one whole-file collection serves every procedure.
    pub(in crate::analyzer::kotlin) fn collect(prepared: &PreparedSyntaxTree) -> Self {
        let mut names = Self::default();
        let mut stack = vec![prepared.tree().root_node()];
        while let Some(node) = stack.pop() {
            names.observe(node, prepared.source());
            stack.extend(named_children(node));
        }
        names.scoped_type_names.seal();
        names
    }

    /// Allocated bytes this index retains, counting table slots at their
    /// capacity, every boxed name and every range vector.
    pub(in crate::analyzer::kotlin) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::set_slot_bytes;
        fn names<'a>(names: impl Iterator<Item = &'a Box<str>>) -> usize {
            names.fold(0usize, |bytes, name| {
                bytes.saturating_add(allocation_size(name.len()))
            })
        }
        std::mem::size_of::<Self>()
            .saturating_add(set_slot_bytes(&self.declared_type_names))
            .saturating_add(names(self.declared_type_names.iter()))
            .saturating_add(self.scoped_type_names.retained_bytes())
            .saturating_add(set_slot_bytes(&self.imported_names))
            .saturating_add(names(self.imported_names.iter()))
            .saturating_add(set_slot_bytes(&self.builtin_scalar_imports))
            .saturating_add(names(self.builtin_scalar_imports.iter()))
    }

    /// Whether an import (other than a wildcard) binds `name`.
    fn imports_name(&self, name: &str) -> bool {
        self.imported_names.contains(name) || self.builtin_scalar_imports.contains(name)
    }

    fn declared_anywhere(&self, name: &str) -> bool {
        self.declared_type_names.contains(name) || self.scoped_type_names.binds(name)
    }

    /// The built-in scalar a written type names, unless this file binds the
    /// type's head name where the type is written. For `kotlin.Int` the head is
    /// `kotlin`.
    pub(in crate::analyzer::kotlin) fn written_scalar(
        &self,
        node: Node<'_>,
        source: &str,
    ) -> Option<KotlinScalarType> {
        let scalar = kotlin_declared_scalar_type(node, source)?;
        let parts = brokk_bifrost_jvm::kotlin::syntax::kotlin_type_name_components(node, source)?;
        let head = parts.first()?.as_str();
        let scoped = self.scoped_type_names.covers(head, node.byte_range());
        // A plain `import kotlin.Int` names the built-in. Its head `kotlin`
        // can still be rebound by the file, which redirects that import.
        let builtin_import_redirected = self.builtin_scalar_imports.contains(head)
            && (self.imported_names.contains("kotlin") || self.declared_anywhere("kotlin"));
        (!scoped
            && !self.imported_names.contains(head)
            && !self.declared_type_names.contains(head)
            && !builtin_import_redirected)
            .then_some(scalar)
    }

    fn observe<'s>(&mut self, node: Node<'_>, source: &'s str) -> Option<&'s str> {
        match node.kind() {
            "import_header" if child_of_kind(node, "wildcard_import").is_some() => {
                self.has_wildcard_import = true;
            }
            "import_header" => {
                let segments =
                    brokk_bifrost_jvm::kotlin::syntax::kotlin_import_header_segments(node)
                        .into_iter()
                        .map(|name| kotlin_identifier_text(name, source))
                        .collect::<Vec<_>>();
                match child_of_kind(node, "import_alias")
                    .and_then(|alias| child_of_kind(alias, "type_identifier"))
                {
                    // `import a.B as C` binds only `C`. It also removes `a.B`
                    // from the default and star imports (the compiler's
                    // `excludedImportNames`), so an aliased `kotlin.Int` leaves
                    // the bare `Int` without its built-in meaning.
                    Some(alias) => {
                        self.imported_names
                            .insert(kotlin_identifier_text(alias, source).into());
                        if let ["kotlin", name] = segments.as_slice() {
                            self.imported_names.insert((*name).into());
                        }
                    }
                    None => match segments.as_slice() {
                        ["kotlin", name] if kotlin_scalar_type_name(name).is_some() => {
                            self.builtin_scalar_imports.insert((*name).into());
                        }
                        [.., name] => {
                            self.imported_names.insert((*name).into());
                        }
                        [] => {}
                    },
                }
            }
            "class_declaration" | "object_declaration" | "companion_object" | "type_alias"
            | "type_parameter" => {
                if let Some(name) = child_of_kind(node, "type_identifier")
                    .map(|n| kotlin_identifier_text(n, source))
                {
                    match declaration_scope(node) {
                        Some(scope) => self.scoped_type_names.record(name, scope),
                        None => {
                            self.declared_type_names.insert(name.into());
                        }
                    }
                    return Some(name);
                }
            }
            _ => {}
        }
        None
    }
}

/// A node whose declarations are local to it. The list may name a node larger
/// than the true scope, which only widens a veto.
fn is_executable_body(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_body"
            | "lambda_literal"
            | "anonymous_function"
            | "anonymous_initializer"
            | "secondary_constructor"
            | "getter"
            | "setter"
    )
}

/// The byte range a type name declared at `node` is visible in, or `None` when
/// it is visible in the whole file. Only scopes this file's syntax alone
/// decides are ranges:
///
/// * A type parameter of a class, function or type alias is visible in its
///   owner's whole node: signature, bounds, body and, for a class, members. A
///   property's type parameter stays file-wide, because the property's getter
///   or setter can be a sibling node rather than a child.
/// * A declaration inside an executable body is local to the innermost one.
///
/// Every other declaration, including a member or nested type, is file-wide:
/// a nested `Int` is also visible in subclasses, through companions and
/// through `import Owner.*`, which only resolution can follow.
fn declaration_scope(node: Node<'_>) -> Option<std::ops::Range<usize>> {
    if node.kind() == "type_parameter" {
        return node
            .parent()
            .and_then(|list| list.parent())
            .filter(|owner| {
                matches!(
                    owner.kind(),
                    "class_declaration" | "function_declaration" | "type_alias"
                )
            })
            .map(|owner| owner.byte_range());
    }
    enclosing_executable_body(node).map(|body| body.byte_range())
}

fn enclosing_executable_body(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    while let Some(candidate) = current {
        if is_executable_body(candidate) {
            return Some(candidate);
        }
        current = candidate.parent();
    }
    None
}

/// The class whose instance is the implicit receiver at `node`, when it is a
/// plain class. Lambdas (which may carry a receiver, as in `with(x) { }`),
/// extension functions and anonymous, singleton or interface owners fail
/// closed.
pub(super) fn implicit_receiver_class(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node.parent();
    loop {
        let node = current?;
        if node.kind() == "lambda_literal" || node.child_by_field_name("receiver").is_some() {
            return None;
        }
        if matches!(
            node.kind(),
            "class_declaration" | "object_declaration" | "companion_object" | "object_literal"
        ) {
            return (node.kind() == "class_declaration" && !has_token(node, "interface"))
                .then_some(node);
        }
        current = node.parent();
    }
}

fn accessor<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    if let Some(found) = child_of_kind(node, kind) {
        return Some(found);
    }
    let mut next = node.next_named_sibling();
    while let Some(candidate) = next {
        match candidate.kind() {
            "getter" | "setter" if candidate.kind() == kind => return Some(candidate),
            "getter" | "setter" | "line_comment" | "multiline_comment" => {
                next = candidate.next_named_sibling()
            }
            _ => break,
        }
    }
    None
}

pub(super) fn property_index<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
    prior: SemanticWork,
) -> Result<ProcedureInventoryOutcome<PropertyIndex<'tree>>, SemanticProviderError> {
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "kotlin-source", budget)?;
    if let Err(stop) = inventory.observe_additional_work(prior) {
        return Ok(stop.into_outcome());
    }
    let mut index = PropertyIndex {
        entries: UniqueDeclarations::default(),
        types: UniqueDeclarations::default(),
        top_level_values: UniqueDeclarations::default(),
        type_names: TypeNames::default(),
        blocked_type_names: HashSet::default(),
        declaration_counts: HashMap::default(),
        names: HashSet::default(),
    };
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match charge_prepass(&mut inventory, cancellation) {
            Ok(()) => {}
            Err(ProcedureInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
            Err(ProcedureInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
        }
        stack.extend(named_children(node));
        let declaration_names = match node.kind() {
            "function_declaration" | "parameter" | "class_parameter" => {
                child_of_kind(node, "simple_identifier")
                    .into_iter()
                    .collect()
            }
            "property_declaration" => binding_node(node).map(binding_names).unwrap_or_default(),
            "class_declaration" | "object_declaration" | "companion_object" | "type_alias"
            | "type_parameter" => child_of_kind(node, "type_identifier").into_iter().collect(),
            _ => Vec::new(),
        };
        for name in declaration_names {
            let name = kotlin_identifier_text(name, prepared.source());
            *index.declaration_counts.entry(name.into()).or_default() += 1;
        }
        if let Some(name) = index.type_names.observe(node, prepared.source()) {
            if node.kind() == "class_declaration" {
                index.types.insert(name.into(), node);
            } else {
                index.blocked_type_names.insert(name.into());
            }
        }
        if node.kind() == "property_declaration"
            && node
                .parent()
                .is_some_and(|parent| parent.kind() == "source_file")
            && let Some(binding) = binding_node(node).filter(|binding| {
                binding.kind() == "variable_declaration" && binding_names(*binding).len() == 1
            })
            && let Some(name) = binding_names(binding).first().copied()
        {
            let name = kotlin_identifier_text(name, prepared.source());
            index.top_level_values.insert(name.into(), node);
        }
        let (owner, binding) = match node.kind() {
            "property_declaration"
                if node
                    .parent()
                    .is_some_and(|p| matches!(p.kind(), "class_body" | "enum_class_body")) =>
            {
                let Some(owner) = node.parent().and_then(|p| p.parent()) else {
                    continue;
                };
                let Some(binding) =
                    binding_node(node).filter(|b| b.kind() == "variable_declaration")
                else {
                    continue;
                };
                (owner, binding)
            }
            "class_parameter" if child_of_kind(node, "binding_pattern_kind").is_some() => {
                let Some(owner) = enclosing_type_declaration(node) else {
                    continue;
                };
                (owner, node)
            }
            _ => continue,
        };
        let Some(name) = (if binding.kind() == "class_parameter" {
            child_of_kind(binding, "simple_identifier")
        } else {
            binding_names(binding).first().copied()
        }) else {
            continue;
        };
        let name_text = kotlin_identifier_text(name, prepared.source());
        let Some(keyword) = child_of_kind(node, "binding_pattern_kind")
            .map(|n| kotlin_identifier_text(n, prepared.source()))
        else {
            continue;
        };
        let mutable = keyword == "var";
        if !mutable && keyword != "val" {
            continue;
        }
        let eligible = owner.kind() == "class_declaration"
            && !has_token(owner, "interface")
            && !has_modifier(owner, "expect")
            && !["open", "override", "abstract", "expect"]
                .iter()
                .any(|m| has_modifier(node, m))
            && node.child_by_field_name("receiver").is_none()
            && property_delegate_expression(node).is_none();
        let getter = accessor(node, "getter");
        let setter = accessor(node, "setter");
        let fact = PropertyFact {
            anchor: source_anchor(name, 0).map_err(SemanticProviderError::invalid_identity)?,
            declaration: node,
            owner,
            mutable,
            declared_type: kotlin_binding_type_node(binding),
            initializer: (node.kind() == "property_declaration")
                .then(|| property_initializer(node))
                .flatten(),
            is_lateinit: has_modifier(node, "lateinit"),
            default_getter_eligible: eligible
                && !getter.is_some_and(|a| child_of_kind(a, "function_body").is_some()),
            setter_default: eligible
                && mutable
                && !setter.is_some_and(|a| child_of_kind(a, "function_body").is_some()),
            setter_private: has_modifier(node, "private")
                || setter.is_some_and(|a| has_modifier(a, "private")),
        };
        index.names.insert(name_text.into());
        index.entries.insert((owner.id(), name_text.into()), fact);
    }
    index.type_names.scoped_type_names.seal();
    Ok(inventory.complete(index))
}

impl<'tree> LoweringContext<'tree, '_> {
    /// A lexical receiver is only the class receiver when no intervening
    /// receiver-bearing or lambda boundary can change what `this` denotes.
    pub(super) fn receiver_owner(&self, receiver: Node<'tree>) -> Option<Node<'tree>> {
        let mut current_receiver = receiver;
        let mut members = Vec::new();
        let owner = loop {
            if members.len() >= 64 {
                return None;
            }
            if matches!(
                current_receiver.kind(),
                "navigation_expression" | "directly_assignable_expression"
            ) {
                members.push(navigation_member(current_receiver)?);
                current_receiver = kotlin_navigation_receiver(current_receiver)?;
                continue;
            }
            if current_receiver.kind() == "simple_identifier" {
                let name = brokk_bifrost_jvm::kotlin::declarations::kotlin_identifier_text(
                    current_receiver,
                    self.prepared.source(),
                );
                let local = self.local_at(name, current_receiver.start_byte());
                let value = local.or_else(|| {
                    (!self.captured_bindings.contains_key(name))
                        .then(|| self.parameters.get(name).copied())
                        .flatten()
                })?;
                if self.delegated_locals.contains(&value) {
                    return None;
                }
                if let Some(written) = self.declared_types.get(&value) {
                    break self.source_class_for_type(*written)?;
                }
                let local = local?;
                if self.mutable_locals.contains(&local) {
                    return None;
                }
                let declaration_start = self
                    .locals
                    .get(name)?
                    .iter()
                    .find(|binding| binding.value == local)?
                    .declaration_start;
                let name_node = self
                    .prepared
                    .tree()
                    .root_node()
                    .named_descendant_for_byte_range(declaration_start, declaration_start + 1)?;
                let binding = name_node.parent()?;
                let declaration = binding
                    .parent()
                    .filter(|node| node.kind() == "property_declaration")?;
                let initializer = property_initializer(declaration)?;
                if initializer.kind() == "simple_identifier" {
                    // Count alias steps in the same bound as navigation steps.
                    members.push(initializer);
                    current_receiver = initializer;
                    continue;
                }
                break self.constructor_owner(initializer)?;
            }
            if current_receiver.kind() != "this_expression"
                || current_receiver.named_child_count() != 0
            {
                return None;
            }
            let class = implicit_receiver_class(current_receiver)?;
            break class;
        };
        let mut owner = owner;
        for member in members.into_iter().rev() {
            // Alias steps have no navigation_suffix parent; they preserve type.
            if member
                .parent()
                .is_some_and(|parent| parent.kind() != "navigation_suffix")
            {
                continue;
            }
            let fact = self.property_on_owner(owner, member)?;
            owner = self.advance_property_owner(fact)?;
        }
        Some(owner)
    }

    /// A nested classifier in an enclosing scope ranks above package and
    /// star-imported callables. Exclude file-local competitors and inherited
    /// members before treating its call as a constructor.
    fn constructor_owner(&self, initializer: Node<'tree>) -> Option<Node<'tree>> {
        if initializer.kind() != "call_expression" {
            return None;
        }
        let callee = kotlin_callee(initializer)?;
        if !self.names_constructible_class(callee) {
            return None;
        }
        let name = kotlin_identifier_text(callee, self.prepared.source());
        if self.properties.declaration_counts.get(name).copied() != Some(1) {
            return None;
        }
        let class = self.source_class_named(name, callee)?;
        let scope = class.parent()?;
        if scope.kind() == "source_file" {
            return None;
        }
        if matches!(scope.kind(), "class_body" | "enum_class_body")
            && scope
                .parent()
                .is_some_and(|owner| child_of_kind(owner, "delegation_specifier").is_some())
        {
            return None;
        }
        if child_of_kind(class, "class_body").is_some_and(|body| {
            named_children(body)
                .into_iter()
                .any(|child| child.kind() == "companion_object")
        }) {
            return None;
        }
        let mut current = callee.parent();
        while let Some(node) = current {
            if node.id() == scope.id() {
                return Some(class);
            }
            if matches!(
                node.kind(),
                "class_declaration" | "object_declaration" | "companion_object"
            ) && child_of_kind(node, "delegation_specifier").is_some()
            {
                return None;
            }
            current = node.parent();
        }
        None
    }

    fn source_class_for_type(&self, written: Node<'tree>) -> Option<Node<'tree>> {
        if written.kind() != "user_type" {
            return None;
        }
        let segments = brokk_bifrost_jvm::kotlin::syntax::kotlin_user_type_segments(written);
        let [name] = segments.as_slice() else {
            return None;
        };
        let name = kotlin_identifier_text(*name, self.prepared.source());
        self.source_class_named(name, written)
    }

    fn source_class_named(&self, name: &str, written: Node<'tree>) -> Option<Node<'tree>> {
        if self.properties.type_names.imports_name(name)
            || self.properties.blocked_type_names.contains(name)
        {
            return None;
        }
        let candidate = *self.properties.types.get(&name.into())?;
        if has_token(candidate, "interface") {
            return None;
        }
        // A globally unique spelling is not enough: a nested or local class
        // must also be visible in the lexical scope of the written type.
        let container = candidate.parent()?;
        let mut scope = Some(written);
        let mut visible = false;
        while let Some(node) = scope {
            if node.id() == container.id() || node.id() == candidate.id() {
                visible = true;
                break;
            }
            // An enclosing type with supertypes may inherit a nested
            // classifier of the same name from another file.
            if matches!(
                node.kind(),
                "class_declaration" | "object_declaration" | "companion_object" | "object_literal"
            ) && child_of_kind(node, "delegation_specifier").is_some()
            {
                return None;
            }
            scope = node.parent();
        }
        if !visible
            || (matches!(container.kind(), "statements" | "block")
                && candidate.start_byte() > written.start_byte())
        {
            return None;
        }
        Some(candidate)
    }

    pub(super) fn property_on_owner(
        &self,
        owner: Node<'tree>,
        member: Node<'tree>,
    ) -> Option<&PropertyFact<'tree>> {
        self.properties.get(
            owner,
            kotlin_identifier_text(member, self.prepared.source()),
        )
    }

    pub(super) fn advance_property_owner(&self, fact: &PropertyFact<'tree>) -> Option<Node<'tree>> {
        if !fact.default_getter_eligible {
            return None;
        }
        if let Some(written) = fact.declared_type {
            self.source_class_for_type(written)
        } else {
            self.constructor_owner(fact.initializer?)
        }
    }

    pub(super) fn property_for(
        &self,
        receiver: Node<'tree>,
        member: Node<'tree>,
    ) -> Option<(&PropertyFact<'tree>, Node<'tree>)> {
        let owner = self.receiver_owner(receiver)?;
        Some((self.property_on_owner(owner, member)?, owner))
    }
}
