//! Kotlin-declared scalar types for semantic and scalar-condition analysis.

use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;

use brokk_bifrost_analysis::analyzer::declared_scalar::binding_nodes;
use brokk_bifrost_analysis::analyzer::semantic::{ProcedureHandle, ValueId};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::analyzer::tree_walk::named_children;
use brokk_bifrost_jvm::kotlin::syntax::{
    KotlinScalarType, kotlin_binding_type_node, kotlin_literal_scalar_type,
};
use tree_sitter::Node;

use super::semantic::TypeNames;

/// The declared type of each Kotlin local or by-value formal whose type is a
/// supported non-nullable primitive, or whose initializer is a decimal integer
/// or Boolean literal. Delegated properties and members have no entry because
/// their access can dispatch to user code.
///
/// This collects the file's type names itself. A caller that asks about many
/// procedures of one file holds the index and calls
/// `kotlin_declared_scalar_types_with` instead.
pub fn kotlin_declared_scalar_types(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
) -> Vec<(ValueId, DeclaredScalarType)> {
    kotlin_declared_scalar_types_with(procedure, prepared, &TypeNames::collect(prepared))
}

/// `kotlin_declared_scalar_types` against the whole-file index of `prepared`.
pub(super) fn kotlin_declared_scalar_types_with(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
    names: &TypeNames,
) -> Vec<(ValueId, DeclaredScalarType)> {
    let source = prepared.source();
    let declared = |scalar: KotlinScalarType| match scalar {
        KotlinScalarType::Int => DeclaredScalarType::Signed(32),
        KotlinScalarType::Long => DeclaredScalarType::Signed(64),
        KotlinScalarType::Short => DeclaredScalarType::Signed(16),
        KotlinScalarType::Byte => DeclaredScalarType::Signed(8),
        KotlinScalarType::Boolean => DeclaredScalarType::Boolean,
    };
    // A literal initializer proves its scalar alone; a written type is checked
    // against the file's own type names below.
    enum Candidate<'tree> {
        Literal(DeclaredScalarType),
        Written(Node<'tree>),
    }
    let candidates = binding_nodes(procedure, prepared)
        .into_iter()
        .filter_map(|(value, parameter, node)| {
            if parameter {
                let declaration = match node.kind() {
                    "parameter" | "class_parameter" => node,
                    "simple_identifier" => node.parent()?,
                    _ => return None,
                };
                // A `val`/`var` class parameter declares a member. Its
                // receiver-less uses resolve through the property, so the
                // local/parameter scalar contract does not apply.
                if declaration.kind() == "class_parameter"
                    && declaration
                        .named_children(&mut declaration.walk())
                        .any(|child| child.kind() == "binding_pattern_kind")
                {
                    return None;
                }
                return Some((
                    value,
                    Candidate::Written(kotlin_binding_type_node(declaration)?),
                ));
            }
            let binding = match node.kind() {
                "variable_declaration" => node,
                "simple_identifier" => node.parent()?,
                _ => return None,
            };
            if binding.kind() != "variable_declaration" {
                return None;
            }
            let property = binding
                .parent()
                .filter(|parent| parent.kind() == "property_declaration")?;
            if named_children(property)
                .into_iter()
                .any(|child| child.kind() == "property_delegate")
            {
                return None;
            }
            if let Some(written) = kotlin_binding_type_node(binding) {
                return Some((value, Candidate::Written(written)));
            }
            brokk_bifrost_jvm::kotlin::syntax::kotlin_property_initializer(named_children(property))
                .and_then(|initializer| kotlin_literal_scalar_type(initializer, source))
                .map(|scalar| (value, Candidate::Literal(declared(scalar))))
        })
        .collect::<Vec<_>>();
    candidates
        .into_iter()
        .filter_map(|(value, candidate)| match candidate {
            Candidate::Literal(scalar) => Some((value, scalar)),
            Candidate::Written(written) => names
                .written_scalar(written, source)
                .map(|scalar| (value, declared(scalar))),
        })
        .collect()
}
