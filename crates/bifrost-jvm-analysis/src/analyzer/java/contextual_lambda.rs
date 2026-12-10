//! Selected source interface proof for contextual lambda parameters.

use std::collections::HashMap;

use brokk_bifrost_analysis::analyzer::store::{Result as StoreResult, StoreError};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionMemberKind, ResolutionSupertypeKind,
};
use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
use brokk_bifrost_jvm::java::functional::{
    CallableInventory, CallableType, FunctionalInventory, FunctionalMethod, FunctionalType,
    functional_method,
};
use brokk_bifrost_resolution::resolution::fact_source::{
    FormalFunctionShapeType, JavaInheritanceDeclarationKind,
};
use brokk_bifrost_resolution::resolution::language_hooks::{
    ContextualFunctionTypeRead, ContextualFunctionTypeRequest, ContextualFunctionTypeSource,
    ContextualSelectedRead,
};
use brokk_bifrost_resolution::resolution::{
    LoweredSupertypeArguments, ResolutionCompletion, SemanticId,
};

#[derive(Clone, PartialEq, Eq)]
enum Method {
    Source(SemanticId, usize),
    Object(usize),
}

struct SourceMethod {
    name: String,
    is_abstract: bool,
    has_type_parameters: bool,
    parameters: Vec<FormalFunctionShapeType>,
}

struct Inventory<'a> {
    source: &'a mut dyn ContextualFunctionTypeSource,
    methods: HashMap<SemanticId, Vec<SourceMethod>>,
    object: &'static [brokk_bifrost_jvm::intrinsics::JvmImplicitInterfaceMethod],
    error: Option<StoreError>,
    cancelled: bool,
}

macro_rules! selected {
    ($inventory:expr, $read:expr) => {
        match $read {
            Ok(ContextualSelectedRead::Complete(value)) => value,
            Ok(ContextualSelectedRead::Unknown) => {
                return None;
            }
            Ok(ContextualSelectedRead::Cancelled) => {
                $inventory.cancelled = true;
                return None;
            }
            Err(error) => {
                $inventory.error = Some(error);
                return None;
            }
        }
    };
}

impl CallableInventory for Inventory<'_> {
    type Type = SemanticId;
    fn spend(&mut self) -> Option<()> {
        if self.source.spend() {
            Some(())
        } else {
            self.cancelled = true;
            None
        }
    }
    fn callable_type(&mut self, owner: &SemanticId) -> Option<CallableType<SemanticId>> {
        let read = self.source.source_type_body(*owner);
        if !selected!(self, read) {
            return None;
        }
        let read = self.source.declaration_facts(&[*owner]);
        let declarations = selected!(self, read);
        let [declaration] = declarations.as_slice() else {
            return None;
        };
        let JavaInheritanceDeclarationKind::Type {
            is_interface: true,
            is_sealed: Some(sealed),
            ..
        } = declaration.kind
        else {
            return None;
        };
        let read = self.source.generic_formals(*owner);
        if !selected!(self, read).is_empty() {
            return None;
        }
        let read = self.source.parent_edges(*owner);
        let edges = selected!(self, read);
        let mut parents = Vec::new();
        for edge in edges {
            self.spend()?;
            if edge.source_kind() == Some(ResolutionSupertypeKind::ImplicitInterfaceMembers) {
                continue;
            }
            let Some(LoweredSupertypeArguments::Source(arguments)) = edge.applied_arguments()
            else {
                return None;
            };
            if !arguments.is_empty() {
                return None;
            }
            let read = self.source.selected_reference(edge.reference());
            parents.push(selected!(self, read));
        }
        Some(CallableType {
            is_interface: true,
            sealed,
            parents,
        })
    }
}

impl FunctionalInventory for Inventory<'_> {
    type Method = Method;
    type Reference = ();
    type Variable = ();
    type ClosedArgument = ();
    fn type_parameters(&mut self, _: &SemanticId) -> Option<Vec<()>> {
        Some(Vec::new())
    }
    fn edge_arguments(
        &mut self,
        _: &SemanticId,
        _: &SemanticId,
    ) -> Option<Vec<brokk_bifrost_jvm::java::type_projection::JavaArgument<()>>> {
        Some(Vec::new())
    }
    fn methods(&mut self, owner: &SemanticId) -> Option<Vec<Method>> {
        let read = self.source.members(*owner);
        let members = selected!(self, read);
        let mut methods = Vec::new();
        for member in members {
            self.spend()?;
            if member.kind() != ResolutionMemberKind::Method {
                continue;
            }
            let read = self.source.declaration_facts(&[member.definition()]);
            let declarations = selected!(self, read);
            let [declaration] = declarations.as_slice() else {
                return None;
            };
            let JavaInheritanceDeclarationKind::Method {
                is_abstract: Some(is_abstract),
                is_static,
                visibility,
            } = declaration.kind
            else {
                return None;
            };
            if is_static || visibility == DeclaredVisibility::Private {
                continue;
            }
            let read = self.source.signatures(member.definition());
            let signatures = selected!(self, read);
            let [signature] = signatures.as_slice() else {
                return None;
            };
            if signature.completion() != &ResolutionCompletion::Complete {
                return None;
            }
            let mut parameters = Vec::new();
            for parameter in signature.parameters() {
                self.spend()?;
                if parameter.repeated() {
                    return None;
                }
                let read = self.source.declared_types(parameter.slot());
                let written = selected!(self, read);
                let [written] = written.as_slice() else {
                    return None;
                };
                if written.indirection != 0 || written.reference_indirection != 0 {
                    return None;
                }
                parameters.push(FormalFunctionShapeType {
                    slot: written.slot,
                    indirection: 0,
                    reference_indirection: 0,
                });
            }
            methods.push(SourceMethod {
                name: member.member_name().to_owned(),
                is_abstract,
                has_type_parameters: signature.type_parameter_count() != 0,
                parameters,
            });
        }
        let result = (0..methods.len())
            .map(|index| Method::Source(*owner, index))
            .collect();
        assert!(
            self.methods.insert(*owner, methods).is_none(),
            "the shared walk visits each owner once"
        );
        Some(result)
    }
    fn object_methods(&mut self) -> Option<Vec<Method>> {
        Some((0..self.object.len()).map(Method::Object).collect())
    }
    fn method(&mut self, method: &Method) -> Option<FunctionalMethod> {
        match *method {
            Method::Source(owner, index) => {
                let method = &self.methods.get(&owner)?[index];
                Some(FunctionalMethod {
                    is_abstract: method.is_abstract,
                    has_type_parameters: method.has_type_parameters,
                })
            }
            Method::Object(_) => Some(FunctionalMethod {
                is_abstract: false,
                has_type_parameters: false,
            }),
        }
    }
    fn name_and_arity(&mut self, method: &Method) -> Option<(String, usize)> {
        match *method {
            Method::Source(owner, index) => {
                let method = &self.methods.get(&owner)?[index];
                Some((method.name.clone(), method.parameters.len()))
            }
            Method::Object(index) => {
                let method = &self.object[index];
                Some((method.name.to_owned(), method.parameters.len()))
            }
        }
    }
    fn parameter_type(&mut self, _: &Method, _: usize) -> Option<FunctionalType<(), ()>> {
        None
    }
    fn return_type(&mut self, _: &Method) -> Option<Option<FunctionalType<(), ()>>> {
        None
    }
    fn parameter_agreement(&mut self, _: &Method, _: &Method, _: usize) -> Option<bool> {
        None
    }
    fn return_agreement(&mut self, _: &Method, _: &Method) -> Option<bool> {
        None
    }
    fn ground(&mut self, _: &Method) -> Option<bool> {
        Some(true)
    }
}

pub(super) fn contextual_function_type(
    request: ContextualFunctionTypeRequest<'_>,
    source: &mut dyn ContextualFunctionTypeSource,
) -> StoreResult<ContextualFunctionTypeRead> {
    let root = match source.selected_type_head(request.written)? {
        ContextualSelectedRead::Complete(root) => root,
        ContextualSelectedRead::Unknown => return Ok(ContextualFunctionTypeRead::Unknown),
        ContextualSelectedRead::Cancelled => return Ok(ContextualFunctionTypeRead::Cancelled),
    };
    match source.declared_arguments(request.written)? {
        ContextualSelectedRead::Complete(arguments) if arguments.is_empty() => {}
        ContextualSelectedRead::Cancelled => return Ok(ContextualFunctionTypeRead::Cancelled),
        _ => return Ok(ContextualFunctionTypeRead::Unknown),
    }
    let object = brokk_bifrost_jvm::intrinsics::implicit_interface_members(Language::Java)
        .and_then(|inventory| inventory.methods)
        .expect("Java supplies its complete Object method inventory");
    let mut inventory = Inventory {
        source,
        methods: HashMap::new(),
        object,
        error: None,
        cancelled: false,
    };
    let method = functional_method(&mut inventory, root);
    if let Some(error) = inventory.error {
        return Err(error);
    }
    if inventory.cancelled {
        return Ok(ContextualFunctionTypeRead::Cancelled);
    }
    let Some(method) = method else {
        return Ok(ContextualFunctionTypeRead::Unknown);
    };
    let Method::Source(owner, index) = method.method else {
        return Ok(ContextualFunctionTypeRead::Unknown);
    };
    Ok(ContextualFunctionTypeRead::Shape(
        inventory.methods[&owner][index].parameters.clone(),
    ))
}
