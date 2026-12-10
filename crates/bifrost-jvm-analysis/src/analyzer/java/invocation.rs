//! Phase-aware Java invocation selection.
use crate::analyzer::jvm::external::JavaExternalConversion;
use brokk_bifrost_analysis::analyzer::semantic_model::TypeRef;

/// An invocation actual together with the origin of its reference arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JavaArgumentProvenance {
    Parameterized,
    Raw,
    ErasedOrUnknownArgs,
}

#[derive(Debug, Clone)]
pub(crate) struct JavaTypedActual {
    pub(crate) ty: TypeRef,
    pub(crate) arguments: JavaArgumentProvenance,
    pub(crate) workspace_types: Vec<brokk_bifrost_core::analyzer::model::CodeUnit>,
}
impl JavaTypedActual {
    pub(crate) fn from_type_ref(ty: TypeRef) -> Self {
        let arguments = JavaInvocationActual::from_type_ref(&ty).arguments;
        Self {
            ty,
            arguments,
            workspace_types: Vec::new(),
        }
    }
    pub(crate) fn view(&self) -> JavaInvocationActual<'_> {
        JavaInvocationActual {
            ty: &self.ty,
            arguments: self.arguments,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct JavaInvocationActual<'a> {
    pub(crate) ty: &'a TypeRef,
    pub(crate) arguments: JavaArgumentProvenance,
}

impl<'a> JavaInvocationActual<'a> {
    pub(crate) fn from_type_ref(ty: &'a TypeRef) -> Self {
        let arguments = match ty {
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. }
                if !arguments.is_empty() =>
            {
                JavaArgumentProvenance::Parameterized
            }
            _ => JavaArgumentProvenance::ErasedOrUnknownArgs,
        };
        Self { ty, arguments }
    }
}

pub(crate) trait JavaInvocationOracle {
    fn conversion(
        &self,
        actual: &JavaInvocationActual<'_>,
        formal: &TypeRef,
    ) -> JavaExternalConversion;
    fn same(&self, left: &TypeRef, right: &TypeRef) -> bool;
    /// Nominal reference subtyping, excluding unchecked conversions.
    fn reference_subtype(&self, left: &TypeRef, right: &TypeRef) -> Option<bool>;
    /// The caller must prove that this is an unbounded method variable.
    fn unbounded_method_variable(
        &self,
        _signature: &JavaExternalSignature<'_>,
        _name: &str,
    ) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum JavaExternalInvocationPhase {
    Strict,
    Loose,
    Variable,
}

pub(crate) struct JavaExternalSignature<'a> {
    pub(crate) parameters: &'a [TypeRef],
    pub(crate) variadic: bool,
    pub(crate) has_type_parameters: bool,
    pub(crate) unbounded_method_variables: &'a [String],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JavaExternalApplicability {
    Applicable,
    Inapplicable,
    Unknown,
}

impl JavaExternalSignature<'_> {
    #[cfg(test)]
    pub(crate) fn applicability(
        &self,
        actuals: &[JavaInvocationActual<'_>],
        phase: JavaExternalInvocationPhase,
        oracle: &impl JavaInvocationOracle,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> JavaExternalApplicability {
        self.applicability_with_shared(actuals, phase, oracle, cancelled, &[])
    }

    pub(crate) fn applicability_with_shared(
        &self,
        actuals: &[JavaInvocationActual<'_>],
        phase: JavaExternalInvocationPhase,
        oracle: &impl JavaInvocationOracle,
        cancelled: &mut dyn FnMut() -> bool,
        shared_ground: &[bool],
    ) -> JavaExternalApplicability {
        use JavaExternalApplicability::Applicable;

        use JavaExternalApplicability::Inapplicable;

        use JavaExternalApplicability::Unknown;
        let expanded = phase == JavaExternalInvocationPhase::Variable;
        let minimum = self.parameters.len().saturating_sub(1);
        if expanded {
            if !self.variadic || self.parameters.is_empty() || actuals.len() < minimum {
                return Inapplicable;
            }
        } else if self.parameters.len() != actuals.len() {
            return Inapplicable;
        }
        let tail = if expanded {
            match self.parameters.last() {
                Some(TypeRef::Array { element }) => Some(element.as_ref()),
                _ => return Unknown,
            }
        } else {
            None
        };
        let view = if expanded {
            JavaFormalView::expanded(self.parameters).expect("validated variable arity")
        } else {
            JavaFormalView::fixed(self.parameters)
        };
        let mut unknown = false;
        let mut occurrences = std::collections::HashMap::new();
        for (ordinal, actual) in actuals.iter().enumerate() {
            if cancelled() {
                return Unknown;
            }
            let formal = if expanded && ordinal >= minimum {
                tail.expect("expanded signature has an element type")
            } else {
                &self.parameters[ordinal]
            };
            let generic_unknown = || {
                JavaExternalConversion::Unknown(brokk_bifrost_semantic::analyzer::semantic::call_conversion::ConversionUnknown::GenericSubstitution)
            };
            let conversion = if array_with_parameterized_element(formal)
                || array_with_parameterized_element(actual.ty)
                || (is_parameterized(formal) && primitive(actual.ty).is_some())
            {
                generic_unknown()
            } else if is_parameterized(formal) && shared_ground.get(ordinal) == Some(&true) {
                if matches!(actual.ty, TypeRef::Named { name, .. } if name == "<null>")
                    || (actual.arguments == JavaArgumentProvenance::Parameterized
                        && actual.ty == formal)
                {
                    JavaExternalConversion::Strict
                } else {
                    oracle.conversion(actual, formal)
                }
            } else if let TypeRef::Named {
                name: owner,
                arguments,
                ..
            }
            | TypeRef::Declared {
                id: owner,
                arguments,
                ..
            } = formal
                && let [TypeRef::TypeParameter { name }] = arguments.as_slice()
                && self.has_type_parameters
            {
                if !oracle.unbounded_method_variable(self, name)
                    || !*occurrences
                        .entry(name.as_str())
                        .or_insert_with(|| variable_occurs_once(&view, actuals.len(), name))
                {
                    JavaExternalConversion::Unknown(brokk_bifrost_semantic::analyzer::semantic::call_conversion::ConversionUnknown::GenericSubstitution)
                } else {
                    match actual.ty {
                        TypeRef::Named { name, .. } if name == "<null>" => JavaExternalConversion::Strict,
                        TypeRef::Named { name, arguments, .. } | TypeRef::Declared { id: name, arguments, .. } if std::mem::discriminant(actual.ty) == std::mem::discriminant(formal) && name == owner && ((actual.arguments == JavaArgumentProvenance::Parameterized && arguments.len() == 1 && !matches!(&arguments[0], TypeRef::Unknown | TypeRef::Wildcard { .. })) || actual.arguments == JavaArgumentProvenance::Raw) => JavaExternalConversion::Strict,
                        _ => match oracle.reference_subtype(actual.ty, formal) {
                            Some(false) => JavaExternalConversion::Inapplicable,
                            _ => JavaExternalConversion::Unknown(brokk_bifrost_semantic::analyzer::semantic::call_conversion::ConversionUnknown::GenericSubstitution),
                        },
                    }
                }
            } else if is_parameterized(formal)
                || (self.has_type_parameters && contains_type_parameter(formal))
            {
                JavaExternalConversion::Unknown(brokk_bifrost_semantic::analyzer::semantic::call_conversion::ConversionUnknown::GenericSubstitution)
            } else {
                oracle.conversion(actual, formal)
            };
            match conversion {
                JavaExternalConversion::Strict => {}
                JavaExternalConversion::Loose if phase != JavaExternalInvocationPhase::Strict => {}
                JavaExternalConversion::Loose | JavaExternalConversion::Inapplicable => {
                    return Inapplicable;
                }
                JavaExternalConversion::Unknown(_) => unknown = true,
            }
        }
        if unknown { Unknown } else { Applicable }
    }

    pub(crate) fn exact_actuals(
        &self,
        actuals: &[TypeRef],
        oracle: &impl JavaInvocationOracle,
    ) -> bool {
        !self.variadic
            && !self.has_type_parameters
            && self.parameters.len() == actuals.len()
            && !self
                .parameters
                .iter()
                .any(|formal| is_parameterized(formal) || array_with_parameterized_element(formal))
            && self
                .parameters
                .iter()
                .zip(actuals)
                .all(|(formal, actual)| oracle.same(formal, actual))
    }
}

/// Why a complete Java invocation family did not yield one proven selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum JavaExternalInvocationFailure {
    UnsupportedReceiver,
    NoApplicable,
    Ambiguous,
    Unproven,
}

#[derive(Debug)]
pub(crate) struct JavaExternalInvocationAssessment {
    pub(crate) cause: JavaExternalInvocationFailure,
    pub(crate) applicability: Vec<JavaExternalApplicability>,
    pub(crate) maximal: Vec<usize>,
    pub(crate) phase: Option<JavaExternalInvocationPhase>,
}

pub(crate) fn select_java_external_invocation_with_cancel(
    actuals: &[TypeRef],
    candidates: &[JavaExternalSignature<'_>],
    oracle: &impl JavaInvocationOracle,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(usize, JavaExternalInvocationPhase), JavaExternalInvocationAssessment> {
    let actuals: Vec<_> = actuals
        .iter()
        .map(JavaInvocationActual::from_type_ref)
        .collect();
    select_java_invocation_with_cancel(&actuals, candidates, oracle, cancelled)
}

pub(crate) fn shared_ground_formals(
    candidates: &[JavaExternalSignature<'_>],
    phase: JavaExternalInvocationPhase,
    arity: usize,
) -> Vec<bool> {
    fn formal_at<'a>(
        candidate: &JavaExternalSignature<'a>,
        phase: JavaExternalInvocationPhase,
        ordinal: usize,
    ) -> Option<&'a TypeRef> {
        let view = if phase == JavaExternalInvocationPhase::Variable {
            JavaFormalView::expanded(candidate.parameters)?
        } else {
            JavaFormalView::fixed(candidate.parameters)
        };
        view.at(ordinal)
    }
    (0..arity)
        .map(|ordinal| {
            let Some(first) = candidates
                .first()
                .and_then(|candidate| formal_at(candidate, phase, ordinal))
            else {
                return false;
            };
            is_parameterized(first)
                && ground_type(first)
                && candidates
                    .iter()
                    .all(|candidate| formal_at(candidate, phase, ordinal) == Some(first))
        })
        .collect()
}

pub(crate) fn select_java_invocation_with_cancel(
    actuals: &[JavaInvocationActual<'_>],
    candidates: &[JavaExternalSignature<'_>],
    oracle: &impl JavaInvocationOracle,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(usize, JavaExternalInvocationPhase), JavaExternalInvocationAssessment> {
    use JavaExternalInvocationPhase::Loose;

    use JavaExternalInvocationPhase::Strict;

    use JavaExternalInvocationPhase::Variable;
    for phase in [Strict, Loose, Variable] {
        let shared_ground = shared_ground_formals(candidates, phase, actuals.len());
        let applicability = candidates
            .iter()
            .map(|candidate| {
                if cancelled() {
                    JavaExternalApplicability::Unknown
                } else {
                    candidate.applicability_with_shared(
                        actuals,
                        phase,
                        oracle,
                        cancelled,
                        &shared_ground,
                    )
                }
            })
            .collect::<Vec<_>>();
        let failure = |cause| JavaExternalInvocationAssessment {
            cause,
            applicability: applicability.clone(),
            maximal: Vec::new(),
            phase: None,
        };
        if cancelled() {
            return Err(failure(JavaExternalInvocationFailure::Unproven));
        }
        let mut applicable = Vec::new();
        let mut uncertain = false;
        for (index, verdict) in applicability.iter().enumerate() {
            match verdict {
                JavaExternalApplicability::Applicable => applicable.push(index),
                JavaExternalApplicability::Inapplicable => {}
                JavaExternalApplicability::Unknown => uncertain = true,
            }
        }
        // Unknown applicability in an earlier phase can change whether the
        // later phase is reached; it must not be silently discarded.
        if uncertain {
            return Err(failure(JavaExternalInvocationFailure::Unproven));
        }
        if applicable.is_empty() {
            continue;
        }
        let mut maximal = Vec::new();
        for &index in &applicable {
            if cancelled() {
                return Err(failure(JavaExternalInvocationFailure::Unproven));
            }
            let mut dominated = false;
            for &other in &applicable {
                if cancelled() {
                    return Err(failure(JavaExternalInvocationFailure::Unproven));
                }
                if index == other {
                    continue;
                }
                let mut at_least = |left: usize, right: usize| -> Option<bool> {
                    let left_view = if phase == Variable {
                        JavaFormalView::expanded(candidates[left].parameters)?
                    } else {
                        JavaFormalView::fixed(candidates[left].parameters)
                    };
                    let right_view = if phase == Variable {
                        JavaFormalView::expanded(candidates[right].parameters)?
                    } else {
                        JavaFormalView::fixed(candidates[right].parameters)
                    };
                    let arity = actuals.len()
                        + usize::from(
                            phase == Variable && right_view.prefix.len() == actuals.len(),
                        );
                    at_least_as_specific(
                        &left_view,
                        &right_view,
                        &candidates[right],
                        arity,
                        oracle,
                        cancelled,
                    )
                };
                if at_least(other, index)
                    .ok_or_else(|| failure(JavaExternalInvocationFailure::Unproven))?
                    && !at_least(index, other)
                        .ok_or_else(|| failure(JavaExternalInvocationFailure::Unproven))?
                {
                    dominated = true;
                    break;
                }
            }
            if !dominated {
                maximal.push(index);
            }
        }
        if cancelled() {
            return Err(failure(JavaExternalInvocationFailure::Unproven));
        }
        return match maximal.as_slice() {
            [selected] => Ok((*selected, phase)),
            _ => Err(JavaExternalInvocationAssessment {
                cause: JavaExternalInvocationFailure::Ambiguous,
                applicability,
                maximal,
                phase: Some(phase),
            }),
        };
    }
    Err(JavaExternalInvocationAssessment {
        cause: JavaExternalInvocationFailure::NoApplicable,
        applicability: vec![JavaExternalApplicability::Inapplicable; candidates.len()],
        maximal: Vec::new(),
        phase: None,
    })
}

// A variable formal is a finite prefix followed by the same element at every
// remaining position. Visit that repeated pair once, regardless of call arity.
pub(crate) struct JavaFormalView<'a> {
    pub(crate) prefix: &'a [TypeRef],
    tail: Option<&'a TypeRef>,
}
impl<'a> JavaFormalView<'a> {
    pub(crate) fn fixed(parameters: &'a [TypeRef]) -> Self {
        Self {
            prefix: parameters,
            tail: None,
        }
    }
    pub(crate) fn expanded(parameters: &'a [TypeRef]) -> Option<Self> {
        let (last, prefix) = parameters.split_last()?;
        let TypeRef::Array { element } = last else {
            return None;
        };
        Some(Self {
            prefix,
            tail: Some(element),
        })
    }
    fn at(&self, index: usize) -> Option<&'a TypeRef> {
        self.prefix.get(index).or(self.tail)
    }
}
pub(crate) fn visit_java_formal_pairs<'a>(
    left: &JavaFormalView<'a>,
    right: &JavaFormalView<'a>,
    arity: usize,
    mut visit: impl FnMut(&'a TypeRef, &'a TypeRef) -> Option<()>,
) -> Option<()> {
    let prefix = arity.min(left.prefix.len().max(right.prefix.len()));
    for i in 0..prefix {
        visit(left.at(i)?, right.at(i)?)?;
    }
    if prefix < arity {
        visit(left.at(prefix)?, right.at(prefix)?)?;
    }
    Some(())
}

pub(crate) fn is_parameterized(ty: &TypeRef) -> bool {
    matches!(ty, TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if !arguments.is_empty())
}

pub(crate) fn array_with_parameterized_element(ty: &TypeRef) -> bool {
    match ty {
        TypeRef::Array { element } => {
            is_parameterized(element) || array_with_parameterized_element(element)
        }
        _ => false,
    }
}

fn ground_type(ty: &TypeRef) -> bool {
    match ty {
        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
            arguments.iter().all(ground_type)
        }
        TypeRef::Array { element } => !array_with_parameterized_element(ty) && ground_type(element),
        _ => false,
    }
}

fn primitive(ty: &TypeRef) -> Option<brokk_bifrost_jvm::java::primitives::JavaPrimitive> {
    match ty {
        TypeRef::Named {
            name, arguments, ..
        } if arguments.is_empty() => brokk_bifrost_jvm::java::primitives::primitive_for_name(name),
        _ => None,
    }
}

fn at_least_as_specific(
    left: &JavaFormalView<'_>,
    right: &JavaFormalView<'_>,
    right_signature: &JavaExternalSignature<'_>,
    arity: usize,
    oracle: &impl JavaInvocationOracle,
    cancelled: &mut dyn FnMut() -> bool,
) -> Option<bool> {
    let mut unknown = false;
    let mut disproved = false;
    visit_java_formal_pairs(left, right, arity, |a, b| {
        if cancelled() {
            return None;
        }
        let verdict = subtype(a, b, right_signature, right, arity, oracle);
        match verdict {
            Some(true) => {}
            Some(false) => disproved = true,
            None => unknown = true,
        }
        Some(())
    })?;
    if disproved {
        Some(false)
    } else if unknown {
        None
    } else {
        Some(true)
    }
}

// The borrowed TypeRef does not record whether a nested zero-argument
// owner is raw. It cannot establish generic specificity.
pub(crate) fn has_unproven_nested_arguments(ty: &TypeRef) -> bool {
    let mut pending = match ty {
        TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
            arguments.iter().collect::<Vec<_>>()
        }
        _ => return false,
    };
    while let Some(current) = pending.pop() {
        match current {
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                if arguments.is_empty() {
                    return true;
                }
                pending.extend(arguments);
            }
            TypeRef::Array { element } => pending.push(element),
            _ => {}
        }
    }
    false
}

fn subtype(
    a: &TypeRef,
    b: &TypeRef,
    signature: &JavaExternalSignature<'_>,
    formals: &JavaFormalView<'_>,
    arity: usize,
    oracle: &impl JavaInvocationOracle,
) -> Option<bool> {
    if array_with_parameterized_element(a) || array_with_parameterized_element(b) {
        return None;
    }
    if is_parameterized(a) && a == b && ground_type(a) {
        return Some(true);
    }
    if matches!(a, TypeRef::Unknown) || matches!(b, TypeRef::Unknown) {
        return None;
    }
    if let (TypeRef::Array { element: a }, TypeRef::Array { element: b }) = (a, b) {
        return match (primitive(a), primitive(b)) {
            (Some(a), Some(b)) => Some(a == b),
            (Some(_), None) | (None, Some(_)) => Some(false),
            (None, None) => subtype(a, b, signature, formals, arity, oracle),
        };
    }
    if matches!(a, TypeRef::Array { .. })
        && matches!(b, TypeRef::Named { name, arguments, .. } if arguments.is_empty() && matches!(name.as_str(), "java.lang.Object" | "java.lang.Cloneable" | "java.io.Serializable"))
    {
        return Some(true);
    }
    if matches!(a, TypeRef::Named { .. } | TypeRef::Declared { .. })
        && matches!(b, TypeRef::Array { .. })
    {
        return Some(false);
    }
    if let (Some(a), Some(b)) = (primitive(a), primitive(b)) {
        return Some(brokk_bifrost_jvm::java::primitives::primitive_converts(
            a, b,
        ));
    }
    if primitive(a).is_some() || primitive(b).is_some() {
        return Some(false);
    }
    if let TypeRef::TypeParameter { name } = b {
        if oracle.unbounded_method_variable(signature, name)
            && variable_occurs_once(formals, arity, name)
        {
            return match a {
                TypeRef::Named { .. }
                | TypeRef::Declared { .. }
                | TypeRef::Array { .. }
                | TypeRef::TypeParameter { .. } => Some(true),
                _ => None,
            };
        }
        return None;
    }
    let object = matches!(b, TypeRef::Named { name, arguments, .. } if name == "java.lang.Object" && arguments.is_empty())
        || matches!(b, TypeRef::Declared { id, arguments, .. } if id == "java.lang.Object" && arguments.is_empty());
    if object
        && matches!(
            a,
            TypeRef::Named { .. }
                | TypeRef::Declared { .. }
                | TypeRef::Array { .. }
                | TypeRef::TypeParameter { .. }
        )
    {
        return Some(true);
    }
    if matches!(a, TypeRef::TypeParameter { .. }) {
        return match b {
            TypeRef::Named {
                name, arguments, ..
            } if name == "java.lang.Object" && arguments.is_empty() => Some(true),
            _ => None,
        };
    }
    let parameterized = |ty: &TypeRef| matches!(ty, TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } if !arguments.is_empty());
    if parameterized(a)
        && parameterized(b)
        && (has_unproven_nested_arguments(a) || has_unproven_nested_arguments(b))
    {
        return None;
    }
    // Infer a single unbounded method variable only from a witnessed
    // application of the same generic declaration. Erased arguments are not
    // a witness and must not become an unchecked specificity conversion.
    if let (
        TypeRef::Named {
            name: an,
            arguments: aa,
            ..
        },
        TypeRef::Named {
            name: bn,
            arguments: ba,
            ..
        },
    )
    | (
        TypeRef::Declared {
            id: an,
            arguments: aa,
            ..
        },
        TypeRef::Declared {
            id: bn,
            arguments: ba,
            ..
        },
    ) = (a, b)
        && aa.len() == 1
        && ba.len() == 1
        && let TypeRef::TypeParameter { name } = &ba[0]
        && oracle.unbounded_method_variable(signature, name)
        && variable_occurs_once(formals, arity, name)
    {
        if an == bn {
            return match &aa[0] {
                TypeRef::Wildcard { .. } | TypeRef::Unknown => None,
                TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. }
                    if arguments.is_empty() =>
                {
                    None
                }
                _ => Some(true),
            };
        }
        // A hierarchy witness by itself does not project type arguments.
        return match oracle.reference_subtype(a, b) {
            Some(false) => Some(false),
            _ => None,
        };
    }
    if oracle.same(a, b) {
        return Some(true);
    }
    oracle.reference_subtype(a, b)
}

fn contains_type_parameter(ty: &TypeRef) -> bool {
    let mut pending = vec![ty];
    while let Some(ty) = pending.pop() {
        match ty {
            TypeRef::TypeParameter { .. } => return true,
            TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                pending.extend(arguments)
            }
            TypeRef::Array { element } => pending.push(element),
            _ => return true,
        }
    }
    false
}

#[cfg(test)]
thread_local! {
    static OCCURRENCE_FORMAL_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn variable_occurs_once(formals: &JavaFormalView<'_>, arity: usize, name: &str) -> bool {
    let mut count = 0;
    for index in 0..arity {
        #[cfg(test)]
        OCCURRENCE_FORMAL_VISITS.with(|visits| visits.set(visits.get() + 1));
        let Some(formal) = formals.at(index) else {
            return false;
        };
        let mut pending = vec![formal];
        while let Some(ty) = pending.pop() {
            match ty {
                TypeRef::TypeParameter { name: n } if n == name => {
                    count += 1;
                    if count == 2 {
                        return false;
                    }
                }
                TypeRef::Named { arguments, .. } | TypeRef::Declared { arguments, .. } => {
                    pending.extend(arguments)
                }
                TypeRef::Array { element } => pending.push(element),
                TypeRef::TypeParameter { .. } => {}
                _ => return false,
            }
        }
    }
    count == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Types;
    impl JavaInvocationOracle for Types {
        fn conversion(&self, _: &JavaInvocationActual<'_>, _: &TypeRef) -> JavaExternalConversion {
            JavaExternalConversion::Strict
        }
        fn same(&self, a: &TypeRef, b: &TypeRef) -> bool {
            a == b
        }
        fn unbounded_method_variable(&self, s: &JavaExternalSignature<'_>, name: &str) -> bool {
            s.has_type_parameters && name == "T"
        }
        fn reference_subtype(&self, a: &TypeRef, b: &TypeRef) -> Option<bool> {
            let (TypeRef::Named { name: a, .. }, TypeRef::Named { name: b, .. }) = (a, b) else {
                return None;
            };
            if a == "Unknown" || b == "Unknown" {
                return None;
            }
            Some(
                a == b
                    || b == "java.lang.Object"
                    || (a == "Class" && b == "Type")
                    || (a == "Integer" && b == "Number"),
            )
        }
    }
    fn named(n: &str) -> TypeRef {
        TypeRef::named(n)
    }
    fn generic(n: &str, arg: TypeRef) -> TypeRef {
        TypeRef::Named {
            name: n.into(),
            arguments: vec![arg],
            nullable: false,
        }
    }
    fn run(
        actuals: &[TypeRef],
        formals: &[(&[TypeRef], bool, bool)],
    ) -> Result<(usize, JavaExternalInvocationPhase), JavaExternalInvocationFailure> {
        let candidates = formals
            .iter()
            .map(|(parameters, variadic, generic)| JavaExternalSignature {
                parameters,
                variadic: *variadic,
                has_type_parameters: *generic,
                unbounded_method_variables: &[],
            })
            .collect::<Vec<_>>();
        select_java_external_invocation_with_cancel(actuals, &candidates, &Types, &mut || false)
            .map_err(|e| e.cause)
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19806: generic varargs repeatedly scanned expanded formals"
    )]
    fn variable_occurrences_in_expanded_formals() {
        let variable = TypeRef::TypeParameter { name: "T".into() };
        let parameters = [TypeRef::Array {
            element: Box::new(generic("Class", variable)),
        }];
        let view = JavaFormalView::expanded(&parameters).unwrap();
        assert!(!variable_occurs_once(&view, 0, "T"));
        assert!(variable_occurs_once(&view, 1, "T"));
        assert!(!variable_occurs_once(&view, 2, "T"));
        OCCURRENCE_FORMAL_VISITS.with(|visits| visits.set(0));
        assert!(!variable_occurs_once(&view, 100_000, "T"));
        assert_eq!(OCCURRENCE_FORMAL_VISITS.with(|visits| visits.get()), 2);

        let actual = generic("Class", named("String"));
        let signature = JavaExternalSignature {
            parameters: &parameters,
            variadic: true,
            has_type_parameters: true,
            unbounded_method_variables: &[],
        };
        let actuals = vec![
            JavaInvocationActual {
                ty: &actual,
                arguments: JavaArgumentProvenance::Parameterized,
            };
            2
        ];
        assert_eq!(
            signature.applicability(
                &actuals[..1],
                JavaExternalInvocationPhase::Variable,
                &Types,
                &mut || false
            ),
            JavaExternalApplicability::Applicable
        );
        assert_eq!(
            signature.applicability(
                &actuals,
                JavaExternalInvocationPhase::Variable,
                &Types,
                &mut || false
            ),
            JavaExternalApplicability::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#19806: reuse occurrence count across varargs actuals")]
    fn variable_occurrence_scan_is_shared_across_actuals() {
        let mut parameters = vec![named("int"); 128];
        parameters.push(TypeRef::Array {
            element: Box::new(generic(
                "Class",
                TypeRef::TypeParameter { name: "T".into() },
            )),
        });
        let signature = JavaExternalSignature {
            parameters: &parameters,
            variadic: true,
            has_type_parameters: true,
            unbounded_method_variables: &[],
        };
        let primitive = named("int");
        let class = generic("Class", named("String"));
        let mut actuals = vec![
            JavaInvocationActual {
                ty: &primitive,
                arguments: JavaArgumentProvenance::Raw
            };
            128
        ];
        actuals.extend(vec![
            JavaInvocationActual {
                ty: &class,
                arguments: JavaArgumentProvenance::Parameterized
            };
            100
        ]);
        OCCURRENCE_FORMAL_VISITS.with(|visits| visits.set(0));
        assert_eq!(
            signature.applicability(
                &actuals,
                JavaExternalInvocationPhase::Variable,
                &Types,
                &mut || false
            ),
            JavaExternalApplicability::Unknown
        );
        assert_eq!(OCCURRENCE_FORMAL_VISITS.with(|visits| visits.get()), 130);
    }

    #[test]
    fn parameterized_array_and_boxing_stay_unproven() {
        let string = named("java.lang.String");
        let element = generic("java.util.List", string.clone());
        let array = TypeRef::Array {
            element: Box::new(element),
        };
        let array_formal = [array.clone()];
        let object_formal = [named("java.lang.Object")];
        assert_eq!(
            run(
                &[array],
                &[
                    (&array_formal, false, false),
                    (&object_formal, false, false)
                ]
            ),
            Err(JavaExternalInvocationFailure::Unproven)
        );
        let boxed = [
            generic("java.lang.Comparable", string.clone()),
            string.clone(),
        ];
        let broad = [named("java.lang.Object"), string.clone()];
        assert_eq!(
            run(
                &[named("int"), string],
                &[(&boxed, false, false), (&broad, false, false)]
            ),
            Err(JavaExternalInvocationFailure::Unproven)
        );
    }

    #[test]
    fn identical_ground_generic_formal_does_not_discriminate() {
        let class = generic("java.lang.Class", named("java.lang.String"));
        let narrow = [class.clone(), named("int")];
        let broad = [class.clone(), named("long")];
        assert_eq!(
            run(
                &[class, named("int")],
                &[(&narrow, false, false), (&broad, false, false)]
            ),
            Ok((0, JavaExternalInvocationPhase::Strict))
        );
    }

    #[test]
    fn array_is_more_specific_than_serializable() {
        let array = [TypeRef::Array {
            element: Box::new(named("java.lang.String")),
        }];
        let serializable = [named("java.io.Serializable")];
        assert_eq!(
            run(
                &[named("<null>")],
                &[(&array, false, false), (&serializable, false, false)]
            ),
            Ok((0, JavaExternalInvocationPhase::Strict))
        );
    }

    #[test]
    fn generic_method_with_ground_formal_uses_conversion() {
        struct Ground;
        impl JavaInvocationOracle for Ground {
            fn conversion(
                &self,
                actual: &JavaInvocationActual<'_>,
                formal: &TypeRef,
            ) -> JavaExternalConversion {
                if actual.ty == formal {
                    JavaExternalConversion::Strict
                } else {
                    JavaExternalConversion::Inapplicable
                }
            }
            fn same(&self, a: &TypeRef, b: &TypeRef) -> bool {
                a == b
            }
            fn reference_subtype(&self, _: &TypeRef, _: &TypeRef) -> Option<bool> {
                None
            }
        }
        let formal = [named("int")];
        let signature = JavaExternalSignature {
            parameters: &formal,
            variadic: false,
            has_type_parameters: true,
            unbounded_method_variables: &[],
        };
        for (actual, expected) in [
            (named("int"), JavaExternalApplicability::Applicable),
            (named("boolean"), JavaExternalApplicability::Inapplicable),
        ] {
            assert_eq!(
                signature.applicability(
                    &[JavaInvocationActual {
                        ty: &actual,
                        arguments: JavaArgumentProvenance::Parameterized
                    }],
                    JavaExternalInvocationPhase::Strict,
                    &Ground,
                    &mut || false
                ),
                expected
            );
        }
    }

    #[test]
    fn subtype_specificity() {
        let var = TypeRef::TypeParameter { name: "T".into() };
        let class = [generic("Class", var.clone())];
        let ty = [named("Type")];
        assert_eq!(
            run(
                &[generic("Class", named("Foo"))],
                &[(&class, false, true), (&ty, false, false)]
            ),
            Ok((0, JavaExternalInvocationPhase::Strict))
        );
        let left = [named("java.lang.Object"), named("Integer")];
        let right = [var, named("Number")];
        let generic = JavaExternalSignature {
            parameters: &right,
            variadic: false,
            has_type_parameters: true,
            unbounded_method_variables: &[],
        };
        let ordinary = JavaExternalSignature {
            parameters: &left,
            variadic: false,
            has_type_parameters: false,
            unbounded_method_variables: &[],
        };
        let left_view = JavaFormalView::fixed(&left);
        let right_view = JavaFormalView::fixed(&right);
        assert_eq!(
            at_least_as_specific(&left_view, &right_view, &generic, 2, &Types, &mut || false),
            Some(true)
        );
        assert_eq!(
            at_least_as_specific(&right_view, &left_view, &ordinary, 2, &Types, &mut || false),
            Some(false)
        );
        let left = [named("java.lang.Object"), named("String")];
        let right = [named("String"), named("java.lang.Object")];
        assert_eq!(
            run(
                &[named("String"), named("String")],
                &[(&left, false, false), (&right, false, false)]
            ),
            Err(JavaExternalInvocationFailure::Ambiguous)
        );
        let unknown = [named("Unknown")];
        assert_eq!(
            run(
                &[named("String")],
                &[(&unknown, false, false), (&ty, false, false)]
            ),
            Err(JavaExternalInvocationFailure::Unproven)
        );
    }
    #[test]
    fn variable_arity_specificity_uses_right_hand_extra_slot() {
        struct Varargs;
        impl JavaInvocationOracle for Varargs {
            fn conversion(
                &self,
                actual: &JavaInvocationActual<'_>,
                formal: &TypeRef,
            ) -> JavaExternalConversion {
                if actual.ty == formal {
                    JavaExternalConversion::Strict
                } else {
                    JavaExternalConversion::Inapplicable
                }
            }
            fn same(&self, a: &TypeRef, b: &TypeRef) -> bool {
                a == b
            }
            fn reference_subtype(&self, a: &TypeRef, b: &TypeRef) -> Option<bool> {
                Some(a == b)
            }
        }
        let string = named("String");
        let left = [TypeRef::Array {
            element: Box::new(string.clone()),
        }];
        let right = [
            string.clone(),
            TypeRef::Array {
                element: Box::new(named("Integer")),
            },
        ];
        let candidates = [
            JavaExternalSignature {
                parameters: &left,
                variadic: true,
                has_type_parameters: false,
                unbounded_method_variables: &[],
            },
            JavaExternalSignature {
                parameters: &right,
                variadic: true,
                has_type_parameters: false,
                unbounded_method_variables: &[],
            },
        ];
        let result = select_java_external_invocation_with_cancel(
            &[string],
            &candidates,
            &Varargs,
            &mut || false,
        );
        assert!(matches!(
            result,
            Ok((1, JavaExternalInvocationPhase::Variable))
        ));
    }

    #[test]
    fn variable_arity_compares_element_when_no_actual_is_present() {
        let broad = [TypeRef::Array {
            element: Box::new(named("java.lang.Object")),
        }];
        let narrow = [TypeRef::Array {
            element: Box::new(named("String")),
        }];
        assert_eq!(
            run(&[], &[(&broad, true, false), (&narrow, true, false)]),
            Ok((1, JavaExternalInvocationPhase::Variable))
        );
    }
    #[test]
    fn unary_generic_requires_proven_arguments_or_raw_use() {
        let formal = [generic(
            "Class",
            TypeRef::TypeParameter { name: "T".into() },
        )];
        let signature = JavaExternalSignature {
            parameters: &formal,
            variadic: false,
            has_type_parameters: true,
            unbounded_method_variables: &[],
        };
        let concrete = generic("Class", named("Foo"));
        let erased = named("Class");
        let null = named("<null>");
        for (ty, arguments, expected) in [
            (
                &concrete,
                JavaArgumentProvenance::Parameterized,
                JavaExternalApplicability::Applicable,
            ),
            (
                &erased,
                JavaArgumentProvenance::Raw,
                JavaExternalApplicability::Applicable,
            ),
            (
                &null,
                JavaArgumentProvenance::ErasedOrUnknownArgs,
                JavaExternalApplicability::Applicable,
            ),
            (
                &erased,
                JavaArgumentProvenance::ErasedOrUnknownArgs,
                JavaExternalApplicability::Unknown,
            ),
        ] {
            assert_eq!(
                signature.applicability(
                    &[JavaInvocationActual { ty, arguments }],
                    JavaExternalInvocationPhase::Strict,
                    &Types,
                    &mut || false
                ),
                expected
            );
        }
        let repeated = [formal[0].clone(), formal[0].clone()];
        let repeated_signature = JavaExternalSignature {
            parameters: &repeated,
            ..signature
        };
        let actual = JavaInvocationActual {
            ty: &concrete,
            arguments: JavaArgumentProvenance::Parameterized,
        };
        assert_eq!(
            repeated_signature.applicability(
                &[actual, actual],
                JavaExternalInvocationPhase::Strict,
                &Types,
                &mut || false
            ),
            JavaExternalApplicability::Unknown
        );
    }
    #[test]
    fn erased_nested_reference_cannot_prove_specificity() {
        let left = [generic("Class", named("Generic"))];
        let right = [generic(
            "Class",
            TypeRef::TypeParameter { name: "T".into() },
        )];
        let signature = JavaExternalSignature {
            parameters: &right,
            variadic: false,
            has_type_parameters: true,
            unbounded_method_variables: &[],
        };
        assert_eq!(
            at_least_as_specific(
                &JavaFormalView::fixed(&left),
                &JavaFormalView::fixed(&right),
                &signature,
                1,
                &Types,
                &mut || false
            ),
            None
        );
    }

    #[test]
    fn generic_class_overload_needs_class_to_type_witness() {
        struct NoJdk;
        impl JavaInvocationOracle for NoJdk {
            fn conversion(
                &self,
                actual: &JavaInvocationActual<'_>,
                formal: &TypeRef,
            ) -> JavaExternalConversion {
                if matches!(formal, TypeRef::Named { name, .. } if name == "Type") {
                    JavaExternalConversion::Unknown(brokk_bifrost_semantic::analyzer::semantic::call_conversion::ConversionUnknown::IncompleteHierarchy)
                } else {
                    Types.conversion(actual, formal)
                }
            }
            fn same(&self, a: &TypeRef, b: &TypeRef) -> bool {
                Types.same(a, b)
            }
            fn reference_subtype(&self, _: &TypeRef, _: &TypeRef) -> Option<bool> {
                None
            }
            fn unbounded_method_variable(&self, s: &JavaExternalSignature<'_>, name: &str) -> bool {
                Types.unbounded_method_variable(s, name)
            }
        }
        let actuals = [named("String"), generic("Class", named("Foo"))];
        let generic_formals = [
            named("String"),
            generic("Class", TypeRef::TypeParameter { name: "T".into() }),
        ];
        let type_formals = [named("String"), named("Type")];
        let signatures = [
            JavaExternalSignature {
                parameters: &generic_formals,
                variadic: false,
                has_type_parameters: true,
                unbounded_method_variables: &[],
            },
            JavaExternalSignature {
                parameters: &type_formals,
                variadic: false,
                has_type_parameters: false,
                unbounded_method_variables: &[],
            },
        ];
        assert!(matches!(
            select_java_external_invocation_with_cancel(&actuals, &signatures, &Types, &mut || {
                false
            }),
            Ok((0, JavaExternalInvocationPhase::Strict))
        ));
        assert!(matches!(
            select_java_external_invocation_with_cancel(&actuals, &signatures, &NoJdk, &mut || {
                false
            }),
            Err(JavaExternalInvocationAssessment {
                cause: JavaExternalInvocationFailure::Unproven,
                ..
            })
        ));
    }
}
