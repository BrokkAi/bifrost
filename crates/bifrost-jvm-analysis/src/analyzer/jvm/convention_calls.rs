//! Conservative request-time classification of implicit JVM calls.
use brokk_bifrost_analysis::analyzer::{CodeUnit, IAnalyzer};
use brokk_bifrost_core::analyzer::common::language_for_file;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing;
use std::cell::OnceCell;

use super::dead_code_vetoes::{DeclFacts, FileCache, convention_annotation, decl_facts_of};

pub(crate) enum ConventionCall {
    Possible(&'static str),
    Unknown(&'static str),
    NotApplicable,
}

/// Languages in the selected project's loaded listing, or in the generation's
/// pinned listing when the project carries no listing cache. An unavailable or
/// incomplete inventory cannot establish absence of a caller language.
#[derive(Default)]
pub(crate) struct CallerLanguages(OnceCell<LanguagePresence>);

struct LanguagePresence {
    java: bool,
    kotlin: bool,
    scala: bool,
    groovy: bool,
}

impl LanguagePresence {
    fn from_analyzer(analyzer: &dyn IAnalyzer) -> Self {
        let project = analyzer.project();
        match project.cached_listing_if_available() {
            Ok(Some(listing)) => {
                if !project.configuration_listing_omissions_complete()
                    || !listing.omissions().is_empty()
                {
                    return Self::unknown();
                }
                return Self::from_listing(&listing);
            }
            Ok(None) => {}
            Err(_) => return Self::unknown(),
        }
        // Manual and ephemeral workspaces install no project listing cache.
        // The analyzer's pinned generation listing is the inventory its answer
        // is computed against, so it can establish caller-language absence.
        let membership = analyzer.generation_membership();
        let Ok(listing) = membership.listing() else {
            return Self::unknown();
        };
        if !membership.configuration_omissions_complete() || !listing.omissions().is_empty() {
            return Self::unknown();
        }
        Self::from_listing(listing)
    }

    fn unknown() -> Self {
        Self {
            java: true,
            kotlin: true,
            scala: true,
            groovy: true,
        }
    }

    fn from_listing(listing: &SharedWorkspaceFileListing) -> Self {
        let mut present = Self {
            java: false,
            kotlin: false,
            scala: false,
            groovy: false,
        };
        for file in listing.files().iter() {
            match language_for_file(file) {
                Language::Java => present.java = true,
                Language::Kotlin => present.kotlin = true,
                Language::Scala => present.scala = true,
                _ => {}
            }
            if file.rel_path().extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("groovy") || ext.eq_ignore_ascii_case("gradle")
            }) {
                present.groovy = true;
            }
        }
        present
    }
}

impl CallerLanguages {
    fn permits(&self, analyzer: &dyn IAnalyzer, callers: Callers) -> bool {
        let present = self
            .0
            .get_or_init(|| LanguagePresence::from_analyzer(analyzer));
        (callers.java && present.java)
            || (callers.kotlin && present.kotlin)
            || (callers.scala && present.scala)
            || (callers.groovy && present.groovy)
    }
}

#[derive(Clone, Copy)]
struct Callers {
    java: bool,
    kotlin: bool,
    scala: bool,
    groovy: bool,
}
const JAVA: Callers = Callers {
    java: true,
    kotlin: false,
    scala: false,
    groovy: false,
};
const JAVA_OR_GROOVY: Callers = Callers {
    java: true,
    kotlin: false,
    scala: false,
    groovy: true,
};
const KOTLIN: Callers = Callers {
    java: false,
    kotlin: true,
    scala: false,
    groovy: false,
};
const SCALA: Callers = Callers {
    java: false,
    kotlin: false,
    scala: true,
    groovy: false,
};
const GROOVY: Callers = Callers {
    java: false,
    kotlin: false,
    scala: false,
    groovy: true,
};
const FOREIGN_KOTLIN: Callers = Callers {
    java: true,
    kotlin: false,
    scala: true,
    groovy: true,
};
const FOREIGN_SCALA: Callers = Callers {
    java: true,
    kotlin: true,
    scala: false,
    groovy: true,
};

/// Members a language convention may call without a spelled reference; shared
/// by dead-code vetoes and usage completeness (#20443).
/// Defaults, varargs and curried or inherited lists preclude a total-arity
/// exclusion until shared applicability reaches this hook.
pub(crate) fn scala_convention_callable(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
) -> Option<&'static str> {
    if language_for_file(candidate.source()) != Language::Scala {
        return None;
    }
    let facts = decl_facts_of(analyzer, cache, Language::Scala, candidate);
    if facts.convention_reason.is_some() {
        return facts.convention_reason;
    }
    if !(candidate.is_function() || candidate.is_field()) {
        return None;
    }
    let name =
        brokk_bifrost_jvm::scala::resolution::scala_identifier_spelling(candidate.terminal_name());
    scala_name(name).then_some("Scala method may be reached by a language convention")
}

fn scala_name(name: &str) -> bool {
    let product_selector = name.strip_prefix('_').is_some_and(|digits| {
        digits
            .as_bytes()
            .first()
            .is_some_and(|digit| matches!(digit, b'1'..=b'9'))
            && digits.bytes().all(|digit| digit.is_ascii_digit())
    });
    product_selector
        || matches!(
            name,
            "apply"
                | "unapply"
                | "unapplySeq"
                | "update"
                | "isEmpty"
                | "get"
                | "foreach"
                | "map"
                | "flatMap"
                | "withFilter"
                | "filter"
                | "derived"
                | "lengthCompare"
                | "length"
                | "drop"
                | "toSeq"
                | "unary_+"
                | "unary_-"
                | "unary_!"
                | "unary_~"
                | "selectDynamic"
                | "applyDynamic"
                | "applyDynamicNamed"
                | "updateDynamic"
        )
}

/// Members a language convention may call without a spelled reference; shared
/// by dead-code vetoes and usage completeness (#20443).
pub(crate) fn java_record_component(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
) -> Option<&'static str> {
    if language_for_file(candidate.source()) != Language::Java || !candidate.is_field() {
        return None;
    }
    decl_facts_of(analyzer, cache, Language::Java, candidate)
        .convention_reason
        .filter(|reason| {
            *reason == "Java record component field is used by generated record members"
        })
}

// Preserve the pre-existing bulk dead-code veto scope. Usage-only families do
// not become bulk vetoes merely because they are classified below.
pub(super) fn dead_code_reason(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    facts: &DeclFacts,
) -> Option<&'static str> {
    match language_for_file(candidate.source()) {
        Language::Scala => scala_convention_callable(analyzer, cache, candidate),
        Language::Java => {
            java_record_component(analyzer, cache, candidate).or(facts.convention_reason)
        }
        _ => facts.convention_reason,
    }
}

fn operator_name(name: &str) -> bool {
    matches!(
        name,
        "plus"
            | "minus"
            | "times"
            | "div"
            | "rem"
            | "get"
            | "set"
            | "contains"
            | "invoke"
            | "compareTo"
            | "iterator"
            | "next"
            | "hasNext"
            | "getValue"
            | "setValue"
            | "provideDelegate"
            | "inc"
            | "dec"
            | "unaryPlus"
            | "unaryMinus"
            | "not"
            | "plusAssign"
            | "minusAssign"
            | "timesAssign"
            | "divAssign"
            | "remAssign"
            | "rangeTo"
            | "rangeUntil"
    ) || name
        .strip_prefix("component")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

// Missing arity cannot exclude a convention. Java declarations have no
// default arguments; CallableArity accounts for variable arguments.
fn accepts(analyzer: &dyn IAnalyzer, candidate: &CodeUnit, n: usize) -> bool {
    let entries = analyzer.signature_metadata(candidate);
    entries.is_empty()
        || entries
            .iter()
            .any(|entry| entry.callable_arity().is_none_or(|arity| arity.accepts(n)))
}

fn accepts_at_least(analyzer: &dyn IAnalyzer, candidate: &CodeUnit, n: usize) -> bool {
    let entries = analyzer.signature_metadata(candidate);
    entries.is_empty()
        || entries.iter().any(|entry| {
            entry
                .callable_arity()
                .is_none_or(|arity| arity.accepts_at_least(n))
        })
}

fn java_operator(analyzer: &dyn IAnalyzer, candidate: &CodeUnit, name: &str) -> bool {
    match name {
        "invoke" => true,
        "get" => accepts_at_least(analyzer, candidate, 1),
        "set" => accepts_at_least(analyzer, candidate, 2),
        "plus" | "minus" | "times" | "div" | "rem" | "contains" | "compareTo" | "rangeTo"
        | "rangeUntil" | "plusAssign" | "minusAssign" | "timesAssign" | "divAssign"
        | "remAssign" => accepts(analyzer, candidate, 1),
        "getValue" | "provideDelegate" => accepts(analyzer, candidate, 2),
        "setValue" => accepts(analyzer, candidate, 3),
        _ if operator_name(name) => accepts(analyzer, candidate, 0),
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum DeclarationLanguage {
    Java,
    Kotlin,
    Scala,
}

#[derive(Clone, Copy)]
enum Admission {
    Applicable,
    Impossible,
    Unknown,
}

impl Admission {
    fn when(value: bool) -> Self {
        if value {
            Self::Applicable
        } else {
            Self::Impossible
        }
    }
    fn annotation(value: Option<bool>) -> Self {
        match value {
            Some(true) => Self::Applicable,
            Some(false) => Self::Impossible,
            None => Self::Unknown,
        }
    }
}

// The ordered table is also diagnostic priority. Every syntax chooses its own
// caller inventory and an exhaustive admission for each declaring language.
macro_rules! define_conventions {
    ($($variant:ident),* $(,)?) => {
        #[derive(Clone, Copy)]
        enum Convention { $($variant),* }
        const CONVENTION_COUNT: usize = [$(stringify!($variant)),*].len();
        const CONVENTIONS: [Convention; CONVENTION_COUNT] = [$(Convention::$variant),*];
    };
}

define_conventions!(
    ScalaDesugaring,
    ScalaExtractor,
    KotlinDelegation,
    KotlinDestructuring,
    JavaRecord,
    ScalaExtension,
    ScalaCaseComponent,
    JavaString,
    KotlinObject,
    ScalaObject,
    JavaSuper,
    ScalaCreator,
    JavaResource,
    JavaFor,
    JavaAnnotation,
    KotlinData,
    KotlinJvmName,
    ScalaBean,
    ScalaTargetName,
    ScalaAssignment,
    ScalaEncoded,
    KotlinBean,
    GroovyBean,
    KotlinOperator,
    GroovyOperator,
    KotlinProperty,
);

fn delegation(name: &str) -> bool {
    matches!(name, "getValue" | "setValue" | "provideDelegate")
}
fn component(name: &str) -> bool {
    name.strip_prefix("component")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}
fn extractor(name: &str) -> bool {
    matches!(
        name,
        "unapply"
            | "unapplySeq"
            | "isEmpty"
            | "get"
            | "lengthCompare"
            | "length"
            | "drop"
            | "toSeq"
    )
}

/// The argument count the Scala compiler supplies when a convention selects
/// one of the extractor-protocol names. A get-match selects the parameterless
/// `get` and `isEmpty` from an unapply result, sequence extraction selects
/// `lengthCompare(Int)` or `length`, `drop(Int)` and `toSeq`, and
/// `unapply`/`unapplySeq` receive the scrutinee. A member that cannot accept
/// that count cannot be reached by the convention.
fn extractor_call_arity(name: &str) -> Option<usize> {
    match name {
        "unapply" | "unapplySeq" | "lengthCompare" | "drop" => Some(1),
        "isEmpty" | "get" | "length" | "toSeq" => Some(0),
        _ => None,
    }
}

fn symbolic(name: &str, facts: &DeclFacts) -> bool {
    facts.scala_symbolic
        || (!name.is_empty()
            && name.chars().all(|c| {
                matches!(
                    c,
                    '~' | '='
                        | '<'
                        | '>'
                        | '!'
                        | '#'
                        | '%'
                        | '^'
                        | '&'
                        | '|'
                        | '*'
                        | '/'
                        | '+'
                        | '-'
                        | ':'
                        | '\\'
                        | '?'
                        | '@'
                ) || (!c.is_ascii() && !c.is_alphanumeric() && !c.is_whitespace())
            }))
}

fn java_public_slot(analyzer: &dyn IAnalyzer, candidate: &CodeUnit) -> Admission {
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    let metadata = analyzer.signature_metadata(candidate);
    if metadata.iter().any(|entry| {
        entry.callable_modifiers_recorded()
            && entry.callable_declared_visibility() == Some(DeclaredVisibility::Public)
    }) {
        return Admission::Applicable;
    }
    if !metadata.is_empty()
        && metadata.iter().all(|entry| {
            entry.callable_modifiers_recorded()
                && matches!(
                    entry.callable_declared_visibility(),
                    Some(
                        DeclaredVisibility::Private
                            | DeclaredVisibility::Protected
                            | DeclaredVisibility::PackagePrivate
                    )
                )
        })
    {
        return Admission::Impossible;
    }
    Admission::Unknown
}

fn slot(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    language: DeclarationLanguage,
    facts: &DeclFacts,
    name: &str,
) -> Admission {
    if !candidate.is_function() || facts.has_private || facts.has_static {
        return Admission::Impossible;
    }
    match language {
        DeclarationLanguage::Kotlin if !facts.kotlin_member || facts.kotlin_extension => {
            return Admission::Impossible;
        }
        DeclarationLanguage::Scala if facts.scala_extension_owner => return Admission::Impossible,
        DeclarationLanguage::Java | DeclarationLanguage::Kotlin | DeclarationLanguage::Scala => {}
    }
    if matches!(language, DeclarationLanguage::Kotlin)
        && convention_annotation(
            analyzer,
            cache,
            candidate,
            Language::Kotlin,
            facts,
            &["kotlin.jvm.JvmOverloads"],
        ) != Some(false)
    {
        return Admission::Unknown;
    }
    match facts.jvm_parameter_count {
        Some(0) => {}
        Some(_) => return Admission::Impossible,
        None => return Admission::Unknown,
    }
    if matches!(language, DeclarationLanguage::Java) {
        match java_public_slot(analyzer, candidate) {
            Admission::Applicable => {}
            Admission::Impossible => return Admission::Impossible,
            Admission::Unknown => return Admission::Unknown,
        }
    }
    if matches!(language, DeclarationLanguage::Kotlin) && facts.has_internal {
        return Admission::Unknown;
    }
    let renamed = match language {
        DeclarationLanguage::Java => Some(false),
        DeclarationLanguage::Kotlin => convention_annotation(
            analyzer,
            cache,
            candidate,
            Language::Kotlin,
            facts,
            &["kotlin.jvm.JvmName"],
        ),
        DeclarationLanguage::Scala => convention_annotation(
            analyzer,
            cache,
            candidate,
            Language::Scala,
            facts,
            &["scala.annotation.targetName"],
        ),
    };
    if renamed != Some(false) {
        return Admission::Unknown;
    }
    // An unannotated source result may have an inferred descriptor or bridge.
    // Only reject a written, primitive-incompatible result; references may
    // implement a generic slot through a compiler bridge.
    match (language, name, facts.jvm_return_type.as_deref()) {
        (DeclarationLanguage::Java, "close", Some("void"))
        | (DeclarationLanguage::Kotlin, "close", Some("kotlin.Unit"))
        | (DeclarationLanguage::Scala, "close", Some("scala.Unit"))
        | (DeclarationLanguage::Java, "hasNext", Some("boolean"))
        | (DeclarationLanguage::Kotlin, "hasNext", Some("kotlin.Boolean"))
        | (DeclarationLanguage::Scala, "hasNext", Some("scala.Boolean")) => Admission::Applicable,
        (DeclarationLanguage::Java, "close" | "hasNext", Some(_)) => Admission::Impossible,
        (_, "close" | "hasNext", _) => Admission::Unknown,
        (
            DeclarationLanguage::Java,
            "iterator" | "next",
            Some(
                "void" | "boolean" | "int" | "long" | "short" | "byte" | "char" | "float"
                | "double",
            ),
        ) => Admission::Impossible,
        (_, "iterator" | "next", None) => Admission::Unknown,
        (
            DeclarationLanguage::Kotlin | DeclarationLanguage::Scala,
            "iterator" | "next",
            Some("Int" | "Long" | "Boolean" | "Unit"),
        ) => Admission::Unknown,
        (_, "iterator" | "next", Some(_)) => Admission::Unknown,
        _ => Admission::Impossible,
    }
}

// Object syntax dispatches to the fixed JVM methods, not to overloads that
// happen to accept zero source arguments through varargs or defaults.
fn object_slot(
    analyzer: &dyn IAnalyzer,
    candidate: &CodeUnit,
    language: DeclarationLanguage,
    facts: &DeclFacts,
    name: &str,
) -> Admission {
    if !candidate.is_function() || facts.has_private || facts.has_static {
        return Admission::Impossible;
    }
    if matches!(language, DeclarationLanguage::Kotlin)
        && (!facts.kotlin_member || facts.kotlin_extension)
    {
        return Admission::Impossible;
    }
    let expected = match name {
        "toString" | "hashCode" => 0,
        "equals" => 1,
        _ => return Admission::Impossible,
    };
    match facts.jvm_parameter_count {
        Some(count) if count != expected => Admission::Impossible,
        Some(_)
            if matches!(language, DeclarationLanguage::Java)
                && matches!(java_public_slot(analyzer, candidate), Admission::Impossible) =>
        {
            Admission::Impossible
        }
        Some(_) | None => Admission::Unknown,
    }
}

impl Convention {
    fn callers(self) -> Callers {
        match self {
            Self::JavaRecord
            | Self::JavaString
            | Self::JavaSuper
            | Self::JavaResource
            | Self::JavaAnnotation
            | Self::ScalaEncoded => JAVA,
            Self::JavaFor => JAVA_OR_GROOVY,
            Self::KotlinDelegation
            | Self::KotlinDestructuring
            | Self::KotlinObject
            | Self::KotlinData
            | Self::KotlinOperator => KOTLIN,
            Self::ScalaDesugaring
            | Self::ScalaExtractor
            | Self::ScalaExtension
            | Self::ScalaCaseComponent
            | Self::ScalaObject
            | Self::ScalaCreator
            | Self::ScalaAssignment => SCALA,
            Self::GroovyOperator | Self::GroovyBean => GROOVY,
            Self::KotlinJvmName | Self::KotlinProperty => FOREIGN_KOTLIN,
            Self::ScalaBean | Self::ScalaTargetName => FOREIGN_SCALA,
            Self::KotlinBean => KOTLIN,
        }
    }
    fn reason(self, decl: DeclarationLanguage, name: &str, facts: &DeclFacts) -> &'static str {
        match self {
            Self::ScalaDesugaring | Self::ScalaExtractor => {
                if !matches!(decl, DeclarationLanguage::Scala) {
                    "scala-foreign-convention"
                } else if name == "apply" {
                    "scala-apply"
                } else {
                    facts
                        .convention_reason
                        .unwrap_or("Scala method may be reached by a language convention")
                }
            }
            Self::KotlinOperator | Self::KotlinDelegation | Self::KotlinDestructuring => match decl
            {
                DeclarationLanguage::Kotlin => "kotlin-operator",
                DeclarationLanguage::Java | DeclarationLanguage::Scala => "java-kotlin-operator",
            },
            Self::JavaRecord => facts
                .convention_reason
                .unwrap_or("Java record component field is used by generated record members"),
            Self::ScalaExtension => "scala-extension-or-implicit-class",
            Self::ScalaCaseComponent => "scala-case-class-component",
            Self::JavaString | Self::KotlinObject | Self::ScalaObject => "jvm-object-convention",
            Self::JavaSuper => "java-implicit-super-constructor",
            Self::ScalaCreator => "scala-creator-application",
            Self::JavaResource => "java-resource-close",
            Self::JavaFor => "java-enhanced-for-iterator",
            Self::JavaAnnotation => "java-annotation-value",
            Self::KotlinData => "kotlin-data-class-component",
            Self::KotlinJvmName => "kotlin-jvm-name",
            Self::ScalaBean => "scala-bean-property",
            Self::ScalaTargetName => "scala-target-name",
            Self::ScalaAssignment => "scala-assignment-operator",
            Self::ScalaEncoded => "scala-jvm-symbolic",
            Self::KotlinBean | Self::GroovyBean => "java-bean-accessor",
            Self::GroovyOperator => {
                if matches!(name, "equals" | "toString") {
                    "jvm-object-convention"
                } else {
                    "groovy-operator"
                }
            }
            Self::KotlinProperty => "kotlin-property-accessor",
        }
    }
    fn admit(
        self,
        decl: DeclarationLanguage,
        analyzer: &dyn IAnalyzer,
        cache: &mut FileCache,
        candidate: &CodeUnit,
        facts: &DeclFacts,
        name: &str,
    ) -> Admission {
        let function = candidate.is_function();
        let field = candidate.is_field();
        let marked = facts.convention_reason.is_some() || facts.kotlin_override_member;
        let object = || object_slot(analyzer, candidate, decl, facts, name);
        let foreign_operator = || function && java_operator(analyzer, candidate, name);
        let property = || {
            function
                && !brokk_bifrost_jvm::kotlin::resolution::kotlin_synthetic_property_spellings(name)
                    .is_empty()
                && (name.starts_with("set") && accepts(analyzer, candidate, 1)
                    || !name.starts_with("set") && accepts(analyzer, candidate, 0))
        };
        match self {
            Self::ScalaDesugaring => match decl {
                DeclarationLanguage::Scala => Admission::when(
                    facts.convention_reason.is_some()
                        || ((function || field) && scala_name(name) && !extractor(name)),
                ),
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => {
                    Admission::when((function || field) && scala_name(name) && !extractor(name))
                }
            },
            Self::ScalaExtractor => Admission::when(
                (function || field)
                    && scala_name(name)
                    && extractor(name)
                    && extractor_call_arity(name)
                        .is_none_or(|arity| accepts(analyzer, candidate, arity)),
            ),
            Self::KotlinDelegation => match decl {
                DeclarationLanguage::Kotlin => {
                    Admission::when(function && marked && delegation(name))
                }
                DeclarationLanguage::Java | DeclarationLanguage::Scala => {
                    Admission::when(foreign_operator() && delegation(name))
                }
            },
            Self::KotlinDestructuring => match decl {
                DeclarationLanguage::Kotlin => {
                    Admission::when(function && marked && component(name))
                }
                DeclarationLanguage::Java | DeclarationLanguage::Scala => {
                    Admission::when(foreign_operator() && component(name))
                }
            },
            Self::JavaRecord => match decl {
                DeclarationLanguage::Java => Admission::when(facts.convention_reason.is_some()),
                DeclarationLanguage::Kotlin | DeclarationLanguage::Scala => Admission::Impossible,
            },
            Self::ScalaExtension => match decl {
                DeclarationLanguage::Scala => {
                    if facts.scala_extension_owner {
                        Admission::Unknown
                    } else {
                        Admission::Impossible
                    }
                }
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::ScalaCaseComponent => match decl {
                DeclarationLanguage::Scala => Admission::when(facts.scala_case_class_component),
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::JavaString => match decl {
                DeclarationLanguage::Java
                | DeclarationLanguage::Kotlin
                | DeclarationLanguage::Scala => {
                    if name == "toString" {
                        object()
                    } else {
                        Admission::Impossible
                    }
                }
            },
            Self::KotlinObject => match decl {
                DeclarationLanguage::Java
                | DeclarationLanguage::Kotlin
                | DeclarationLanguage::Scala => {
                    if name != "hashCode" {
                        object()
                    } else {
                        Admission::Impossible
                    }
                }
            },
            Self::ScalaObject => match decl {
                DeclarationLanguage::Java
                | DeclarationLanguage::Kotlin
                | DeclarationLanguage::Scala => object(),
            },
            Self::JavaSuper => match decl {
                DeclarationLanguage::Java => {
                    Admission::when(facts.is_constructor && accepts(analyzer, candidate, 0))
                }
                DeclarationLanguage::Kotlin | DeclarationLanguage::Scala => {
                    if facts.is_constructor || facts.scala_primary_constructor {
                        match facts.java_super_constructor {
                            Some(true) => Admission::Applicable,
                            Some(false) => Admission::Impossible,
                            None => Admission::Unknown,
                        }
                    } else {
                        Admission::Impossible
                    }
                }
            },
            Self::ScalaCreator => match decl {
                DeclarationLanguage::Scala => {
                    Admission::when(facts.is_constructor || facts.scala_primary_constructor)
                }
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::JavaResource => match decl {
                DeclarationLanguage::Java
                | DeclarationLanguage::Kotlin
                | DeclarationLanguage::Scala => {
                    if name == "close" {
                        slot(analyzer, cache, candidate, decl, facts, name)
                    } else {
                        Admission::Impossible
                    }
                }
            },
            Self::JavaFor => match decl {
                DeclarationLanguage::Java
                | DeclarationLanguage::Kotlin
                | DeclarationLanguage::Scala => {
                    if matches!(name, "iterator" | "hasNext" | "next") {
                        slot(analyzer, cache, candidate, decl, facts, name)
                    } else {
                        Admission::Impossible
                    }
                }
            },
            Self::JavaAnnotation => match decl {
                DeclarationLanguage::Java => Admission::when(
                    function
                        && name == "value"
                        && facts.java_annotation_element
                        && accepts(analyzer, candidate, 0),
                ),
                DeclarationLanguage::Kotlin | DeclarationLanguage::Scala => Admission::Impossible,
            },
            Self::KotlinData => match decl {
                DeclarationLanguage::Kotlin => {
                    Admission::when(field && facts.kotlin_data_component)
                }
                DeclarationLanguage::Java | DeclarationLanguage::Scala => Admission::Impossible,
            },
            Self::KotlinJvmName => match decl {
                DeclarationLanguage::Kotlin => Admission::annotation(convention_annotation(
                    analyzer,
                    cache,
                    candidate,
                    Language::Kotlin,
                    facts,
                    &["kotlin.jvm.JvmName"],
                )),
                DeclarationLanguage::Java | DeclarationLanguage::Scala => Admission::Impossible,
            },
            Self::ScalaBean => match decl {
                DeclarationLanguage::Scala => {
                    if field {
                        Admission::annotation(convention_annotation(
                            analyzer,
                            cache,
                            candidate,
                            Language::Scala,
                            facts,
                            &[
                                "scala.beans.BeanProperty",
                                "scala.beans.BooleanBeanProperty",
                            ],
                        ))
                    } else {
                        Admission::Impossible
                    }
                }
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::ScalaTargetName => match decl {
                DeclarationLanguage::Scala => Admission::annotation(convention_annotation(
                    analyzer,
                    cache,
                    candidate,
                    Language::Scala,
                    facts,
                    &["scala.annotation.targetName"],
                )),
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::ScalaAssignment => match decl {
                DeclarationLanguage::Scala => Admission::when(
                    function
                        && symbolic(name, facts)
                        && !name.starts_with('=')
                        && !matches!(name, "<" | ">" | "!")
                        && accepts(analyzer, candidate, 1),
                ),
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::ScalaEncoded => match decl {
                DeclarationLanguage::Scala => Admission::when(
                    (function
                        && brokk_bifrost_jvm::scala::resolution::scala_jvm_member_name(name)
                            != name)
                        || (field && facts.scala_var),
                ),
                DeclarationLanguage::Java | DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::KotlinBean | Self::GroovyBean => match decl {
                DeclarationLanguage::Java | DeclarationLanguage::Scala => {
                    Admission::when(property())
                }
                DeclarationLanguage::Kotlin => Admission::Impossible,
            },
            Self::KotlinOperator => match decl {
                DeclarationLanguage::Java | DeclarationLanguage::Scala => {
                    Admission::when(foreign_operator() && !delegation(name) && !component(name))
                }
                DeclarationLanguage::Kotlin => Admission::when(
                    function
                        && marked
                        && operator_name(name)
                        && !delegation(name)
                        && !component(name),
                ),
            },
            Self::GroovyOperator => match decl {
                DeclarationLanguage::Java | DeclarationLanguage::Scala => {
                    if matches!(name, "equals" | "toString") {
                        object()
                    } else {
                        Admission::when(function && groovy_operator(name))
                    }
                }
                DeclarationLanguage::Kotlin => {
                    if matches!(name, "equals" | "toString") {
                        object()
                    } else {
                        Admission::when(function && facts.kotlin_member && groovy_operator(name))
                    }
                }
            },
            Self::KotlinProperty => match decl {
                DeclarationLanguage::Kotlin => {
                    if !field || facts.has_private {
                        Admission::Impossible
                    } else {
                        match convention_annotation(
                            analyzer,
                            cache,
                            candidate,
                            Language::Kotlin,
                            facts,
                            &["kotlin.jvm.JvmField"],
                        ) {
                            Some(true) => Admission::Impossible,
                            Some(false) => Admission::Applicable,
                            None => Admission::Unknown,
                        }
                    }
                }
                DeclarationLanguage::Java | DeclarationLanguage::Scala => Admission::Impossible,
            },
        }
    }
}

fn groovy_operator(name: &str) -> bool {
    matches!(
        name,
        "plus"
            | "equals"
            | "toString"
            | "minus"
            | "multiply"
            | "div"
            | "mod"
            | "remainder"
            | "power"
            | "or"
            | "and"
            | "xor"
            | "next"
            | "previous"
            | "getAt"
            | "putAt"
            | "leftShift"
            | "rightShift"
            | "rightShiftUnsigned"
            | "isCase"
            | "asBoolean"
            | "asType"
            | "call"
            | "negative"
            | "positive"
            | "bitwiseNegate"
            | "compareTo"
            | "plusAssign"
            | "minusAssign"
            | "multiplyAssign"
            | "divAssign"
            | "remainderAssign"
            | "powerAssign"
            | "leftShiftAssign"
            | "rightShiftAssign"
            | "rightShiftUnsignedAssign"
            | "andAssign"
            | "orAssign"
            | "xorAssign"
    )
}

/// Conventions callable from peer JVM languages without a written member name.
/// Pure respellings are handled by the peer-name index instead.
pub(super) fn peer_convention(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    facts: &DeclFacts,
    peer_java: bool,
    peer_kotlin: bool,
    peer_scala: bool,
) -> Option<(&'static str, usize)> {
    let decl = match language_for_file(candidate.source()) {
        Language::Java => DeclarationLanguage::Java,
        Language::Kotlin => DeclarationLanguage::Kotlin,
        Language::Scala => DeclarationLanguage::Scala,
        _ => return None,
    };
    if !(candidate.is_function() || candidate.is_field()) {
        return None;
    }
    let name = if matches!(decl, DeclarationLanguage::Scala) {
        brokk_bifrost_jvm::scala::resolution::scala_identifier_spelling(candidate.terminal_name())
    } else {
        candidate.terminal_name()
    };
    if peer_scala && !matches!(decl, DeclarationLanguage::Scala) && name.contains('$') {
        return Some(("scala-foreign-convention", 2));
    }
    if peer_java
        && matches!(decl, DeclarationLanguage::Kotlin)
        && candidate.is_field()
        && name == "value"
        && facts.kotlin_annotation_component
    {
        return Some(("java-annotation-value", 0));
    }
    for convention in CONVENTIONS {
        if matches!(
            convention,
            Convention::KotlinBean
                | Convention::KotlinProperty
                | Convention::ScalaBean
                | Convention::KotlinJvmName
                | Convention::ScalaTargetName
                | Convention::ScalaEncoded
                | Convention::GroovyBean
                | Convention::GroovyOperator
        ) {
            continue;
        }
        let callers = if matches!(convention, Convention::JavaAnnotation) {
            Callers {
                java: true,
                kotlin: true,
                scala: true,
                groovy: false,
            }
        } else {
            convention.callers()
        };
        if !((callers.java && peer_java)
            || (callers.kotlin && peer_kotlin)
            || (callers.scala && peer_scala))
        {
            continue;
        }
        if !matches!(
            convention.admit(decl, analyzer, cache, candidate, facts, name),
            Admission::Impossible
        ) {
            let peer = if callers.java && peer_java {
                0
            } else if callers.kotlin && peer_kotlin {
                1
            } else {
                2
            };
            return Some((convention.reason(decl, name, facts), peer));
        }
    }
    None
}

pub(crate) fn classify(
    analyzer: &dyn IAnalyzer,
    cache: &mut FileCache,
    candidate: &CodeUnit,
    callers: &CallerLanguages,
) -> ConventionCall {
    let language = match language_for_file(candidate.source()) {
        Language::Java => DeclarationLanguage::Java,
        Language::Kotlin => DeclarationLanguage::Kotlin,
        Language::Scala => DeclarationLanguage::Scala,
        _ => return ConventionCall::Unknown("jvm-unsupported-language"),
    };
    if !candidate.is_function() && !candidate.is_field() {
        return ConventionCall::NotApplicable;
    }
    let facts = decl_facts_of(
        analyzer,
        cache,
        language_for_file(candidate.source()),
        candidate,
    );
    if facts.unreadable {
        return ConventionCall::Unknown("jvm-unreadable-declaration");
    }
    let name = match language {
        DeclarationLanguage::Scala => {
            brokk_bifrost_jvm::scala::resolution::scala_identifier_spelling(
                candidate.terminal_name(),
            )
        }
        DeclarationLanguage::Java | DeclarationLanguage::Kotlin => candidate.terminal_name(),
    };
    let mut ordered = CONVENTIONS;
    if matches!(language, DeclarationLanguage::Kotlin) && facts.convention_reason.is_some() {
        let position = ordered
            .iter()
            .position(|c| matches!(c, Convention::KotlinOperator))
            .expect("operator convention is in the table");
        ordered[..=position].rotate_right(1);
    }
    for convention in &ordered {
        let admission = convention.admit(language, analyzer, cache, candidate, &facts, name);
        if matches!(admission, Admission::Impossible)
            || !callers.permits(analyzer, convention.callers())
        {
            continue;
        }
        let reason = convention.reason(language, name, &facts);
        return match admission {
            Admission::Applicable => ConventionCall::Possible(reason),
            Admission::Unknown => ConventionCall::Unknown(reason),
            Admission::Impossible => unreachable!(),
        };
    }
    ConventionCall::NotApplicable
}

#[cfg(test)]
mod multi_root_caller_language_tests {
    use super::*;
    use crate::analyzer::JavaAnalyzer;
    use brokk_bifrost_core::analyzer::project::MultiRootProject;

    fn presence(roots: &[(&str, &[(&str, &str)])]) -> (bool, bool) {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let mut paths = Vec::new();
        for (name, files) in roots {
            let root = base.join(name);
            std::fs::create_dir_all(&root).unwrap();
            for (file, contents) in *files {
                std::fs::write(root.join(file), contents).unwrap();
            }
            paths.push(root);
        }
        let analyzer = JavaAnalyzer::from_project(MultiRootProject::new(paths).unwrap());
        let present = LanguagePresence::from_analyzer(&analyzer);
        (present.java, present.kotlin)
    }

    #[test]
    fn sibling_roots_report_the_caller_languages_they_hold() {
        // Certified and row-free: only the roots' own files count.
        assert_eq!(
            presence(&[
                ("first", &[("A.java", "class A {}")]),
                ("second", &[("notes.txt", "x")]),
            ]),
            (true, false)
        );
        assert_eq!(
            presence(&[
                ("first", &[("A.java", "class A {}")]),
                ("second", &[("B.kt", "class B")]),
            ]),
            (true, true)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_child_omission_keeps_every_caller_language_possible() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        for name in ["first", "second"] {
            std::fs::create_dir_all(base.join(name)).unwrap();
        }
        std::fs::write(base.join("first/A.java"), "class A {}").unwrap();
        std::os::unix::fs::symlink(base.join("first/A.java"), base.join("second/link.kt")).unwrap();
        let project = MultiRootProject::new([base.join("first"), base.join("second")]).unwrap();
        let analyzer = JavaAnalyzer::from_project(project);
        let present = LanguagePresence::from_analyzer(&analyzer);
        assert!(present.java && present.kotlin && present.scala && present.groovy);
    }
}
