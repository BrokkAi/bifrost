//! Per-language hooks for the shared JVM selected-reverse consumers.
//!
//! The selected-reverse core in `super::selected_reverse` and
//! `super::native_usages` is language-neutral: candidate discovery, storage
//! confirmation, caller projection and completeness accounting are shared.
//! What differs by language is target identity (which delegate analyzer and
//! tree-sitter core a target resolves through), the storage label gating
//! snapshot admission, constructor presentation for usage hits, and the
//! owner-relation classification seam. Those differences belong here.
//!
//! Caller source admission needs no hook: `selected_reverse_reference_file`
//! already dispatches on the caller file's language through language
//! support. Invocation call syntax is B3's concern and is deliberately not
//! modeled here.
//!
//! Each language's hooks are wired into its own adapter, provider and
//! usage strategy instance (still test-support only; production
//! registration is the cutover slice's job). The owner-relation default
//! stays fail-closed `Unknown` (#20290 part A owns the admitted-selection
//! hierarchy hook).

use crate::analyzer::java::JavaAnalyzer;
use crate::analyzer::kotlin::KotlinAnalyzer;
use crate::analyzer::scala::ScalaAnalyzer;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzerCore;
use brokk_bifrost_core::analyzer::common::language_for_target;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::structural::edges::OwnerRelation;

/// Language-specific facts the shared JVM reverse consumers need.
pub trait JvmReverseLanguageHooks: Send + Sync + 'static {
    /// The language these hooks describe.
    fn language(&self) -> Language;
    /// Storage label gating selected-snapshot admission (`has_language`).
    fn storage_label(&self) -> &'static str;
    /// Diagnostic wording for this language ("Java", "Kotlin", "Scala").
    fn language_label(&self) -> &'static str;
    /// Native-usage diagnostic identity ("java_native", "kotlin_native",
    /// "scala_native"), stamped on every diagnostic the strategy emits.
    fn strategy_label(&self) -> &'static str;
    /// Cancellation wording for a native usage query in this language.
    fn cancelled_reason(&self) -> &'static str;
    /// Resolve this language's delegate analyzer from a (possibly multi)
    /// analyzer.
    fn target_analyzer<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a dyn IAnalyzer>;
    /// The delegate's tree-sitter core, through which generation and the
    /// selected operation are read.
    fn target_inner<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a TreeSitterAnalyzerCore>;
    /// Clone this language's delegate analyzer for retention by the
    /// selected-inverse adapter. `&dyn IAnalyzer` has no clone of its own,
    /// so retention is a per-language operation.
    fn clone_target_analyzer(&self, analyzer: &dyn IAnalyzer) -> Option<Box<dyn IAnalyzer>>;
    /// Whether usage hits for `target` expand to the enclosing call, which
    /// is how constructor references present ("new Foo(...)"). Shared
    /// default: the target delegate's signature metadata records the
    /// constructor flag for primary, secondary and auxiliary constructors
    /// in all three languages, and for no ordinary callable (a Scala
    /// companion `apply` included), so one metadata read serves every
    /// language; only `target_analyzer` resolution differs.
    fn is_constructor_target(&self, analyzer: &dyn IAnalyzer, target: &CodeUnit) -> bool {
        self.target_analyzer(analyzer).is_some_and(|delegate| {
            delegate
                .signature_metadata(target)
                .iter()
                .any(|metadata| metadata.callable_is_constructor())
        })
    }
    /// Owner relation for projected reverse rows. Defaults to the
    /// fail-closed `Unknown`; #20290 part A replaces this with a hook
    /// running on the reverse query's admitted selection.
    fn owner_relation(&self) -> OwnerRelation {
        OwnerRelation::Unknown
    }
}

/// Java reverse hooks.
#[derive(Debug, Default)]
pub struct JavaReverseHooks;

impl JvmReverseLanguageHooks for JavaReverseHooks {
    fn language(&self) -> Language {
        Language::Java
    }

    fn storage_label(&self) -> &'static str {
        "java"
    }

    fn language_label(&self) -> &'static str {
        "Java"
    }

    fn strategy_label(&self) -> &'static str {
        "java_native"
    }

    fn cancelled_reason(&self) -> &'static str {
        "native Java usage query was cancelled"
    }

    fn target_analyzer<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a dyn IAnalyzer> {
        resolve_analyzer::<JavaAnalyzer>(analyzer).map(|java| java as &dyn IAnalyzer)
    }

    fn target_inner<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a TreeSitterAnalyzerCore> {
        resolve_analyzer::<JavaAnalyzer>(analyzer).map(|java| &**java.inner())
    }

    fn clone_target_analyzer(&self, analyzer: &dyn IAnalyzer) -> Option<Box<dyn IAnalyzer>> {
        resolve_analyzer::<JavaAnalyzer>(analyzer)
            .map(|java| Box::new(java.clone()) as Box<dyn IAnalyzer>)
    }
}

/// Kotlin reverse hooks. Primary and secondary constructors are distinct
/// callable units whose signature metadata records the constructor flag,
/// so the predicate is the same metadata read as Java's.
#[derive(Debug, Default)]
pub struct KotlinReverseHooks;

impl JvmReverseLanguageHooks for KotlinReverseHooks {
    fn language(&self) -> Language {
        Language::Kotlin
    }

    fn storage_label(&self) -> &'static str {
        "kotlin"
    }

    fn language_label(&self) -> &'static str {
        "Kotlin"
    }

    fn strategy_label(&self) -> &'static str {
        "kotlin_native"
    }

    fn cancelled_reason(&self) -> &'static str {
        "native Kotlin usage query was cancelled"
    }

    fn target_analyzer<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a dyn IAnalyzer> {
        resolve_analyzer::<KotlinAnalyzer>(analyzer).map(|kotlin| kotlin as &dyn IAnalyzer)
    }

    fn target_inner<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a TreeSitterAnalyzerCore> {
        resolve_analyzer::<KotlinAnalyzer>(analyzer).map(|kotlin| &**kotlin.tree_sitter_analyzer())
    }

    fn clone_target_analyzer(&self, analyzer: &dyn IAnalyzer) -> Option<Box<dyn IAnalyzer>> {
        resolve_analyzer::<KotlinAnalyzer>(analyzer)
            .map(|kotlin| Box::new(kotlin.clone()) as Box<dyn IAnalyzer>)
    }
}

/// Scala reverse hooks. The synthetic primary constructor and auxiliary
/// `this` constructors record the constructor flag, while a companion
/// `apply` is an ordinary static callable and does not, so the same
/// metadata read separates `new Foo(...)` expansion from `apply`.
#[derive(Debug, Default)]
pub struct ScalaReverseHooks;

impl JvmReverseLanguageHooks for ScalaReverseHooks {
    fn language(&self) -> Language {
        Language::Scala
    }

    fn storage_label(&self) -> &'static str {
        "scala"
    }

    fn language_label(&self) -> &'static str {
        "Scala"
    }

    fn strategy_label(&self) -> &'static str {
        "scala_native"
    }

    fn cancelled_reason(&self) -> &'static str {
        "native Scala usage query was cancelled"
    }

    fn target_analyzer<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a dyn IAnalyzer> {
        resolve_analyzer::<ScalaAnalyzer>(analyzer).map(|scala| scala as &dyn IAnalyzer)
    }

    fn target_inner<'a>(&self, analyzer: &'a dyn IAnalyzer) -> Option<&'a TreeSitterAnalyzerCore> {
        resolve_analyzer::<ScalaAnalyzer>(analyzer).map(|scala| &**scala.tree_sitter_analyzer())
    }

    fn clone_target_analyzer(&self, analyzer: &dyn IAnalyzer) -> Option<Box<dyn IAnalyzer>> {
        resolve_analyzer::<ScalaAnalyzer>(analyzer)
            .map(|scala| Box::new(scala.clone()) as Box<dyn IAnalyzer>)
    }
}

static JAVA_REVERSE_HOOKS: JavaReverseHooks = JavaReverseHooks;
static KOTLIN_REVERSE_HOOKS: KotlinReverseHooks = KotlinReverseHooks;
static SCALA_REVERSE_HOOKS: ScalaReverseHooks = ScalaReverseHooks;

/// Hooks for a JVM language, or `None` outside Java/Kotlin/Scala.
pub fn jvm_reverse_hooks_for(language: Language) -> Option<&'static dyn JvmReverseLanguageHooks> {
    match language {
        Language::Java => Some(&JAVA_REVERSE_HOOKS),
        Language::Kotlin => Some(&KOTLIN_REVERSE_HOOKS),
        Language::Scala => Some(&SCALA_REVERSE_HOOKS),
        _ => None,
    }
}

/// Resolve the delegate analyzer for a target's language.
pub(crate) fn jvm_target_analyzer<'a>(
    analyzer: &'a dyn IAnalyzer,
    target: &CodeUnit,
) -> Option<&'a dyn IAnalyzer> {
    jvm_reverse_hooks_for(language_for_target(target))?.target_analyzer(analyzer)
}
