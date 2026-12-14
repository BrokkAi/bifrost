//! Annotation effect classification for the JVM languages.
//!
//! One predicate, two consumers: dead-code never-dead vetoes (an annotation
//! that is not known inert, or that generates members, can reach the
//! annotated declaration through a caller no static reference names) and
//! member-absence closure (an owner chain is closed only when every
//! annotation on it classifies [`AnnotationEffect::Inert`]).
//!
//! Identity is fail-closed. An annotation counts as a known fully qualified
//! name only when it is written qualified with that exact dotted path, or
//! bare and proven by the file's imports (or the language's implicit
//! imports) to be that name. A simple-name match alone never proves an
//! effect: a user type can reuse any spelling, so unresolved identity is
//! [`AnnotationEffect::Unknown`] and callers veto.

use brokk_bifrost_core::analyzer::model::Language;

/// What an annotation can do to the declaration it sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnnotationEffect {
    /// Compiler-only: retention or processing provably never invokes the
    /// annotated declaration and never generates callers for it.
    Inert,
    /// Generates members or changes the annotated member's shape, so
    /// generated code may reach the declaration with no static reference.
    MemberGenerating,
    /// Anything else, including unresolved identity. Fail-closed.
    Unknown,
}

/// Fully qualified annotations whose processing provably never invokes
/// annotated code and never generates callers. Membership is intentionally
/// minimal: every addition weakens a veto, so an entry needs that proof,
/// not merely a plausible name.
const INERT_ANNOTATIONS: &[&str] = &[
    "java.lang.Deprecated",
    "java.lang.FunctionalInterface",
    "java.lang.Override",
    "java.lang.SafeVarargs",
    "java.lang.SuppressWarnings",
    "kotlin.Deprecated",
    "kotlin.Suppress",
];

/// Shape-changing Kotlin JVM annotations. `@JvmField` exposes a backing
/// field and `@JvmStatic` generates a static forwarder, so neither is
/// inert even though both look like compiler hints.
const MEMBER_GENERATING_ANNOTATIONS: &[&str] = &[
    "kotlin.jvm.JvmField",
    "kotlin.jvm.JvmName",
    "kotlin.jvm.JvmStatic",
];

/// Whether `fqn` is one of the Lombok annotations whose generated code
/// reads or writes members. The simple-name table itself lives next to the
/// Lombok import proof in [`crate::knowledge`] and is referenced here, not
/// copied, so the two consumers cannot drift.
pub fn is_lombok_annotation(fqn: &str) -> bool {
    // Total on untrusted names: an unnamed-package spelling has no dot
    // and no package, so it is never Lombok's.
    let Some((package, simple)) = fqn.rsplit_once('.') else {
        return false;
    };
    matches!(package, "lombok" | "lombok.experimental")
        && crate::knowledge::LOMBOK_FIELD_ACCESS_ANNOTATIONS.contains(&simple)
}

/// Classify an annotation by its proven fully qualified name. `None` is an
/// unresolved identity and classifies [`AnnotationEffect::Unknown`].
pub fn classify_annotation(resolved_fqn: Option<&str>) -> AnnotationEffect {
    let Some(fqn) = resolved_fqn else {
        return AnnotationEffect::Unknown;
    };
    if INERT_ANNOTATIONS.contains(&fqn) {
        return AnnotationEffect::Inert;
    }
    if MEMBER_GENERATING_ANNOTATIONS.contains(&fqn) || is_lombok_annotation(fqn) {
        return AnnotationEffect::MemberGenerating;
    }
    AnnotationEffect::Unknown
}

/// The fully qualified annotation a bare spelling denotes through the
/// language's implicit imports, when that name is one of them. Java
/// implicitly imports `java.lang`, Kotlin implicitly imports `kotlin`, and
/// Scala implicitly imports `scala` and `java.lang`. Returns `None` when
/// no implicit import supplies the simple name; the caller still checks
/// explicit imports and same-package declarations first, because both
/// shadow the implicit ones.
pub fn implicit_annotation_fqn(language: Language, simple_name: &str) -> Option<&'static str> {
    match language {
        Language::Java => match simple_name {
            "Deprecated" => Some("java.lang.Deprecated"),
            "FunctionalInterface" => Some("java.lang.FunctionalInterface"),
            "Override" => Some("java.lang.Override"),
            "SafeVarargs" => Some("java.lang.SafeVarargs"),
            "SuppressWarnings" => Some("java.lang.SuppressWarnings"),
            _ => None,
        },
        Language::Kotlin => match simple_name {
            "Deprecated" => Some("kotlin.Deprecated"),
            "Suppress" => Some("kotlin.Suppress"),
            "Override" => Some("java.lang.Override"),
            "SuppressWarnings" => Some("java.lang.SuppressWarnings"),
            _ => None,
        },
        Language::Scala => match simple_name {
            "main" => Some("scala.main"),
            "Deprecated" | "Override" | "SuppressWarnings" => match simple_name {
                "Deprecated" => Some("java.lang.Deprecated"),
                "Override" => Some("java.lang.Override"),
                _ => Some("java.lang.SuppressWarnings"),
            },
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inert_table_is_exact_fqn_only() {
        assert_eq!(
            classify_annotation(Some("java.lang.Override")),
            AnnotationEffect::Inert
        );
        assert_eq!(
            classify_annotation(Some("kotlin.Suppress")),
            AnnotationEffect::Inert
        );
        // A simple-name match never proves the inert JDK annotation.
        assert_eq!(
            classify_annotation(Some("com.example.Override")),
            AnnotationEffect::Unknown
        );
        assert_eq!(classify_annotation(None), AnnotationEffect::Unknown);
        // Unnamed-package and other dotless spellings are total: no
        // slicing panic, never inert, never Lombok.
        assert_eq!(
            classify_annotation(Some("Deprecated")),
            AnnotationEffect::Unknown
        );
        assert!(!is_lombok_annotation("Data"));
        assert!(!is_lombok_annotation(""));
        assert!(!is_lombok_annotation("."));
    }

    #[test]
    fn member_generating_covers_lombok_and_jvm_shape_changers() {
        assert_eq!(
            classify_annotation(Some("lombok.Getter")),
            AnnotationEffect::MemberGenerating
        );
        assert_eq!(
            classify_annotation(Some("lombok.experimental.Builder")),
            AnnotationEffect::MemberGenerating
        );
        assert_eq!(
            classify_annotation(Some("kotlin.jvm.JvmField")),
            AnnotationEffect::MemberGenerating
        );
        assert_eq!(
            classify_annotation(Some("kotlin.jvm.JvmStatic")),
            AnnotationEffect::MemberGenerating
        );
        // The same simple name under another package is not Lombok's.
        assert_eq!(
            classify_annotation(Some("com.example.Getter")),
            AnnotationEffect::Unknown
        );
    }

    #[test]
    fn implicit_fqn_follows_each_languages_auto_imports() {
        assert_eq!(
            implicit_annotation_fqn(Language::Java, "Override"),
            Some("java.lang.Override")
        );
        assert_eq!(
            implicit_annotation_fqn(Language::Kotlin, "Suppress"),
            Some("kotlin.Suppress")
        );
        assert_eq!(
            implicit_annotation_fqn(Language::Scala, "main"),
            Some("scala.main")
        );
        assert_eq!(implicit_annotation_fqn(Language::Java, "Component"), None);
    }
}
