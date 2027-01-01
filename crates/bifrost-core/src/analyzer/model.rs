use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};

use crate::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
use crate::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
use crate::analyzer::structural::resolution::{BoundaryStatus, DeclaredVisibility};
use crate::hash::{HashMap, HashSet};
use crate::path_normalization::NormalizePath;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Language {
    None,
    Java,
    Go,
    Cpp,
    JavaScript,
    TypeScript,
    Python,
    Rust,
    Php,
    Scala,
    CSharp,
    Ruby,
    Kotlin,
}

/// The language-neutral shape of an executable body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcedureKind {
    Function,
    Method,
    Constructor,
    Initializer,
    LocalFunction,
    Lambda,
    Closure,
    Accessor,
    Operator,
}

impl ProcedureKind {
    /// The value domain the `procedure.procedure_kind` row field publishes
    /// (issue #2515).
    pub const LABELS: &'static [&'static str] = &[
        "function",
        "method",
        "constructor",
        "initializer",
        "local_function",
        "lambda",
        "closure",
        "accessor",
        "operator",
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Constructor => "constructor",
            Self::Initializer => "initializer",
            Self::LocalFunction => "local_function",
            Self::Lambda => "lambda",
            Self::Closure => "closure",
            Self::Accessor => "accessor",
            Self::Operator => "operator",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RubyMethodDispatchMode {
    Instance,
    Singleton,
    ModuleFunction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScalaExportSelector {
    Wildcard,
    GivenWildcard,
    Named {
        source_name: String,
        visible_name: Option<String>,
    },
}

/// One Scala `export` clause recorded against the template that owns it.
///
/// Scala-shaped by content: the selector vocabulary is the language's own, so
/// the name stays as it is rather than becoming a false generalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalaExportInfo {
    pub owner_path: Vec<String>,
    pub selectors: Vec<ScalaExportSelector>,
    pub declaration_start_byte: usize,
}

impl Language {
    /// The language's parse depends on the owning build configuration.
    pub fn uses_configured_parse_variants(self) -> bool {
        self == Self::CSharp
    }

    pub const ANALYZABLE: [Self; 12] = [
        Language::Java,
        Language::Go,
        Language::Cpp,
        Language::JavaScript,
        Language::TypeScript,
        Language::Python,
        Language::Rust,
        Language::Php,
        Language::Scala,
        Language::CSharp,
        Language::Ruby,
        Language::Kotlin,
    ];

    /// Every language variant, including [`Language::None`], which a file
    /// outside the analyzable set still carries.
    pub const ALL: [Self; 13] = [
        Language::None,
        Language::Java,
        Language::Go,
        Language::Cpp,
        Language::JavaScript,
        Language::TypeScript,
        Language::Python,
        Language::Rust,
        Language::Php,
        Language::Scala,
        Language::CSharp,
        Language::Ruby,
        Language::Kotlin,
    ];

    /// The value domain every `language` row field publishes (issue #2515),
    /// in [`Language::ALL`] order. Pinned against the enum by a unit test.
    pub const CONFIG_LABELS: &'static [&'static str] = &[
        "none",
        "java",
        "go",
        "cpp",
        "javascript",
        "typescript",
        "python",
        "rust",
        "php",
        "scala",
        "csharp",
        "ruby",
        "kotlin",
    ];

    pub fn config_label(self) -> &'static str {
        match self {
            Language::None => "none",
            Language::Java => "java",
            Language::Go => "go",
            Language::Cpp => "cpp",
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::Python => "python",
            Language::Rust => "rust",
            Language::Php => "php",
            Language::Scala => "scala",
            Language::CSharp => "csharp",
            Language::Ruby => "ruby",
            Language::Kotlin => "kotlin",
        }
    }

    /// Additional user-facing labels accepted by [`Self::from_config_label`].
    pub fn config_label_aliases(self) -> &'static [&'static str] {
        match self {
            Language::Cpp => &["c++"],
            Language::CSharp => &["c#"],
            _ => &[],
        }
    }

    /// Extensions tried when resolving an import path that has no source
    /// extension, as `base.ext` and `base/index.ext`.
    ///
    /// This is narrower than [`Language::extensions`] for TypeScript:
    /// TypeScript reaches `.mts` and `.cts` files only through an explicit
    /// `.mjs`/`.cjs` runtime specifier (or the source extension itself), never
    /// from an extensionless specifier or a directory index.
    pub fn extensionless_probe_extensions(self) -> &'static [&'static str] {
        match self {
            Language::TypeScript => &["ts", "tsx"],
            _ => self.extensions(),
        }
    }

    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            Language::None => &[],
            Language::Java => &["java"],
            Language::Go => &["go"],
            // `hin` is the C header-template convention (krb5's
            // `include/krb5/krb5.hin` generates the public `krb5/krb5.h`);
            // the template holds the real declarations, so it is parsed and
            // indexed like any other C header.
            Language::Cpp => &["c", "cc", "cpp", "cxx", "h", "hin", "hpp", "hh", "hxx"],
            Language::JavaScript => &["js", "mjs", "cjs", "jsx"],
            Language::TypeScript => &["ts", "tsx", "mts", "cts"],
            Language::Python => &["py"],
            Language::Rust => &["rs"],
            Language::Php => &["php"],
            Language::Scala => &["scala"],
            Language::CSharp => &["cs"],
            // `ru` is Rack's `config.ru`, `rake` a Rake task file and
            // `gemspec` a gem specification: all three are plain Ruby (#9320).
            Language::Ruby => &["rb", "ru", "rake", "gemspec"],
            Language::Kotlin => &["kt", "kts"],
        }
    }

    /// Exact file names a language owns whatever their extension, for the
    /// conventional build files that carry no source extension. Matched
    /// case-sensitively against the final path component.
    pub fn file_names(self) -> &'static [&'static str] {
        match self {
            Language::Ruby => &["Gemfile", "Rakefile", "rakefile", "Guardfile"],
            _ => &[],
        }
    }

    pub fn reference_only_sibling_extensions(self) -> &'static [&'static str] {
        match self {
            Language::CSharp => &["razor", "cshtml"],
            Language::JavaScript | Language::TypeScript => &["vue", "svelte"],
            // Rails and ERB view templates embed Ruby (#11370).
            Language::Ruby => &["erb"],
            _ => &[],
        }
    }

    pub fn is_source_extension(extension: &str) -> bool {
        let normalized = extension.trim_start_matches('.').to_ascii_lowercase();
        Self::ANALYZABLE.iter().any(|language| {
            language.extensions().contains(&normalized.as_str())
                || language
                    .reference_only_sibling_extensions()
                    .contains(&normalized.as_str())
        })
    }

    pub fn from_extension(extension: &str) -> Self {
        let normalized = extension.trim_start_matches('.').to_ascii_lowercase();
        for language in Self::ANALYZABLE {
            if language.extensions().contains(&normalized.as_str()) {
                return language;
            }
        }
        Language::None
    }

    /// Resolve an analyzable language from a path: an exact file name from
    /// [`Self::file_names`] first, then the extension.
    pub fn from_path(path: &Path) -> Self {
        Self::from_file_name(path)
            .or_else(|| {
                path.extension()
                    .and_then(|extension| extension.to_str())
                    .map(Self::from_extension)
            })
            .unwrap_or(Self::None)
    }

    fn from_file_name(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        Self::ANALYZABLE
            .into_iter()
            .find(|language| language.file_names().contains(&name))
    }

    /// Whether no analyzable language claims `path`, by file name, by source
    /// extension or by reference-only sibling extension. A file with no
    /// extension and no claimed name qualifies: nothing can name it. Synthetic
    /// Bifrost locators under [`SYNTHETIC_LOCATOR_NAMESPACE`] are excluded
    /// because they are not project files. This is the eligibility rule for
    /// include-driven language inference (#1837, #16831).
    pub fn path_is_unclaimed(path: &Path) -> bool {
        !is_synthetic_locator_path(path)
            && Self::from_file_name(path).is_none()
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_none_or(|extension| !Self::is_source_extension(extension))
    }

    pub fn from_config_label(input: &str) -> Option<Self> {
        let normalized = input
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .replace(['_', '-'], "");
        Self::ANALYZABLE.into_iter().find(|&language| {
            normalized == language.config_label()
                || language
                    .config_label_aliases()
                    .contains(&normalized.as_str())
                || language.extensions().contains(&normalized.as_str())
        })
    }
}

/// A source language plus the dialect needed to interpret one file.
///
/// Most languages have one grammar and one set of scoping rules. Three are
/// exceptions:
///
/// - TypeScript, because `.ts` and `.tsx` files use distinct tree-sitter
///   grammars while sharing the same normalized language adapter.
/// - JavaScript, because `.jsx` keeps the TSX grammar and distinct storage
///   identity introduced by #3322, while `.js` uses Brokk's repaired
///   tree-sitter-javascript grammar. The upstream grammar could not parse
///   reserved words as JSX attribute names, and recovery from one `<div
///   class="x">` could lose every declaration and usage below it. The Brokk
///   grammar repairs `.js` without switching ordinary JavaScript to TSX
///   (#3342).
/// - C++, because `Language::Cpp` also claims C. A `.c` file is parsed with the
///   same tree-sitter-cpp grammar but obeys C scoping rules, most visibly that
///   a struct/union/enum tag declared inside another aggregate's member list
///   has the scope of the outer declaration rather than a nested one
///   (C17 6.2.1, 6.7.2.3).
///
/// A dialect is always derived from the path alone, never from the file's
/// contents: it selects the analyzer store's language key, and
/// `LanguageAdapter::storage_language_key_for_file` is asked for a key before
/// any source is read.
///
/// Resolving a dialect to an actual `tree_sitter::Language` needs the grammar
/// registry, which is `brokk-bifrost-analysis` machinery: see
/// `crate::analyzer::parser_language_for_dialect` there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LanguageDialect {
    Standard(Language),
    TypeScriptTsx,
    /// A `.jsx` JavaScript file parsed with the TSX grammar under the distinct
    /// dialect and storage identity introduced by #3322.
    JavaScriptJsx,
    /// A translation unit compiled as C rather than C++.
    CppC,
}

/// The semantic-pack languages that describe one JVM classpath.
///
/// Java, Kotlin and Scala compile to the same bytecode and share one external
/// declaration surface, so a reviewed model declared for any one of them
/// answers the same external identity for all three.
pub const JVM_SEMANTIC_PACK_LANGUAGES: [&str; 3] = ["java", "kotlin", "scala"];

/// Declaration categories relevant to language-specific name comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationNameKind {
    Type,
    Namespace,
    Function,
    Method,
    Value,
}

/// Whether declaration names in this category use ASCII case folding.
pub fn declaration_name_folds_ascii_case(language: &str, kind: DeclarationNameKind) -> bool {
    language == "php"
        && matches!(
            kind,
            DeclarationNameKind::Type
                | DeclarationNameKind::Namespace
                | DeclarationNameKind::Function
                | DeclarationNameKind::Method
        )
}

/// The durable key one semantic-pack language's shared facts are indexed under.
///
/// Java, Kotlin and Scala describe one classpath, so a summary declared for any
/// one of them is addressable from all three. Folding the three labels into one
/// realm key lets the runtime index such facts once and answer every caller
/// from it, instead of either duplicating the facts per label or probing three
/// keys at lookup. Every other label is its own realm, so an npm or pypi pack is
/// never reachable from a JVM reference and vice versa.
pub fn semantic_pack_realm(language: &str) -> &str {
    if JVM_SEMANTIC_PACK_LANGUAGES.contains(&language) {
        "jvm"
    } else {
        language
    }
}

impl LanguageDialect {
    /// Whether the first static call or construction of a type runs that
    /// type's initializer, so a call into the type can execute code that no
    /// call-site target names (JLS 12.4.1). A callee-body summary does not
    /// cover that code.
    pub const fn initializes_type_on_first_use(self) -> bool {
        matches!(self, Self::Standard(Language::Java))
    }

    /// Every canonical artifact dialect, including the non-analyzable sentinel.
    pub const ALL: [Self; 16] = [
        Self::Standard(Language::None),
        Self::Standard(Language::Java),
        Self::Standard(Language::Go),
        Self::Standard(Language::Cpp),
        Self::Standard(Language::JavaScript),
        Self::Standard(Language::TypeScript),
        Self::Standard(Language::Python),
        Self::Standard(Language::Rust),
        Self::Standard(Language::Php),
        Self::Standard(Language::Scala),
        Self::Standard(Language::CSharp),
        Self::Standard(Language::Ruby),
        Self::Standard(Language::Kotlin),
        Self::TypeScriptTsx,
        Self::JavaScriptJsx,
        Self::CppC,
    ];

    /// The finite value domain of a public artifact-dialect row field.
    pub const STABLE_LABELS: &'static [&'static str] = &[
        "none",
        "java",
        "go",
        "cpp",
        "javascript",
        "typescript",
        "python",
        "rust",
        "php",
        "scala",
        "csharp",
        "ruby",
        "kotlin",
        "typescript-tsx",
        "javascript-jsx",
        "cpp-c",
    ];

    /// Parse a user-facing language or dialect label.
    pub fn from_config_label(label: &str) -> Option<Self> {
        let normalized = label
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .replace(['_', '-'], "");
        if matches!(
            normalized.as_str(),
            "tsx" | "typescriptreact" | "typescripttsx"
        ) {
            return Some(Self::TypeScriptTsx);
        }
        if matches!(
            normalized.as_str(),
            "jsx" | "javascriptreact" | "javascriptjsx"
        ) {
            return Some(Self::JavaScriptJsx);
        }
        // Plain `c` stays a spelling of `Language::Cpp` (it is one of that
        // language's extensions), so the C dialect needs its own label.
        if normalized.as_str() == "cppc" {
            return Some(Self::CppC);
        }
        Language::from_config_label(label).map(Self::Standard)
    }

    /// Select the dialect used by the indexed analyzer for `path`.
    pub fn for_path(language: Language, path: &Path) -> Self {
        let extension = path.extension().and_then(std::ffi::OsStr::to_str);
        if language == Language::TypeScript
            && extension.is_some_and(|extension| extension.eq_ignore_ascii_case("tsx"))
        {
            return Self::TypeScriptTsx;
        }
        if language == Language::JavaScript
            && extension.is_some_and(|extension| extension.eq_ignore_ascii_case("jsx"))
        {
            return Self::JavaScriptJsx;
        }
        // Exactly lowercase `.c`, never case-insensitively: `.C` conventionally
        // means C++ and must keep C++ semantics. Every other C/C++ extension,
        // headers included, has no intrinsic compilation language and stays on
        // the conservative C++ interpretation.
        if language == Language::Cpp && extension == Some("c") {
            return Self::CppC;
        }
        Self::Standard(language)
    }

    pub const fn language(self) -> Language {
        match self {
            Self::Standard(language) => language,
            Self::TypeScriptTsx => Language::TypeScript,
            Self::JavaScriptJsx => Language::JavaScript,
            Self::CppC => Language::Cpp,
        }
    }

    /// Canonical durable identity label. Unlike [`Self::config_label`], this
    /// makes the TypeScript language explicit rather than using the `tsx`
    /// shorthand.
    pub fn stable_label(self) -> &'static str {
        match self {
            Self::Standard(language) => language.config_label(),
            Self::TypeScriptTsx => "typescript-tsx",
            Self::JavaScriptJsx => "javascript-jsx",
            Self::CppC => "cpp-c",
        }
    }

    /// Language identity used to select semantic-pack content.
    ///
    /// TSX and JSX need their own durable dialect identities for parsing and
    /// indexed artifacts, but TypeScript and JavaScript procedure summaries
    /// describe the same runtime APIs whichever grammar read the file. Keep the
    /// dialect label everywhere else and fold it only at the semantic-pack
    /// boundary.
    pub fn semantic_pack_label(self) -> &'static str {
        match self {
            Self::TypeScriptTsx => Language::TypeScript.config_label(),
            Self::JavaScriptJsx => Language::JavaScript.config_label(),
            Self::Standard(_) | Self::CppC => self.stable_label(),
        }
    }

    /// Whether a semantic-pack manifest that declares `manifest_language`
    /// supplies facts for this dialect.
    ///
    /// Java, Kotlin and Scala compile to one JVM classpath, so a reviewed model
    /// that declares a JDK identity for any one of them declares that same
    /// identity for all three. The declaration surface
    /// (`JvmExternalDeclarations`) already answers one JVM name for the whole
    /// realm; this keeps the summary and declaration *selection* agreeing with
    /// it, so a pack labelled `java` is readable from a Kotlin or Scala call
    /// site without either row shipping a second model.
    ///
    /// Every other label stays an exact match, so an npm or pypi pack can never
    /// answer a JVM reference, and a JVM pack can never answer one of theirs.
    pub fn accepts_semantic_pack_language(self, manifest_language: &str) -> bool {
        let label = self.semantic_pack_label();
        label == manifest_language
            || (JVM_SEMANTIC_PACK_LANGUAGES.contains(&label)
                && JVM_SEMANTIC_PACK_LANGUAGES.contains(&manifest_language))
    }

    /// Short user-facing configuration label retained by Rune IR and the CLI.
    pub fn config_label(self) -> &'static str {
        match self {
            Self::Standard(language) => language.config_label(),
            Self::TypeScriptTsx => "tsx",
            Self::JavaScriptJsx => "jsx",
            // Not `c`: `Language::from_config_label("c")` already answers
            // `Language::Cpp`, so the short spelling belongs to the language.
            Self::CppC => "cpp-c",
        }
    }

    pub fn config_labels() -> impl Iterator<Item = &'static str> {
        Language::ANALYZABLE
            .iter()
            .map(|language| language.config_label())
            .chain(["tsx", "jsx", "cpp-c"])
    }
}

impl From<Language> for LanguageDialect {
    fn from(language: Language) -> Self {
        Self::Standard(language)
    }
}

impl fmt::Display for LanguageDialect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.stable_label())
    }
}

#[cfg(test)]
mod language_dialect_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn accepted_pack_languages_share_realm() {
        for dialect in LanguageDialect::ALL {
            for manifest in LanguageDialect::ALL {
                let label = manifest.semantic_pack_label();
                if dialect.accepts_semantic_pack_language(label) {
                    assert_eq!(
                        super::semantic_pack_realm(dialect.semantic_pack_label()),
                        super::semantic_pack_realm(label)
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#3322: .jsx files selected ordinary JavaScript and failed on JSX attributes")]
    fn semantic_pack_identity_folds_the_grammar_only_dialects() {
        assert_eq!(
            LanguageDialect::TypeScriptTsx.stable_label(),
            "typescript-tsx"
        );
        assert_eq!(
            LanguageDialect::TypeScriptTsx.semantic_pack_label(),
            "typescript"
        );
        assert_eq!(
            LanguageDialect::Standard(Language::TypeScript).semantic_pack_label(),
            "typescript"
        );
        assert_eq!(
            LanguageDialect::JavaScriptJsx.stable_label(),
            "javascript-jsx"
        );
        assert_eq!(
            LanguageDialect::JavaScriptJsx.semantic_pack_label(),
            "javascript"
        );
        assert_eq!(LanguageDialect::CppC.semantic_pack_label(), "cpp-c");
    }

    /// `.jsx` selects the TSX grammar, and it does so from the path alone:
    /// the dialect is the analyzer store's language key, which is asked for
    /// before any source is read (#3322).
    #[test]
    #[hardwon("#3322: .jsx files selected ordinary JavaScript and failed on JSX attributes")]
    fn jsx_extension_selects_the_javascript_jsx_dialect() {
        for path in ["Playground.jsx", "deep/nested/Playground.JSX"] {
            assert_eq!(
                LanguageDialect::for_path(Language::JavaScript, Path::new(path)),
                LanguageDialect::JavaScriptJsx,
                "{path}"
            );
        }
        for path in ["index.js", "index.mjs", "index.cjs"] {
            assert_eq!(
                LanguageDialect::for_path(Language::JavaScript, Path::new(path)),
                LanguageDialect::Standard(Language::JavaScript),
                "{path}"
            );
        }
        assert_eq!(
            LanguageDialect::from_config_label("jsx"),
            Some(LanguageDialect::JavaScriptJsx)
        );
        assert!(LanguageDialect::config_labels().any(|label| label == "jsx"));
    }

    #[test]
    fn a_jvm_pack_language_applies_to_the_whole_jvm_realm() {
        for dialect in [
            LanguageDialect::Standard(Language::Java),
            LanguageDialect::Standard(Language::Kotlin),
            LanguageDialect::Standard(Language::Scala),
        ] {
            for manifest in JVM_SEMANTIC_PACK_LANGUAGES {
                assert!(
                    dialect.accepts_semantic_pack_language(manifest),
                    "{dialect:?} must read a `{manifest}` pack"
                );
            }
            assert!(!dialect.accepts_semantic_pack_language("npm"));
            assert!(!dialect.accepts_semantic_pack_language("python"));
        }
        assert!(
            LanguageDialect::Standard(Language::JavaScript)
                .accepts_semantic_pack_language("javascript")
        );
        assert!(
            !LanguageDialect::Standard(Language::JavaScript).accepts_semantic_pack_language("java")
        );
        assert!(
            !LanguageDialect::Standard(Language::Python).accepts_semantic_pack_language("kotlin")
        );
    }
}

/// Coarse declaration categories used across analyzers, lookup, usages, and
/// serialized state. Keep this enum lean and language-agnostic: prefer mapping
/// syntax-specific distinctions onto an existing high-level kind unless callers
/// must handle the unit with genuinely different semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CodeUnitType {
    /// Type-like declarations: classes, interfaces, abstract classes, structs,
    /// traits, protocols, enums, unions, aliases, and language equivalents.
    /// Use `Class` for declarations whose primary role is defining a named
    /// type or member namespace, even when the language uses another keyword.
    Class,
    /// Runtime-invocable executable units: free functions, methods, closures,
    /// lambdas, and language-specific equivalents. These share a callable body
    /// model even when their declaration syntax differs.
    Function,
    /// Addressable data members and named values: fields, properties,
    /// constants, enum cases, and similar slots. For object-property-heavy
    /// languages, classify by the declared value's role: JavaScript/TypeScript
    /// `{ run() {} }` and `{ run: () => {} }` are `Function`, while `{ enabled:
    /// true }` is `Field`; PHP methods are `Function`, while properties and
    /// constants are `Field`.
    Field,
    /// Named importable or namespace-like containers. Examples currently
    /// emitted as `Module` include C++ namespaces, Java package units, Python
    /// modules, Rust modules, Ruby modules, and file-level JavaScript/TypeScript
    /// modules. Do not assume every language namespace is a `Module`: C#
    /// namespaces are package scope for contained declarations, and TypeScript
    /// `namespace`/`module` declarations are currently class-like CodeUnits.
    Module,
    /// Compile-time invocable units such as Rust `macro_rules!` and C/C++
    /// preprocessor macros. Keep these distinct from `Function` because their
    /// bodies are token/template rules, their "calls" expand inline before
    /// ordinary semantic analysis, and resolving them does not imply a runtime
    /// call edge.
    Macro,
    FileScope,
}

impl CodeUnitType {
    /// Lowercase English label suitable for inline use in human-facing
    /// report sentences (e.g. "large class spans 423 lines"). Distinct from
    /// the on-disk persistence label so the two evolve independently.
    /// The value domain the declaration `kind` and `unit_kind` row fields
    /// draw on when no normalized structural kind refined them (issue #2515).
    /// Pinned against the enum by a unit test.
    pub const DISPLAY_LOWERCASE_LABELS: &'static [&'static str] = &[
        "class",
        "function",
        "field",
        "module",
        "macro",
        "file scope",
    ];

    pub const ALL: [Self; 6] = [
        CodeUnitType::Class,
        CodeUnitType::Function,
        CodeUnitType::Field,
        CodeUnitType::Module,
        CodeUnitType::Macro,
        CodeUnitType::FileScope,
    ];

    pub fn display_lowercase(&self) -> &'static str {
        match self {
            CodeUnitType::Class => "class",
            CodeUnitType::Function => "function",
            CodeUnitType::Field => "field",
            CodeUnitType::Module => "module",
            CodeUnitType::Macro => "macro",
            CodeUnitType::FileScope => "file scope",
        }
    }

    /// Canonical kind bytes used by declaration identities and machine evidence.
    /// These are distinct from human-facing labels such as `file scope`.
    pub fn identity_label(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Function => "function",
            Self::Field => "field",
            Self::Module => "module",
            Self::Macro => "macro",
            Self::FileScope => "file_scope",
        }
    }

    pub fn is_callable_kind(&self) -> bool {
        matches!(self, CodeUnitType::Function)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParameterMetadata {
    label: String,
    #[serde(default)]
    name: Option<String>,
    start_byte: usize,
    end_byte: usize,
}

impl ParameterMetadata {
    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            .saturating_add(allocation_size(self.label.capacity()))
            .saturating_add(
                self.name
                    .as_ref()
                    .map_or(0, |name| allocation_size(name.capacity())),
            )
    }
}

impl crate::retention_budget::RetainedBytes for ParameterMetadata {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes()
    }
}

/// How an import of one declaration can be consumed without the importing file
/// spelling the imported name.
///
/// Scala is the language this answers for today. `import scala.language.postfixOps`
/// puts an implicit value in scope and is then used by writing `100 millis`;
/// `import concurrent.duration.DurationInt` brings an implicit class into scope
/// and is used by writing `42.seconds`. Neither use spells the imported name, so
/// the absence of that spelling in the importing file proves nothing about the
/// import. The same question has an answer in every language with contextual
/// selection, which is why the name states the consumer's question rather than
/// one language's keyword.
///
/// It lives here because two layers must answer it identically: a language's
/// structural spec reads it from workspace syntax, and the semantic-model pack
/// format carries it for a declaration that is not in the workspace at all.
///
/// Wherever this is optional, absence means the producer did not review the
/// declaration. It is never negative evidence, and neither is a declaration
/// kind, because Scala records an implicit `val`, `def`, `class` and `object`
/// under its ordinary kinds. [`Self::NotAmbient`] is the only variant that
/// proves anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AmbientUseRole {
    /// The declaration carries no contextual role: every use of it spells the
    /// imported name.
    NotAmbient,
    /// A Scala 2 `implicit` definition: an implicit value, conversion, class or
    /// object the compiler selects by type from the imported scope.
    Implicit,
    /// A Scala 3 `given` definition, selected by type from the imported scope.
    Given,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CallableArity {
    required: usize,
    total: usize,
    repeated: bool,
}

impl crate::retention_budget::RetainedBytes for CallableArity {
    fn retained_bytes(&self) -> usize {
        let Self {
            required: _,
            total: _,
            repeated: _,
        } = self;
        std::mem::size_of::<Self>()
    }
}

impl CallableArity {
    pub const fn new(required: usize, total: usize, repeated: bool) -> Self {
        Self {
            required,
            total,
            repeated,
        }
    }

    pub fn exact(arity: usize) -> Self {
        Self::new(arity, arity, false)
    }

    pub const fn accepts(self, arity: usize) -> bool {
        arity >= self.required && (self.repeated || arity <= self.total)
    }

    /// Whether some argument count at or above `minimum` is accepted.
    pub const fn accepts_at_least(self, minimum: usize) -> bool {
        self.repeated || self.total >= minimum
    }

    /// How many arguments a call must supply. Lower than [`Self::total`]
    /// exactly when the declaration has defaults or otherwise omittable
    /// parameters, which is what makes an arity a range rather than a count.
    pub fn required(self) -> usize {
        self.required
    }

    pub fn total(self) -> usize {
        self.total
    }

    pub fn is_repeated(self) -> bool {
        self.repeated
    }
}

/// What a workspace-wide usage-facts index knows about one callable
/// declaration: how many arguments it accepts, in both the legacy flat and the
/// required/total/repeated spelling, and the fq name of the type it returns.
///
/// Pure data over [`CallableArity`], so it sits beside it rather than in the
/// analysis-side index that builds it; the language crates that read the facts
/// through a narrow accessor need the shape, not the index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallableFacts {
    pub arity: Option<usize>,
    pub callable_arity: Option<CallableArity>,
    pub return_type_fqn: Option<String>,
    pub is_function: bool,
}

/// Source classification of a class-like declaration. Absence in metadata means
/// the producer did not publish the classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClassLikeKind {
    Class,
    Interface,
    Struct,
    Enum,
}

impl ClassLikeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Class => "class",
            Self::Interface => "interface",
            Self::Struct => "struct",
            Self::Enum => "enum",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "class" => Some(Self::Class),
            "interface" => Some(Self::Interface),
            "struct" => Some(Self::Struct),
            "enum" => Some(Self::Enum),
            _ => None,
        }
    }
}

impl ParameterMetadata {
    /// Parameter metadata with source positions removed for read-key hashing.
    pub fn without_source_positions(&self) -> Self {
        let mut parameter = self.clone();
        parameter.start_byte = 0;
        parameter.end_byte = 0;
        parameter
    }

    /// Locate ordered parameter labels inside their rendered parameter text.
    pub fn from_signature_labels<'a>(
        signature: &str,
        parameter_text: &str,
        labels: impl IntoIterator<Item = &'a str>,
    ) -> Vec<Self> {
        let Some(parameters_start) = signature.find(parameter_text) else {
            return Vec::new();
        };
        let parameters_end = parameters_start + parameter_text.len();
        let mut search_start = parameters_start;
        labels
            .into_iter()
            .filter_map(|label| {
                if label.is_empty() || search_start > parameters_end {
                    return None;
                }
                let haystack = signature.get(search_start..parameters_end)?;
                let relative_start = haystack.find(label)?;
                let start_byte = search_start + relative_start;
                let end_byte = start_byte + label.len();
                search_start = end_byte;
                Some(Self::new(label, start_byte, end_byte))
            })
            .collect()
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn new(label: impl Into<String>, start_byte: usize, end_byte: usize) -> Self {
        Self {
            label: label.into(),
            name: None,
            start_byte,
            end_byte,
        }
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn start_byte(&self) -> usize {
        self.start_byte
    }

    pub fn end_byte(&self) -> usize {
        self.end_byte
    }
}

/// Linkage carried by callable declaration metadata when the language makes
/// cross-file symbol identity explicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallableLinkage {
    External,
    Internal,
}

impl CallableLinkage {
    /// The spelling this variant is stored as in
    /// `unit_signature_metadata.callable_linkage`. The store decoder rejects
    /// unknown labels as corruption.
    pub const fn label(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Internal => "internal",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "external" => Some(Self::External),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// Linkage carried by C++ global-field metadata.
///
/// C++ `const` and `constexpr` fields are internal unless an exact peer is
/// explicitly external. Consumers must inspect those peers before they treat
/// this variant as internal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CppFieldLinkage {
    External,
    Internal,
    InternalUnlessExternalPeer,
}

impl CppFieldLinkage {
    /// The spelling this variant is stored as in
    /// `unit_signature_metadata.cpp_field_linkage`. The store decoder rejects
    /// unknown labels as corruption.
    pub const fn label(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Internal => "internal",
            Self::InternalUnlessExternalPeer => "internal_unless_external_peer",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "external" => Some(Self::External),
            "internal" => Some(Self::Internal),
            "internal_unless_external_peer" => Some(Self::InternalUnlessExternalPeer),
            _ => None,
        }
    }
}

/// Whether one callable declaration proves that runtime dispatch is closed.
///
/// Signature metadata carries this declaration-side fact so bounded query
/// layers can reason about dispatch without reparsing or rematerializing the
/// target file. Languages that have not published the fact leave it absent,
/// which callers must treat conservatively.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DispatchExtensibility {
    #[default]
    Open,
    Closed,
}

impl DispatchExtensibility {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "open" => Some(Self::Open),
            "closed" => Some(Self::Closed),
            _ => None,
        }
    }
}

/// Source-owned Java type construction shape, independent of native routing
/// eligibility and of explicit callable constructor metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JavaTypeConstructorShape {
    /// This type has no implicit ordinary-class constructor.
    NoImplicit,
    /// An ordinary class has no explicit constructor and accepts zero arguments.
    Default,
    /// The record's canonical owner shape. Readers prefer applicable explicit
    /// constructors before using this owner-level fallback.
    RecordCanonical(CallableArity),
}

/// Which member of the override-modifier family one callable declaration
/// states about itself.
///
/// The variants are mutually exclusive because the languages that have them
/// make them so: C# rejects `virtual override`, `new override`, and
/// `abstract virtual` alike, and Kotlin and Scala spell at most one of `open`,
/// `abstract`, and `override`. Recording one value rather than a bag of flags
/// is therefore a statement about the language, not a compression of it.
///
/// `NotDeclared` is a positive record: the adapter read the declaration's
/// modifier nodes and none of them belongs to this family. That is a different
/// fact from the field being absent, which means nobody looked. Method
/// families depend on the difference: a C# member that declares no `override`
/// *hides* the base member (compiler warning CS0108), while a member whose
/// modifiers were never read proves nothing either way (#1721).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallableOverrideModifier {
    /// The adapter read the modifier nodes and found none of this family.
    NotDeclared,
    /// C# `virtual`, Kotlin/Scala `open`: this member may be overridden.
    Virtual,
    /// The member has no body and must be supplied by a subtype.
    Abstract,
    /// This member redefines an inherited one.
    Override,
    /// C# `new`: this member hides an inherited one instead of overriding it.
    Hiding,
}

impl CallableOverrideModifier {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotDeclared => "not_declared",
            Self::Virtual => "virtual",
            Self::Abstract => "abstract",
            Self::Override => "override",
            Self::Hiding => "hiding",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "not_declared" => Some(Self::NotDeclared),
            "virtual" => Some(Self::Virtual),
            "abstract" => Some(Self::Abstract),
            "override" => Some(Self::Override),
            "hiding" => Some(Self::Hiding),
            _ => None,
        }
    }

    /// Whether a member carrying this modifier can be the *base* of an
    /// override edge in a language that requires the base to opt in.
    pub const fn is_overridable(self) -> bool {
        matches!(self, Self::Virtual | Self::Abstract | Self::Override)
    }
}

/// Whether a callable signature row must carry structural overload identity.
pub fn requires_overload_discriminator(language: &str, unit: &CodeUnit) -> bool {
    unit.is_callable() && matches!(language, "java" | "kotlin" | "scala" | "csharp" | "cpp")
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SignatureMetadata {
    label: String,
    parameters: Vec<ParameterMetadata>,
    #[serde(default)]
    return_type_text: Option<String>,
    #[serde(default)]
    return_type_identity: Option<StructuredTypeIdentity>,
    /// One optional structured identity per declared result, in declaration
    /// order, for a callable that declares more than one.
    ///
    /// `return_type_identity` holds a single identity and therefore cannot
    /// describe `func f() (T, error)`. Languages that can declare several
    /// results publish them here in declaration order; everything else leaves
    /// it empty and keeps using the single field. An entry is `None` where a
    /// declared result could not be typed. Read it through
    /// [`Self::result_type_identity`], which falls back so that ordinal zero
    /// answers the same for both shapes.
    #[serde(default)]
    result_type_identities: Vec<Option<StructuredTypeIdentity>>,
    /// One structured identity per declared parameter, in declaration order.
    ///
    /// A consumer deciding whether binding a parameter preserves the caller's
    /// object identity cannot answer from `parameters`, which records a label
    /// and a byte range: a language that copies arguments distinguishes `*T`
    /// from `T`, and only the structured shape carries that. An entry is
    /// `None` where the adapter read a parameter but could not type it, and
    /// the whole list is empty where no adapter recorded types at all, which
    /// is distinct from recording that none are pointers.
    #[serde(default)]
    parameter_type_identities: Vec<Option<StructuredTypeIdentity>>,
    /// The declared type's structured right-hand side, such as the
    /// `[256]*operation` in `type JumpTable [256]*operation`.
    ///
    /// This is distinct from a callable or field return type and from an
    /// embedded supertype. Consumers use it to retain container shape through
    /// a named type without accidentally treating its element as inheritance.
    #[serde(default)]
    underlying_type_identity: Option<StructuredTypeIdentity>,
    #[serde(default)]
    declaration_only: bool,
    #[serde(default)]
    callable_arity: Option<CallableArity>,
    #[serde(default)]
    type_parameters: Vec<String>,
    /// Whether the adapter that produced this metadata actually read the
    /// declaration's type-parameter list.
    ///
    /// An empty `type_parameters` alone cannot say whether the declaration is
    /// nongeneric or whether nobody looked, and a consumer that projects a
    /// declaration's generic arity must not confuse the two: a recorded
    /// absence is `Some(0)`, an unread list is `None`. Set only by
    /// [`Self::with_recorded_type_parameters`].
    #[serde(default)]
    type_parameters_recorded: bool,
    #[serde(default)]
    bare_return_type_parameter: Option<String>,
    #[serde(default)]
    callable_linkage: Option<CallableLinkage>,
    #[serde(default)]
    dispatch_extensibility: Option<DispatchExtensibility>,
    #[serde(default)]
    extension_receiver_type: Option<String>,
    #[serde(default)]
    extension_receiver_type_identity: Option<StructuredTypeIdentity>,
    #[serde(default)]
    extension_receiver_is_unconstrained_type_parameter: bool,
    #[serde(default)]
    field_is_static: bool,
    #[serde(default)]
    field_is_final: bool,
    #[serde(default)]
    field_has_initializer: bool,
    #[serde(default)]
    cpp_field_linkage: Option<CppFieldLinkage>,
    /// Whether this class-like declaration is a Kotlin `companion object`.
    ///
    /// A companion and an ordinary nested `object` are both nested classes, and
    /// the `Companion` default name is a name-resolution rule a source file is
    /// free to override, so companion-ness cannot be read off the declaration's
    /// identity. Publishing it here is what lets a consumer ask "are this
    /// owner's members reachable through the enclosing class's own name?"
    /// without re-parsing the declaring file — the question the whole-workspace
    /// usage-edge builder asks once per callee owner.
    #[serde(default)]
    companion_object: bool,
    /// Whether this callable declares the `static` modifier, read from the
    /// declaration's modifier nodes rather than from its rendered header.
    ///
    /// A language that does not publish the fact leaves it `false`, which is
    /// why [`Self::callable_modifiers_recorded`] exists: a consumer that must
    /// distinguish "not static" from "nobody looked" reads that flag first.
    #[serde(default)]
    callable_is_static: bool,
    /// Whether this callable is a constructor rather than a method.
    #[serde(default)]
    callable_is_constructor: bool,
    /// The visibility the callable declares. `Unknown` when the adapter did
    /// not read modifiers at all.
    #[serde(default)]
    callable_declared_visibility: Option<DeclaredVisibility>,
    /// Whether the adapter that produced this metadata actually inspected the
    /// callable's modifier nodes. Absent modifiers and unread modifiers are
    /// different answers, and an override rule must not confuse them.
    #[serde(default)]
    callable_modifiers_recorded: bool,
    /// The declared parameter types of this callable, in order, exactly as the
    /// declaration's parameter `type` nodes spell them (array dimensions and
    /// varargs folded in). `None` means the adapter records no per-parameter
    /// type at all; `Some(vec![])` means a proven-empty parameter list.
    ///
    /// These are source spellings, not resolved or erased types: two equal
    /// spellings in files with different imports are not proof of the same
    /// type. Consumers must treat this as a discriminator inside an already
    /// bounded candidate set, never as an identity.
    #[serde(default)]
    callable_parameter_types: Option<Vec<String>>,
    /// Whether the declaration carries a `native`-style modifier: the callable
    /// is declared here and implemented outside every source this workspace
    /// can read.
    ///
    /// A body-less declaration alone does not answer this. An abstract method,
    /// an interface method, and a native method all produce no body, and a
    /// consumer that must not guess past the boundary needs to tell them
    /// apart. Only meaningful when [`Self::callable_modifiers_recorded`] is
    /// true.
    #[serde(default)]
    callable_is_native: bool,
    /// Whether this class-like declaration is an interface.
    #[serde(default)]
    class_like_is_interface: bool,
    #[serde(default)]
    class_like_kind: Option<ClassLikeKind>,
    /// Which override-family modifier this callable declaration states.
    ///
    /// `None` means the adapter never read the declaration's modifier nodes
    /// for this family; `Some(CallableOverrideModifier::NotDeclared)` means it
    /// read them and the declaration states none. Method families read this to
    /// tell overriding from hiding (#1721).
    #[serde(default)]
    callable_override_modifier: Option<CallableOverrideModifier>,
    #[serde(default)]
    overload_discriminator: Option<[u8; 32]>,
    /// Whether this nested class-like declaration holds no enclosing instance.
    ///
    /// Java sets it for an explicitly or implicitly `static` member type, and
    /// uses it to decide whether an unqualified reference in a nested class can
    /// reach an instance member of an enclosing class. C# sets it for a
    /// `static class`. Kotlin sets it for every nested class-like declaration
    /// except an `inner class`: a nested `class`, `interface`, `enum class` or
    /// `annotation class` without `inner`, and every nested `object` and
    /// `companion object`. Such a Kotlin declaration sees neither the
    /// enclosing instance nor the enclosing class's type parameters, so a
    /// nested Kotlin class with this flag unset is an `inner class`. A
    /// top-level declaration never sets it.
    #[serde(default)]
    class_like_is_static: bool,
    /// Whether a Java class-like declaration has the sealed modifier.
    #[serde(default)]
    class_like_is_sealed: bool,
    /// None means this row does not publish Java type construction shape.
    /// It is not proof that the type has no implicit constructor.
    #[serde(default)]
    java_type_constructor_shape: Option<JavaTypeConstructorShape>,
}

impl SignatureMetadata {
    /// Allocator-accurate retained size (inline + owned heap buffers).
    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        use crate::hash::allocated_vec_slot_bytes;
        let opt_str = |value: &Option<String>| {
            value
                .as_ref()
                .map_or(0, |text| allocation_size(text.capacity()))
        };
        let str_vec = |values: &Vec<String>| {
            allocated_vec_slot_bytes(values).saturating_add(
                values
                    .iter()
                    .map(|text| allocation_size(text.capacity()))
                    .fold(0usize, usize::saturating_add),
            )
        };
        let opt_type_id = |identity: &Option<StructuredTypeIdentity>| {
            identity
                .as_ref()
                .map_or(0, StructuredTypeIdentity::estimated_retained_bytes)
        };
        std::mem::size_of::<Self>()
            .saturating_add(allocation_size(self.label.capacity()))
            .saturating_add(allocated_vec_slot_bytes(&self.parameters))
            .saturating_add(
                self.parameters
                    .iter()
                    .map(|param| {
                        param
                            .estimated_retained_bytes()
                            .saturating_sub(std::mem::size_of::<ParameterMetadata>())
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(opt_str(&self.return_type_text))
            .saturating_add(opt_type_id(&self.return_type_identity))
            .saturating_add(allocated_vec_slot_bytes(&self.result_type_identities))
            .saturating_add(
                self.result_type_identities
                    .iter()
                    .map(opt_type_id)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(allocated_vec_slot_bytes(&self.parameter_type_identities))
            .saturating_add(
                self.parameter_type_identities
                    .iter()
                    .map(opt_type_id)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(opt_type_id(&self.underlying_type_identity))
            .saturating_add(str_vec(&self.type_parameters))
            .saturating_add(opt_str(&self.bare_return_type_parameter))
            .saturating_add(opt_str(&self.extension_receiver_type))
            .saturating_add(opt_type_id(&self.extension_receiver_type_identity))
            .saturating_add(self.callable_parameter_types.as_ref().map_or(0, str_vec))
    }
}

impl crate::retention_budget::RetainedBytes for SignatureMetadata {
    fn retained_bytes(&self) -> usize {
        self.estimated_retained_bytes()
    }
}

/// A parser-derived nominal type name, including the lexical scope in which an
/// unqualified path was written. Keeping these components structured lets
/// bounded consumers resolve persisted signatures without reparsing rendered
/// source text.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct StructuredTypeName {
    path: Vec<String>,
    lexical_scope: Vec<String>,
    absolute: bool,
}

const MAX_STRUCTURED_TYPE_NAME_COMPONENTS: usize = 1_024;
const MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES: usize = 1 << 20;
pub(crate) const MAX_STRUCTURED_TYPE_IDENTITY_NODES: usize = 20_000;
const MAX_STRUCTURED_TYPE_IDENTITY_EDGES: usize = 40_000;
/// The largest a single stored signature-metadata text or JSON column may be.
///
/// Enforced by CHECK constraints in
/// `crates/bifrost-core/migrations/cache/current-schema.sql`,
/// which spells the value as the literal 8388608 because a checked-in SQL file
/// cannot interpolate a Rust constant. A const assertion in
/// `crates/bifrost-core/src/cache_db.rs` keeps the two equal.
pub const MAX_SIGNATURE_METADATA_COLUMN_BYTES: usize = 8 << 20;

struct BoundedStructuredTypeNameComponentsSeed {
    max_components: usize,
    max_string_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedStructuredTypeNameComponentsSeed {
    type Value = Vec<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ComponentsVisitor {
            max_components: usize,
            max_string_bytes: usize,
        }

        impl<'de> Visitor<'de> for ComponentsVisitor {
            type Value = Vec<String>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "at most {} structured type-name components totaling at most {} bytes",
                    self.max_components, self.max_string_bytes
                )
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                if sequence
                    .size_hint()
                    .is_some_and(|size| size > self.max_components)
                {
                    return Err(serde::de::Error::custom(
                        "structured type name exceeds the component cap",
                    ));
                }
                let mut components = Vec::with_capacity(
                    sequence
                        .size_hint()
                        .unwrap_or_default()
                        .min(self.max_components),
                );
                let mut remaining_string_bytes = self.max_string_bytes;
                loop {
                    if components.len() == self.max_components {
                        if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                            return Err(serde::de::Error::custom(
                                "structured type name exceeds the component cap",
                            ));
                        }
                        break;
                    }
                    let component =
                        sequence.next_element_seed(BoundedStructuredTypeStringSeed {
                            max_bytes: remaining_string_bytes,
                        })?;
                    let Some(component) = component else {
                        break;
                    };
                    remaining_string_bytes = remaining_string_bytes
                        .checked_sub(component.len())
                        .ok_or_else(|| {
                            serde::de::Error::custom(
                                "structured type name exceeds the string-byte cap",
                            )
                        })?;
                    components.push(component);
                }
                Ok(components)
            }
        }

        deserializer.deserialize_seq(ComponentsVisitor {
            max_components: self.max_components,
            max_string_bytes: self.max_string_bytes,
        })
    }
}

struct BoundedStructuredTypeStringSeed {
    max_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedStructuredTypeStringSeed {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StringVisitor {
            max_bytes: usize,
        }

        impl<'de> Visitor<'de> for StringVisitor {
            type Value = String;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "a structured type-name component no longer than {} bytes",
                    self.max_bytes
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value.len() > self.max_bytes {
                    return Err(E::custom(
                        "structured type name exceeds the string-byte cap",
                    ));
                }
                Ok(value.to_owned())
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value.len() > self.max_bytes {
                    return Err(E::custom(
                        "structured type name exceeds the string-byte cap",
                    ));
                }
                Ok(value)
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                if sequence
                    .size_hint()
                    .is_some_and(|size| size > self.max_bytes)
                {
                    return Err(serde::de::Error::custom(
                        "structured type name exceeds the string-byte cap",
                    ));
                }
                let mut bytes = Vec::with_capacity(
                    sequence.size_hint().unwrap_or_default().min(self.max_bytes),
                );
                while let Some(byte) = sequence.next_element()? {
                    if bytes.len() == self.max_bytes {
                        return Err(serde::de::Error::custom(
                            "structured type name exceeds the string-byte cap",
                        ));
                    }
                    bytes.push(byte);
                }
                String::from_utf8(bytes).map_err(serde::de::Error::custom)
            }
        }

        let visitor = StringVisitor {
            max_bytes: self.max_bytes,
        };
        if deserializer.is_human_readable() {
            deserializer.deserialize_string(visitor)
        } else {
            // Bincode encodes strings and byte sequences identically. Reading
            // the component as a sequence exposes its length hint before a
            // buffer is allocated while preserving the existing wire format.
            deserializer.deserialize_seq(visitor)
        }
    }
}

enum StructuredTypeNameField {
    Path,
    LexicalScope,
    Absolute,
}

impl<'de> Deserialize<'de> for StructuredTypeNameField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FieldVisitor;

        impl Visitor<'_> for FieldVisitor {
            type Value = StructuredTypeNameField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a structured type-name field")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match value {
                    "path" => Ok(StructuredTypeNameField::Path),
                    "lexical_scope" => Ok(StructuredTypeNameField::LexicalScope),
                    "absolute" => Ok(StructuredTypeNameField::Absolute),
                    _ => Err(E::unknown_field(
                        value,
                        &["path", "lexical_scope", "absolute"],
                    )),
                }
            }
        }

        deserializer.deserialize_identifier(FieldVisitor)
    }
}

impl<'de> Deserialize<'de> for StructuredTypeName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct NameVisitor;

        impl<'de> Visitor<'de> for NameVisitor {
            type Value = StructuredTypeName;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded structured type name")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let path = sequence
                    .next_element_seed(BoundedStructuredTypeNameComponentsSeed {
                        max_components: MAX_STRUCTURED_TYPE_NAME_COMPONENTS,
                        max_string_bytes: MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES,
                    })?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
                let remaining_components = MAX_STRUCTURED_TYPE_NAME_COMPONENTS
                    .checked_sub(path.len())
                    .ok_or_else(|| {
                        serde::de::Error::custom("structured type name exceeds the component cap")
                    })?;
                let path_string_bytes = path.iter().try_fold(0usize, |total, component| {
                    total.checked_add(component.len())
                });
                let remaining_string_bytes = path_string_bytes
                    .and_then(|used| MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES.checked_sub(used))
                    .ok_or_else(|| {
                        serde::de::Error::custom("structured type name exceeds the string-byte cap")
                    })?;
                let lexical_scope = sequence
                    .next_element_seed(BoundedStructuredTypeNameComponentsSeed {
                        max_components: remaining_components,
                        max_string_bytes: remaining_string_bytes,
                    })?
                    .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
                let absolute = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
                StructuredTypeName::new(path, lexical_scope, absolute)
                    .ok_or_else(|| serde::de::Error::custom("invalid structured type name"))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut path = None;
                let mut lexical_scope = None;
                let mut absolute = None;
                while let Some(field) = map.next_key()? {
                    match field {
                        StructuredTypeNameField::Path => {
                            if path.is_some() {
                                return Err(serde::de::Error::duplicate_field("path"));
                            }
                            path = Some(map.next_value_seed(
                                BoundedStructuredTypeNameComponentsSeed {
                                    max_components: MAX_STRUCTURED_TYPE_NAME_COMPONENTS,
                                    max_string_bytes: MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES,
                                },
                            )?);
                        }
                        StructuredTypeNameField::LexicalScope => {
                            if lexical_scope.is_some() {
                                return Err(serde::de::Error::duplicate_field("lexical_scope"));
                            }
                            lexical_scope = Some(map.next_value_seed(
                                BoundedStructuredTypeNameComponentsSeed {
                                    max_components: MAX_STRUCTURED_TYPE_NAME_COMPONENTS,
                                    max_string_bytes: MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES,
                                },
                            )?);
                        }
                        StructuredTypeNameField::Absolute => {
                            if absolute.is_some() {
                                return Err(serde::de::Error::duplicate_field("absolute"));
                            }
                            absolute = Some(map.next_value()?);
                        }
                    }
                }
                let path = path.ok_or_else(|| serde::de::Error::missing_field("path"))?;
                let lexical_scope = lexical_scope
                    .ok_or_else(|| serde::de::Error::missing_field("lexical_scope"))?;
                let absolute =
                    absolute.ok_or_else(|| serde::de::Error::missing_field("absolute"))?;
                StructuredTypeName::new(path, lexical_scope, absolute)
                    .ok_or_else(|| serde::de::Error::custom("invalid structured type name"))
            }
        }

        deserializer.deserialize_struct(
            "StructuredTypeName",
            &["path", "lexical_scope", "absolute"],
            NameVisitor,
        )
    }
}

impl StructuredTypeName {
    pub fn new(path: Vec<String>, lexical_scope: Vec<String>, absolute: bool) -> Option<Self> {
        let name = Self {
            path,
            lexical_scope,
            absolute,
        };
        if !name.is_valid() {
            return None;
        }
        Some(name)
    }

    pub fn path(&self) -> &[String] {
        &self.path
    }

    pub fn lexical_scope(&self) -> &[String] {
        &self.lexical_scope
    }

    pub const fn is_absolute(&self) -> bool {
        self.absolute
    }

    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        use crate::hash::allocated_vec_slot_bytes;
        let vec_str = |values: &Vec<String>| {
            allocated_vec_slot_bytes(values).saturating_add(
                values
                    .iter()
                    .map(|text| allocation_size(text.capacity()))
                    .fold(0usize, usize::saturating_add),
            )
        };
        vec_str(&self.path).saturating_add(vec_str(&self.lexical_scope))
    }

    fn is_valid(&self) -> bool {
        let Some(component_count) = self.path.len().checked_add(self.lexical_scope.len()) else {
            return false;
        };
        let Some(string_bytes) = self
            .path
            .iter()
            .chain(&self.lexical_scope)
            .try_fold(0usize, |total, component| {
                total.checked_add(component.len())
            })
        else {
            return false;
        };
        !self.path.is_empty()
            && !self
                .path
                .iter()
                .chain(&self.lexical_scope)
                .any(String::is_empty)
            && component_count <= MAX_STRUCTURED_TYPE_NAME_COMPONENTS
            && string_bytes <= MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES
    }
}

/// Stable index into a [`StructuredTypeIdentity`] arena.
///
/// Nodes are appended after their children, so every edge points to a smaller
/// index. That invariant makes malformed persisted values fail closed and
/// keeps every traversal iterative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StructuredTypeNodeId(u32);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
enum StructuredTypeNode {
    Named(StructuredTypeName),
    Pointer(StructuredTypeNodeId),
    Reference(StructuredTypeNodeId),
    Array(StructuredTypeNodeId),
    Slice(StructuredTypeNodeId),
    Map {
        key: StructuredTypeNodeId,
        value: StructuredTypeNodeId,
    },
    Generic {
        base: StructuredTypeNodeId,
        arguments: Vec<StructuredTypeNodeId>,
    },
    // Keep this appended so the bincode discriminants of existing structured
    // identities remain stable when the C++ rvalue-reference shape is added.
    RvalueReference(StructuredTypeNodeId),
    // Keep new language-specific leaves appended so existing bincode
    // discriminants remain stable. This is the exact Go `interface{}` shape;
    // unsupported or unknown interfaces do not use this node.
    EmptyInterface,
}

/// A read-only view of one [`StructuredTypeIdentity`] arena node.
///
/// The arena's node type stays private so that its invariants - children below
/// their parent, bounded resources - cannot be bypassed by construction. This
/// view publishes the same shape for reading, with child edges as ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredTypeNodeView<'a> {
    Named(&'a StructuredTypeName),
    Pointer(StructuredTypeNodeId),
    Reference(StructuredTypeNodeId),
    RvalueReference(StructuredTypeNodeId),
    EmptyInterface,
    Array(StructuredTypeNodeId),
    Slice(StructuredTypeNodeId),
    Map {
        key: StructuredTypeNodeId,
        value: StructuredTypeNodeId,
    },
    Generic {
        base: StructuredTypeNodeId,
        arguments: &'a [StructuredTypeNodeId],
    },
}

#[derive(Deserialize)]
enum StructuredTypeNodeWire {
    Named(StructuredTypeName),
    Pointer(StructuredTypeNodeId),
    Reference(StructuredTypeNodeId),
    Array(StructuredTypeNodeId),
    Slice(StructuredTypeNodeId),
    Map {
        key: StructuredTypeNodeId,
        value: StructuredTypeNodeId,
    },
    Generic {
        base: StructuredTypeNodeId,
        arguments: BoundedStructuredTypeNodeIds,
    },
    RvalueReference(StructuredTypeNodeId),
    EmptyInterface,
}

struct BoundedStructuredTypeNodeIds(Vec<StructuredTypeNodeId>);

impl<'de> Deserialize<'de> for BoundedStructuredTypeNodeIds {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct NodeIdsVisitor;

        impl<'de> Visitor<'de> for NodeIdsVisitor {
            type Value = BoundedStructuredTypeNodeIds;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "at most {MAX_STRUCTURED_TYPE_IDENTITY_EDGES} generic type arguments"
                )
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                if sequence
                    .size_hint()
                    .is_some_and(|size| size > MAX_STRUCTURED_TYPE_IDENTITY_EDGES)
                {
                    return Err(serde::de::Error::custom(
                        "structured type identity exceeds the edge cap",
                    ));
                }
                let mut ids = Vec::with_capacity(
                    sequence
                        .size_hint()
                        .unwrap_or_default()
                        .min(MAX_STRUCTURED_TYPE_IDENTITY_EDGES),
                );
                while let Some(id) = sequence.next_element()? {
                    if ids.len() == MAX_STRUCTURED_TYPE_IDENTITY_EDGES {
                        return Err(serde::de::Error::custom(
                            "structured type identity exceeds the edge cap",
                        ));
                    }
                    ids.push(id);
                }
                Ok(BoundedStructuredTypeNodeIds(ids))
            }
        }

        deserializer.deserialize_seq(NodeIdsVisitor)
    }
}

impl<'de> Deserialize<'de> for StructuredTypeNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match StructuredTypeNodeWire::deserialize(deserializer)? {
            StructuredTypeNodeWire::Named(name) => Self::Named(name),
            StructuredTypeNodeWire::Pointer(inner) => Self::Pointer(inner),
            StructuredTypeNodeWire::Reference(inner) => Self::Reference(inner),
            StructuredTypeNodeWire::RvalueReference(inner) => Self::RvalueReference(inner),
            StructuredTypeNodeWire::EmptyInterface => Self::EmptyInterface,
            StructuredTypeNodeWire::Array(inner) => Self::Array(inner),
            StructuredTypeNodeWire::Slice(inner) => Self::Slice(inner),
            StructuredTypeNodeWire::Map { key, value } => Self::Map { key, value },
            StructuredTypeNodeWire::Generic { base, arguments } => Self::Generic {
                base,
                arguments: arguments.0,
            },
        })
    }
}

/// A language-neutral, parser-derived type shape suitable for persisted
/// signature metadata.
///
/// The shape is stored as a flat post-order arena rather than recursively
/// boxed nodes. Source can contain very deeply nested types, and ordinary
/// operations such as cloning, comparing, hashing, serializing, deserializing
/// and dropping those values must not consume the Rust call stack.
#[derive(Debug, Clone, Serialize)]
pub struct StructuredTypeIdentity {
    nodes: Vec<StructuredTypeNode>,
    root: StructuredTypeNodeId,
    #[serde(skip)]
    edge_count: usize,
    #[serde(skip)]
    string_bytes: usize,
}

#[derive(Serialize, Deserialize)]
struct StructuredTypeIdentityWire {
    nodes: BoundedStructuredTypeNodes,
    root: StructuredTypeNodeId,
}

#[derive(PartialEq, Eq, Hash)]
enum CanonicalStructuredTypeNode {
    Named(StructuredTypeName),
    Pointer(u32),
    Reference(u32),
    RvalueReference(u32),
    EmptyInterface,
    Array(u32),
    Slice(u32),
    Map { key: u32, value: u32 },
    Generic { base: u32, arguments: Vec<u32> },
}

#[derive(Clone, Copy)]
enum StructuredTypeTraversalFrame {
    Enter(StructuredTypeNodeId),
    Finish(StructuredTypeNodeId),
}

#[derive(Serialize)]
struct BoundedStructuredTypeNodes(Vec<StructuredTypeNode>);

impl<'de> Deserialize<'de> for BoundedStructuredTypeNodes {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct NodesVisitor;

        impl<'de> Visitor<'de> for NodesVisitor {
            type Value = BoundedStructuredTypeNodes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    formatter,
                    "at most {MAX_STRUCTURED_TYPE_IDENTITY_NODES} structured type nodes"
                )
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                if sequence
                    .size_hint()
                    .is_some_and(|size| size > MAX_STRUCTURED_TYPE_IDENTITY_NODES)
                {
                    return Err(serde::de::Error::custom(
                        "structured type identity exceeds the node cap",
                    ));
                }
                let mut nodes = Vec::with_capacity(
                    sequence
                        .size_hint()
                        .unwrap_or_default()
                        .min(MAX_STRUCTURED_TYPE_IDENTITY_NODES),
                );
                let mut edge_count = 0usize;
                let mut string_bytes = 0usize;
                while let Some(node) = sequence.next_element()? {
                    if nodes.len() == MAX_STRUCTURED_TYPE_IDENTITY_NODES {
                        return Err(serde::de::Error::custom(
                            "structured type identity exceeds the node cap",
                        ));
                    }
                    let Some((node_edges, node_string_bytes)) =
                        structured_type_node_resource_cost(&node)
                    else {
                        return Err(serde::de::Error::custom(
                            "structured type identity resource count overflow",
                        ));
                    };
                    edge_count = edge_count.checked_add(node_edges).ok_or_else(|| {
                        serde::de::Error::custom("structured type identity resource count overflow")
                    })?;
                    string_bytes =
                        string_bytes.checked_add(node_string_bytes).ok_or_else(|| {
                            serde::de::Error::custom(
                                "structured type identity resource count overflow",
                            )
                        })?;
                    if edge_count > MAX_STRUCTURED_TYPE_IDENTITY_EDGES {
                        return Err(serde::de::Error::custom(
                            "structured type identity exceeds the edge cap",
                        ));
                    }
                    if string_bytes > MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES {
                        return Err(serde::de::Error::custom(
                            "structured type identity exceeds the string-byte cap",
                        ));
                    }
                    nodes.push(node);
                }
                Ok(BoundedStructuredTypeNodes(nodes))
            }
        }

        deserializer.deserialize_seq(NodesVisitor)
    }
}

impl<'de> Deserialize<'de> for StructuredTypeIdentity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = StructuredTypeIdentityWire::deserialize(deserializer)?;
        let identity = Self {
            nodes: wire.nodes.0,
            root: wire.root,
            edge_count: 0,
            string_bytes: 0,
        };
        if !identity.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid flat structured type identity",
            ));
        }
        let Some((edge_count, string_bytes)) = identity.validated_resource_counts() else {
            return Err(serde::de::Error::custom(
                "invalid flat structured type identity",
            ));
        };
        Ok(Self {
            edge_count,
            string_bytes,
            ..identity
        })
    }
}

impl PartialEq for StructuredTypeIdentity {
    fn eq(&self, other: &Self) -> bool {
        let mut interner = HashMap::default();
        let mut visit = || true;
        let Some(left) = self.canonical_root_id_with(&mut interner, &mut visit) else {
            return false;
        };
        let Some(right) = other.canonical_root_id_with(&mut interner, &mut visit) else {
            return false;
        };
        left == right
    }
}

impl Eq for StructuredTypeIdentity {}

impl Hash for StructuredTypeIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Hash each unique reachable arena node once. Child hashes describe the
        // expanded structural shape, so shared and duplicated representations
        // retain identical hashes without expanding every path through a DAG.
        self.structural_digest().unwrap_or(u64::MAX).hash(state);
    }
}

impl StructuredTypeIdentity {
    fn node(&self, id: StructuredTypeNodeId) -> Option<&StructuredTypeNode> {
        self.nodes.get(id.0 as usize)
    }

    fn reachable_postorder_with(
        &self,
        visit: &mut impl FnMut() -> bool,
    ) -> Option<Vec<StructuredTypeNodeId>> {
        let mut scheduled = HashSet::default();
        let mut pending = vec![StructuredTypeTraversalFrame::Enter(self.root)];
        let mut postorder = Vec::new();
        while let Some(frame) = pending.pop() {
            match frame {
                StructuredTypeTraversalFrame::Enter(id) => {
                    if !scheduled.insert(id) {
                        continue;
                    }
                    if !visit() {
                        return None;
                    }
                    let node = self.node(id)?;
                    pending.push(StructuredTypeTraversalFrame::Finish(id));
                    match node {
                        StructuredTypeNode::Named(_) | StructuredTypeNode::EmptyInterface => {}
                        StructuredTypeNode::Pointer(inner)
                        | StructuredTypeNode::Reference(inner)
                        | StructuredTypeNode::RvalueReference(inner)
                        | StructuredTypeNode::Array(inner)
                        | StructuredTypeNode::Slice(inner) => {
                            pending.push(StructuredTypeTraversalFrame::Enter(*inner));
                        }
                        StructuredTypeNode::Map { key, value } => {
                            pending.push(StructuredTypeTraversalFrame::Enter(*value));
                            pending.push(StructuredTypeTraversalFrame::Enter(*key));
                        }
                        StructuredTypeNode::Generic { base, arguments } => {
                            pending.extend(
                                arguments
                                    .iter()
                                    .rev()
                                    .copied()
                                    .map(StructuredTypeTraversalFrame::Enter),
                            );
                            pending.push(StructuredTypeTraversalFrame::Enter(*base));
                        }
                    }
                }
                StructuredTypeTraversalFrame::Finish(id) => postorder.push(id),
            }
        }
        Some(postorder)
    }

    fn canonical_root_id_with(
        &self,
        interner: &mut HashMap<CanonicalStructuredTypeNode, u32>,
        visit: &mut impl FnMut() -> bool,
    ) -> Option<u32> {
        let mut canonical_ids: HashMap<StructuredTypeNodeId, u32> = HashMap::default();
        for id in self.reachable_postorder_with(visit)? {
            let node = match self.node(id)? {
                StructuredTypeNode::Named(name) => CanonicalStructuredTypeNode::Named(name.clone()),
                StructuredTypeNode::Pointer(inner) => {
                    CanonicalStructuredTypeNode::Pointer(*canonical_ids.get(inner)?)
                }
                StructuredTypeNode::Reference(inner) => {
                    CanonicalStructuredTypeNode::Reference(*canonical_ids.get(inner)?)
                }
                StructuredTypeNode::RvalueReference(inner) => {
                    CanonicalStructuredTypeNode::RvalueReference(*canonical_ids.get(inner)?)
                }
                StructuredTypeNode::EmptyInterface => CanonicalStructuredTypeNode::EmptyInterface,
                StructuredTypeNode::Array(inner) => {
                    CanonicalStructuredTypeNode::Array(*canonical_ids.get(inner)?)
                }
                StructuredTypeNode::Slice(inner) => {
                    CanonicalStructuredTypeNode::Slice(*canonical_ids.get(inner)?)
                }
                StructuredTypeNode::Map { key, value } => CanonicalStructuredTypeNode::Map {
                    key: *canonical_ids.get(key)?,
                    value: *canonical_ids.get(value)?,
                },
                StructuredTypeNode::Generic { base, arguments } => {
                    CanonicalStructuredTypeNode::Generic {
                        base: *canonical_ids.get(base)?,
                        arguments: arguments
                            .iter()
                            .map(|argument| canonical_ids.get(argument).copied())
                            .collect::<Option<Vec<_>>>()?,
                    }
                }
            };
            let next_id = u32::try_from(interner.len()).ok()?;
            let canonical_id = *interner.entry(node).or_insert(next_id);
            canonical_ids.insert(id, canonical_id);
        }
        canonical_ids.get(&self.root).copied()
    }

    fn structural_digest(&self) -> Option<u64> {
        let mut digests: HashMap<StructuredTypeNodeId, u64> = HashMap::default();
        let mut visit = || true;
        for id in self.reachable_postorder_with(&mut visit)? {
            let mut hasher = DefaultHasher::new();
            match self.node(id)? {
                StructuredTypeNode::Named(name) => {
                    0_u8.hash(&mut hasher);
                    name.hash(&mut hasher);
                }
                StructuredTypeNode::Pointer(inner) => {
                    1_u8.hash(&mut hasher);
                    digests.get(inner)?.hash(&mut hasher);
                }
                StructuredTypeNode::Reference(inner) => {
                    2_u8.hash(&mut hasher);
                    digests.get(inner)?.hash(&mut hasher);
                }
                StructuredTypeNode::RvalueReference(inner) => {
                    7_u8.hash(&mut hasher);
                    digests.get(inner)?.hash(&mut hasher);
                }
                StructuredTypeNode::EmptyInterface => {
                    8_u8.hash(&mut hasher);
                }
                StructuredTypeNode::Array(inner) => {
                    3_u8.hash(&mut hasher);
                    digests.get(inner)?.hash(&mut hasher);
                }
                StructuredTypeNode::Slice(inner) => {
                    4_u8.hash(&mut hasher);
                    digests.get(inner)?.hash(&mut hasher);
                }
                StructuredTypeNode::Map { key, value } => {
                    5_u8.hash(&mut hasher);
                    digests.get(key)?.hash(&mut hasher);
                    digests.get(value)?.hash(&mut hasher);
                }
                StructuredTypeNode::Generic { base, arguments } => {
                    6_u8.hash(&mut hasher);
                    digests.get(base)?.hash(&mut hasher);
                    arguments.len().hash(&mut hasher);
                    for argument in arguments {
                        digests.get(argument)?.hash(&mut hasher);
                    }
                }
            }
            digests.insert(id, hasher.finish());
        }
        digests.get(&self.root).copied()
    }

    fn is_valid(&self) -> bool {
        if self.node(self.root).is_none() || self.validated_resource_counts().is_none() {
            return false;
        }
        self.nodes.iter().enumerate().all(|(index, node)| {
            if let StructuredTypeNode::Named(name) = node
                && !name.is_valid()
            {
                return false;
            }
            let valid_child = |child: StructuredTypeNodeId| (child.0 as usize) < index;
            match node {
                StructuredTypeNode::Named(_) | StructuredTypeNode::EmptyInterface => true,
                StructuredTypeNode::Pointer(inner)
                | StructuredTypeNode::Reference(inner)
                | StructuredTypeNode::RvalueReference(inner)
                | StructuredTypeNode::Array(inner)
                | StructuredTypeNode::Slice(inner) => valid_child(*inner),
                StructuredTypeNode::Map { key, value } => valid_child(*key) && valid_child(*value),
                StructuredTypeNode::Generic { base, arguments } => {
                    valid_child(*base) && arguments.iter().copied().all(valid_child)
                }
            }
        })
    }

    /// The arena node the identity's shape starts from.
    ///
    /// Together with [`Self::view`] this is the whole read interface a consumer
    /// needs to translate a parser-derived type into another model, such as a
    /// semantic-pack type reference, without re-parsing source text. Children
    /// are handed back as ids rather than as borrowed subtrees so that the
    /// translation stays iterative on a deeply nested type.
    pub const fn root_id(&self) -> StructuredTypeNodeId {
        self.root
    }

    /// The shape of one arena node, or `None` when the id is not in this arena.
    pub fn view(&self, id: StructuredTypeNodeId) -> Option<StructuredTypeNodeView<'_>> {
        Some(match self.node(id)? {
            StructuredTypeNode::Named(name) => StructuredTypeNodeView::Named(name),
            StructuredTypeNode::Pointer(inner) => StructuredTypeNodeView::Pointer(*inner),
            StructuredTypeNode::Reference(inner) => StructuredTypeNodeView::Reference(*inner),
            StructuredTypeNode::RvalueReference(inner) => {
                StructuredTypeNodeView::RvalueReference(*inner)
            }
            StructuredTypeNode::EmptyInterface => StructuredTypeNodeView::EmptyInterface,
            StructuredTypeNode::Array(inner) => StructuredTypeNodeView::Array(*inner),
            StructuredTypeNode::Slice(inner) => StructuredTypeNodeView::Slice(*inner),
            StructuredTypeNode::Map { key, value } => StructuredTypeNodeView::Map {
                key: *key,
                value: *value,
            },
            StructuredTypeNode::Generic { base, arguments } => StructuredTypeNodeView::Generic {
                base: *base,
                arguments,
            },
        })
    }

    /// Heap storage owned by the flat type arena, excluding this value itself.
    pub fn estimated_retained_bytes(&self) -> usize {
        use crate::hash::allocated_vec_slot_bytes;
        allocated_vec_slot_bytes(&self.nodes).saturating_add(
            self.nodes
                .iter()
                .map(|node| match node {
                    StructuredTypeNode::Named(name) => name.estimated_retained_bytes(),
                    StructuredTypeNode::Generic { arguments, .. } => {
                        allocated_vec_slot_bytes(arguments)
                    }
                    _ => 0,
                })
                .fold(0usize, usize::saturating_add),
        )
    }

    pub fn nominal_name(&self) -> Option<&StructuredTypeName> {
        self.nominal_name_with(|| true)
    }

    /// Finds the nominal type while charging the caller once for every arena
    /// node inspected. A false `visit` result stops without returning partial
    /// evidence.
    pub fn nominal_name_with(
        &self,
        mut visit: impl FnMut() -> bool,
    ) -> Option<&StructuredTypeName> {
        let mut current = self.root;
        loop {
            if !visit() {
                return None;
            }
            match self.node(current)? {
                StructuredTypeNode::Named(name) => return Some(name),
                StructuredTypeNode::Pointer(inner)
                | StructuredTypeNode::Reference(inner)
                | StructuredTypeNode::RvalueReference(inner) => current = *inner,
                StructuredTypeNode::Generic { base, .. } => current = *base,
                StructuredTypeNode::Array(_)
                | StructuredTypeNode::Slice(_)
                | StructuredTypeNode::EmptyInterface
                | StructuredTypeNode::Map { .. } => return None,
            }
        }
    }

    /// Consumes an array, slice or map identity and selects its element/value
    /// node without cloning the arena.
    pub fn into_container_element_with(mut self, mut visit: impl FnMut() -> bool) -> Option<Self> {
        if !visit() {
            return None;
        }
        self.root = match self.node(self.root)? {
            StructuredTypeNode::Array(element) | StructuredTypeNode::Slice(element) => *element,
            StructuredTypeNode::Map { value, .. } => *value,
            _ => return None,
        };
        Some(self)
    }

    /// Consumes a generic identity with exactly one argument and selects that
    /// argument without cloning the arena.
    ///
    /// The identity itself does not claim that a one-argument generic is a
    /// collection. Language-specific callers make that semantic decision; this
    /// operation only provides the bounded structural projection.
    pub fn into_single_generic_argument_with(
        mut self,
        mut visit: impl FnMut() -> bool,
    ) -> Option<Self> {
        if !visit() {
            return None;
        }
        self.root = match self.node(self.root)? {
            StructuredTypeNode::Generic { arguments, .. } if arguments.len() == 1 => arguments[0],
            _ => return None,
        };
        Some(self)
    }

    /// Consumes a map identity and selects its key node without cloning the
    /// arena.
    pub fn into_map_key_with(mut self, mut visit: impl FnMut() -> bool) -> Option<Self> {
        if !visit() {
            return None;
        }
        self.root = match self.node(self.root)? {
            StructuredTypeNode::Map { key, .. } => *key,
            _ => return None,
        };
        Some(self)
    }

    /// Compares only the reachable type shapes, charging once for each node
    /// inspected in both identities.
    pub fn structurally_eq_with(
        &self,
        other: &Self,
        mut visit: impl FnMut() -> bool,
    ) -> Option<bool> {
        let mut interner = HashMap::default();
        let left = self.canonical_root_id_with(&mut interner, &mut visit)?;
        let right = other.canonical_root_id_with(&mut interner, &mut visit)?;
        Some(left == right)
    }

    pub fn is_pointer(&self) -> bool {
        matches!(self.node(self.root), Some(StructuredTypeNode::Pointer(_)))
    }

    pub fn is_reference(&self) -> bool {
        matches!(
            self.node(self.root),
            Some(StructuredTypeNode::Reference(_) | StructuredTypeNode::RvalueReference(_))
        )
    }

    pub fn is_array(&self) -> bool {
        matches!(self.node(self.root), Some(StructuredTypeNode::Array(_)))
    }

    pub fn is_slice(&self) -> bool {
        matches!(self.node(self.root), Some(StructuredTypeNode::Slice(_)))
    }

    pub fn is_map(&self) -> bool {
        matches!(self.node(self.root), Some(StructuredTypeNode::Map { .. }))
    }

    pub fn generic_argument_count(&self) -> Option<usize> {
        match self.node(self.root)? {
            StructuredTypeNode::Generic { arguments, .. } => Some(arguments.len()),
            _ => None,
        }
    }

    pub fn wrap_pointer(mut self) -> Option<Self> {
        self.root = self.push_node(StructuredTypeNode::Pointer(self.root))?;
        Some(self)
    }

    pub fn wrap_reference(mut self) -> Option<Self> {
        self.root = self.push_node(StructuredTypeNode::Reference(self.root))?;
        Some(self)
    }

    pub fn wrap_rvalue_reference(mut self) -> Option<Self> {
        self.root = self.push_node(StructuredTypeNode::RvalueReference(self.root))?;
        Some(self)
    }

    pub fn wrap_array(mut self) -> Option<Self> {
        self.root = self.push_node(StructuredTypeNode::Array(self.root))?;
        Some(self)
    }

    pub fn wrap_slice(mut self) -> Option<Self> {
        self.root = self.push_node(StructuredTypeNode::Slice(self.root))?;
        Some(self)
    }

    fn push_node(&mut self, node: StructuredTypeNode) -> Option<StructuredTypeNodeId> {
        push_structured_type_node(
            &mut self.nodes,
            &mut self.edge_count,
            &mut self.string_bytes,
            node,
        )
    }

    fn validated_resource_counts(&self) -> Option<(usize, usize)> {
        if self.nodes.len() > MAX_STRUCTURED_TYPE_IDENTITY_NODES {
            return None;
        }
        let mut edge_count = 0usize;
        let mut string_bytes = 0usize;
        for node in &self.nodes {
            let (node_edges, node_string_bytes) = structured_type_node_resource_cost(node)?;
            edge_count = edge_count.checked_add(node_edges)?;
            string_bytes = string_bytes.checked_add(node_string_bytes)?;
            if edge_count > MAX_STRUCTURED_TYPE_IDENTITY_EDGES
                || string_bytes > MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES
            {
                return None;
            }
        }
        Some((edge_count, string_bytes))
    }
}

/// Incremental constructor for a flat [`StructuredTypeIdentity`].
#[derive(Debug, Default)]
pub struct StructuredTypeIdentityBuilder {
    nodes: Vec<StructuredTypeNode>,
    edge_count: usize,
    string_bytes: usize,
}

impl StructuredTypeIdentityBuilder {
    pub fn named(&mut self, name: StructuredTypeName) -> Option<StructuredTypeNodeId> {
        self.push(StructuredTypeNode::Named(name))
    }

    /// Adds Go's exact empty-interface (`interface{}`) leaf shape.
    pub fn empty_interface(&mut self) -> Option<StructuredTypeNodeId> {
        self.push(StructuredTypeNode::EmptyInterface)
    }

    pub fn pointer(&mut self, inner: StructuredTypeNodeId) -> Option<StructuredTypeNodeId> {
        self.push_with_children(StructuredTypeNode::Pointer(inner), &[inner])
    }

    pub fn reference(&mut self, inner: StructuredTypeNodeId) -> Option<StructuredTypeNodeId> {
        self.push_with_children(StructuredTypeNode::Reference(inner), &[inner])
    }

    pub fn rvalue_reference(
        &mut self,
        inner: StructuredTypeNodeId,
    ) -> Option<StructuredTypeNodeId> {
        self.push_with_children(StructuredTypeNode::RvalueReference(inner), &[inner])
    }

    pub fn array(&mut self, inner: StructuredTypeNodeId) -> Option<StructuredTypeNodeId> {
        self.push_with_children(StructuredTypeNode::Array(inner), &[inner])
    }

    pub fn slice(&mut self, inner: StructuredTypeNodeId) -> Option<StructuredTypeNodeId> {
        self.push_with_children(StructuredTypeNode::Slice(inner), &[inner])
    }

    pub fn map(
        &mut self,
        key: StructuredTypeNodeId,
        value: StructuredTypeNodeId,
    ) -> Option<StructuredTypeNodeId> {
        self.push_with_children(StructuredTypeNode::Map { key, value }, &[key, value])
    }

    pub fn generic(
        &mut self,
        base: StructuredTypeNodeId,
        arguments: Vec<StructuredTypeNodeId>,
    ) -> Option<StructuredTypeNodeId> {
        if !self.contains(base) || !arguments.iter().copied().all(|id| self.contains(id)) {
            return None;
        }
        self.push(StructuredTypeNode::Generic { base, arguments })
    }

    pub fn finish(self, root: StructuredTypeNodeId) -> Option<StructuredTypeIdentity> {
        if !self.contains(root) {
            return None;
        }
        Some(StructuredTypeIdentity {
            nodes: self.nodes,
            root,
            edge_count: self.edge_count,
            string_bytes: self.string_bytes,
        })
    }

    fn push_with_children(
        &mut self,
        node: StructuredTypeNode,
        children: &[StructuredTypeNodeId],
    ) -> Option<StructuredTypeNodeId> {
        if !children.iter().copied().all(|id| self.contains(id)) {
            return None;
        }
        self.push(node)
    }

    fn push(&mut self, node: StructuredTypeNode) -> Option<StructuredTypeNodeId> {
        push_structured_type_node(
            &mut self.nodes,
            &mut self.edge_count,
            &mut self.string_bytes,
            node,
        )
    }

    fn contains(&self, id: StructuredTypeNodeId) -> bool {
        (id.0 as usize) < self.nodes.len()
    }
}

fn push_structured_type_node(
    nodes: &mut Vec<StructuredTypeNode>,
    current_edges: &mut usize,
    current_string_bytes: &mut usize,
    node: StructuredTypeNode,
) -> Option<StructuredTypeNodeId> {
    let (node_edges, node_string_bytes) = structured_type_node_resource_cost(&node)?;
    let edge_count = current_edges.checked_add(node_edges)?;
    let string_bytes = current_string_bytes.checked_add(node_string_bytes)?;
    if nodes.len() >= MAX_STRUCTURED_TYPE_IDENTITY_NODES
        || edge_count > MAX_STRUCTURED_TYPE_IDENTITY_EDGES
        || string_bytes > MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES
    {
        return None;
    }
    let id = StructuredTypeNodeId(u32::try_from(nodes.len()).ok()?);
    nodes.push(node);
    *current_edges = edge_count;
    *current_string_bytes = string_bytes;
    Some(id)
}

fn structured_type_node_resource_cost(node: &StructuredTypeNode) -> Option<(usize, usize)> {
    let edge_count = match node {
        StructuredTypeNode::Named(_) | StructuredTypeNode::EmptyInterface => 0,
        StructuredTypeNode::Pointer(_)
        | StructuredTypeNode::Reference(_)
        | StructuredTypeNode::RvalueReference(_)
        | StructuredTypeNode::Array(_)
        | StructuredTypeNode::Slice(_) => 1,
        StructuredTypeNode::Map { .. } => 2,
        StructuredTypeNode::Generic { arguments, .. } => arguments.len().checked_add(1)?,
    };
    let string_bytes = match node {
        StructuredTypeNode::Named(name) => name
            .path
            .iter()
            .chain(&name.lexical_scope)
            .try_fold(0usize, |total, component| {
                total.checked_add(component.len())
            })?,
        StructuredTypeNode::Pointer(_)
        | StructuredTypeNode::Reference(_)
        | StructuredTypeNode::RvalueReference(_)
        | StructuredTypeNode::EmptyInterface
        | StructuredTypeNode::Array(_)
        | StructuredTypeNode::Slice(_)
        | StructuredTypeNode::Map { .. }
        | StructuredTypeNode::Generic { .. } => 0,
    };
    Some((edge_count, string_bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CppTemplateParameterKind {
    Type,
    Value,
    Template,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CppTemplateExpression {
    pub text: String,
    pub term: CppTemplateTerm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CppTemplateTerm {
    Parameter(String),
    Atom {
        kind: String,
        text: String,
    },
    Node {
        kind: String,
        children: Vec<CppTemplateTerm>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CppTemplateParameterMetadata {
    pub name: String,
    pub kind: CppTemplateParameterKind,
    #[serde(default)]
    pub variadic: bool,
    pub default: Option<CppTemplateExpression>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CppTemplateAliasTargetMetadata {
    pub components: Vec<String>,
    pub global: bool,
    pub arguments: Option<Vec<CppTemplateExpression>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CppTemplateMetadata {
    pub primary_name: String,
    pub primary_fq_name: String,
    pub parameters: Vec<CppTemplateParameterMetadata>,
    pub specialization_arguments: Vec<CppTemplateExpression>,
    #[serde(default)]
    pub alias_target: Option<CppTemplateAliasTargetMetadata>,
}

impl CppTemplateMetadata {
    /// A primary template declares at least one template parameter and does
    /// not specialize its name. An explicit empty specialization has neither
    /// parameters nor specialization arguments, so argument-list emptiness
    /// alone cannot distinguish it from the primary.
    pub fn is_primary(&self) -> bool {
        !self.parameters.is_empty() && self.specialization_arguments.is_empty()
    }

    pub fn is_specialization(&self) -> bool {
        !self.is_primary()
    }
}

pub fn first_callable_arity(
    metadata: impl IntoIterator<Item = SignatureMetadata>,
) -> Option<CallableArity> {
    metadata
        .into_iter()
        .find_map(|metadata| metadata.callable_arity())
}

pub fn first_callable_parameter_types(
    metadata: impl IntoIterator<Item = SignatureMetadata>,
) -> Option<Vec<String>> {
    metadata
        .into_iter()
        .find_map(|metadata| metadata.callable_parameter_types().map(<[String]>::to_vec))
}

impl SignatureMetadata {
    /// Declaration-time digest of canonical overload type tokens.
    pub fn overload_discriminator(&self) -> Option<&[u8; 32]> {
        self.overload_discriminator.as_ref()
    }

    pub fn with_overload_discriminator(mut self, digest: Option<[u8; 32]>) -> Self {
        self.overload_discriminator = digest;
        self
    }

    pub fn new(label: impl Into<String>, parameters: Vec<ParameterMetadata>) -> Self {
        Self {
            label: label.into(),
            parameters,
            return_type_text: None,
            return_type_identity: None,
            result_type_identities: Vec::new(),
            parameter_type_identities: Vec::new(),
            underlying_type_identity: None,
            declaration_only: false,
            callable_arity: None,
            type_parameters: Vec::new(),
            type_parameters_recorded: false,
            bare_return_type_parameter: None,
            callable_linkage: None,
            dispatch_extensibility: None,
            extension_receiver_type: None,
            extension_receiver_type_identity: None,
            extension_receiver_is_unconstrained_type_parameter: false,
            field_is_static: false,
            field_is_final: false,
            field_has_initializer: false,
            cpp_field_linkage: None,
            companion_object: false,
            callable_is_static: false,
            callable_is_constructor: false,
            callable_declared_visibility: None,
            callable_modifiers_recorded: false,
            callable_parameter_types: None,
            callable_is_native: false,
            callable_override_modifier: None,
            overload_discriminator: None,
            class_like_is_interface: false,
            class_like_kind: None,
            class_like_is_static: false,
            class_like_is_sealed: false,
            java_type_constructor_shape: None,
        }
    }

    pub fn with_parameter_labels(label: impl Into<String>, labels: Vec<String>) -> Self {
        let label = label.into();
        let (params_start, params_end) = match label.find('(') {
            Some(open_paren) => (
                open_paren + 1,
                matching_close_paren(&label, open_paren).unwrap_or(label.len()),
            ),
            None => (0, label.len()),
        };
        let mut search_start = params_start;
        let parameters = labels
            .into_iter()
            .filter_map(|parameter_label| {
                if parameter_label.is_empty() || search_start > params_end {
                    return None;
                }
                let haystack = label.get(search_start..params_end)?;
                let relative_start = haystack.find(&parameter_label)?;
                let start_byte = search_start + relative_start;
                let end_byte = start_byte + parameter_label.len();
                search_start = end_byte;
                Some(ParameterMetadata::new(
                    parameter_label,
                    start_byte,
                    end_byte,
                ))
            })
            .collect();
        Self::new(label, parameters)
    }

    /// Record the modifier facts an adapter read from the declaration's own
    /// modifier nodes. Calling this is what makes
    /// [`Self::callable_modifiers_recorded`] true, so a consumer can tell a
    /// declared-absent modifier from an unread one.
    pub fn with_callable_modifiers(
        self,
        is_static: bool,
        is_constructor: bool,
        visibility: DeclaredVisibility,
    ) -> Self {
        self.with_persisted_callable_modifiers(is_static, is_constructor, Some(visibility), true)
    }

    /// Override only the source-owned visibility cell for a declaration.
    ///
    /// This is intentionally independent of the callable modifier flags:
    /// source visibility also covers declarations that have no native
    /// callable projection, and it must not turn an otherwise-unread metadata
    /// row into proof that callable modifiers were inspected.
    pub fn with_source_declared_visibility(mut self, visibility: DeclaredVisibility) -> Self {
        self.callable_declared_visibility = Some(visibility);
        self
    }

    /// Record that this callable is a constructor independently of ordinary
    /// declaration modifiers. Some languages represent constructor identity in
    /// the declaration shape rather than in a modifier list.
    pub fn with_callable_constructor(mut self) -> Self {
        self.callable_is_constructor = true;
        self
    }

    /// Restore the four callable modifier facts independently, as a store
    /// rehydrating a persisted row must.
    ///
    /// [`Self::with_callable_modifiers`] is the parser-side entry point:
    /// calling it *is* the statement that an adapter read the modifier nodes,
    /// so it cannot express a row where nobody looked. The persisted columns
    /// are independent, and a reader that reconstructed them through the
    /// parser-side builder would silently promote "unread" to "read" or drop a
    /// flag that no builder happens to set on its own today.
    pub fn with_persisted_callable_modifiers(
        mut self,
        is_static: bool,
        is_constructor: bool,
        visibility: Option<DeclaredVisibility>,
        modifiers_recorded: bool,
    ) -> Self {
        self.callable_is_static = is_static;
        self.callable_is_constructor = is_constructor;
        self.callable_declared_visibility = visibility;
        self.callable_modifiers_recorded = modifiers_recorded;
        self
    }

    /// Record the declaration's per-parameter type spellings, in order.
    pub fn with_callable_parameter_types(mut self, parameter_types: Vec<String>) -> Self {
        self.callable_parameter_types = Some(parameter_types);
        self
    }

    /// Record whether the declaration carries a `native`-style modifier.
    ///
    /// Pair this with [`Self::with_callable_modifiers`], which is what states
    /// that the adapter read the modifier nodes at all.
    pub fn with_callable_native(mut self, is_native: bool) -> Self {
        self.callable_is_native = is_native;
        self
    }

    /// Record which override-family modifier the declaration states.
    ///
    /// Pass `CallableOverrideModifier::NotDeclared` when the modifier nodes
    /// were read and state none of the family; that is what lets a consumer
    /// separate "declares no override" from "nobody looked".
    pub fn with_callable_override_modifier(mut self, modifier: CallableOverrideModifier) -> Self {
        self.callable_override_modifier = Some(modifier);
        self
    }

    /// Restore the field independently, as a store rehydrating a persisted row
    /// must: the column is nullable and its NULL means unread, which the
    /// parser-side builder above cannot express.
    pub fn with_persisted_callable_override_modifier(
        mut self,
        modifier: Option<CallableOverrideModifier>,
    ) -> Self {
        self.callable_override_modifier = modifier;
        self
    }

    pub fn callable_override_modifier(&self) -> Option<CallableOverrideModifier> {
        self.callable_override_modifier
    }

    pub fn with_class_like_interface(mut self, is_interface: bool) -> Self {
        self.class_like_is_interface = is_interface;
        self
    }

    pub fn with_class_like_static(mut self, is_static: bool) -> Self {
        self.class_like_is_static = is_static;
        self
    }

    pub fn with_java_type_constructor_shape(mut self, shape: JavaTypeConstructorShape) -> Self {
        self.java_type_constructor_shape = Some(shape);
        self
    }

    pub fn java_type_constructor_shape(&self) -> Option<JavaTypeConstructorShape> {
        self.java_type_constructor_shape
    }

    pub fn callable_is_static(&self) -> bool {
        self.callable_is_static
    }

    pub fn callable_is_constructor(&self) -> bool {
        self.callable_is_constructor
    }

    pub fn callable_declared_visibility(&self) -> Option<DeclaredVisibility> {
        self.callable_declared_visibility
    }

    pub fn callable_modifiers_recorded(&self) -> bool {
        self.callable_modifiers_recorded
    }

    pub fn callable_parameter_types(&self) -> Option<&[String]> {
        self.callable_parameter_types.as_deref()
    }

    pub fn callable_is_native(&self) -> bool {
        self.callable_is_native
    }

    pub fn with_class_like_kind(mut self, kind: ClassLikeKind) -> Self {
        self.class_like_kind = Some(kind);
        self.class_like_is_interface = false;
        self
    }

    pub fn class_like_kind(&self) -> Option<ClassLikeKind> {
        self.class_like_kind
    }

    pub fn class_like_is_interface(&self) -> bool {
        self.class_like_kind
            .map_or(self.class_like_is_interface, |kind| {
                kind == ClassLikeKind::Interface
            })
    }

    pub fn with_class_like_sealed(mut self, sealed: bool) -> Self {
        self.class_like_is_sealed = sealed;
        self
    }

    pub fn class_like_is_sealed(&self) -> bool {
        self.class_like_is_sealed
    }

    pub fn class_like_is_static(&self) -> bool {
        self.class_like_is_static
    }

    pub fn with_return_type_text(mut self, return_type_text: Option<impl Into<String>>) -> Self {
        self.return_type_text = return_type_text
            .map(Into::into)
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty());
        self
    }

    pub fn with_field_modifiers(mut self, is_static: bool, is_final: bool) -> Self {
        self.field_is_static = is_static;
        self.field_is_final = is_final;
        self
    }

    pub fn with_field_initializer(mut self, has_initializer: bool) -> Self {
        self.field_has_initializer = has_initializer;
        self
    }

    pub fn with_cpp_field_linkage(mut self, linkage: CppFieldLinkage) -> Self {
        self.cpp_field_linkage = Some(linkage);
        self
    }

    pub fn with_return_type_identity(
        mut self,
        return_type_identity: Option<StructuredTypeIdentity>,
    ) -> Self {
        self.return_type_identity = return_type_identity;
        self
    }

    pub fn with_result_type_identities(
        mut self,
        result_type_identities: Vec<Option<StructuredTypeIdentity>>,
    ) -> Self {
        self.result_type_identities = result_type_identities;
        self
    }

    pub fn with_parameter_type_identities(
        mut self,
        parameter_type_identities: Vec<Option<StructuredTypeIdentity>>,
    ) -> Self {
        self.parameter_type_identities = parameter_type_identities;
        self
    }

    pub fn with_underlying_type_identity(
        mut self,
        underlying_type_identity: Option<StructuredTypeIdentity>,
    ) -> Self {
        self.underlying_type_identity = underlying_type_identity;
        self
    }

    pub fn with_declaration_only(mut self, declaration_only: bool) -> Self {
        self.declaration_only = declaration_only;
        self
    }

    pub fn with_callable_arity(mut self, callable_arity: CallableArity) -> Self {
        self.callable_arity = Some(callable_arity);
        self
    }

    pub fn with_type_parameters(mut self, type_parameters: Vec<String>) -> Self {
        self.type_parameters = type_parameters;
        self
    }

    /// Record the declaration's own type-parameter list, including the proof
    /// that the list was read. An empty `type_parameters` passed here means a
    /// declaration that declares none, not a declaration nobody asked about.
    pub fn with_recorded_type_parameters(mut self, type_parameters: Vec<String>) -> Self {
        self.type_parameters = type_parameters;
        self.type_parameters_recorded = true;
        self
    }

    /// Restore the persisted pair. The flag is stored beside the list, so a
    /// row written before a language recorded type parameters reads back as
    /// unrecorded rather than as a proven-empty list.
    pub fn with_persisted_type_parameters(
        mut self,
        type_parameters: Vec<String>,
        recorded: bool,
    ) -> Self {
        self.type_parameters = type_parameters;
        self.type_parameters_recorded = recorded;
        self
    }

    pub fn with_bare_return_type_parameter(
        mut self,
        bare_return_type_parameter: Option<impl Into<String>>,
    ) -> Self {
        self.bare_return_type_parameter = bare_return_type_parameter
            .map(Into::into)
            .map(|parameter| parameter.trim().to_string())
            .filter(|parameter| !parameter.is_empty());
        self
    }

    pub fn with_callable_linkage(mut self, linkage: CallableLinkage) -> Self {
        self.callable_linkage = Some(linkage);
        self
    }

    pub fn with_dispatch_extensibility(
        mut self,
        dispatch_extensibility: DispatchExtensibility,
    ) -> Self {
        self.dispatch_extensibility = Some(dispatch_extensibility);
        self
    }

    pub fn with_extension_receiver_type(
        mut self,
        extension_receiver_type: Option<impl Into<String>>,
    ) -> Self {
        self.extension_receiver_type = extension_receiver_type
            .map(Into::into)
            .map(|receiver_type| receiver_type.trim().to_string())
            .filter(|receiver_type| !receiver_type.is_empty());
        self
    }

    pub fn with_extension_receiver_type_identity(
        mut self,
        extension_receiver_type_identity: Option<StructuredTypeIdentity>,
    ) -> Self {
        self.extension_receiver_type_identity = extension_receiver_type_identity;
        self
    }

    pub fn with_extension_receiver_is_unconstrained_type_parameter(
        mut self,
        extension_receiver_is_unconstrained_type_parameter: bool,
    ) -> Self {
        self.extension_receiver_is_unconstrained_type_parameter =
            extension_receiver_is_unconstrained_type_parameter;
        self
    }

    /// Mark this as the signature of a Kotlin `companion object`.
    pub fn with_companion_object(mut self, companion_object: bool) -> Self {
        self.companion_object = companion_object;
        self
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// Semantic signature projection used only by read-key hashing.
    /// Parameter order and every non-location field remain observable.
    pub fn without_source_positions(&self) -> Self {
        let mut metadata = self.clone();
        for parameter in &mut metadata.parameters {
            parameter.start_byte = 0;
            parameter.end_byte = 0;
        }
        metadata
    }

    pub fn parameters(&self) -> &[ParameterMetadata] {
        &self.parameters
    }

    pub fn return_type_text(&self) -> Option<&str> {
        self.return_type_text.as_deref()
    }

    pub fn field_is_static(&self) -> bool {
        self.field_is_static
    }

    pub fn field_is_final(&self) -> bool {
        self.field_is_final
    }

    pub fn field_has_initializer(&self) -> bool {
        self.field_has_initializer
    }

    pub const fn cpp_field_linkage(&self) -> Option<CppFieldLinkage> {
        self.cpp_field_linkage
    }

    pub fn return_type_identity(&self) -> Option<&StructuredTypeIdentity> {
        self.return_type_identity.as_ref()
    }

    /// The structured identity of one declared result, by position.
    ///
    /// A callable with several declared results answers from
    /// `result_type_identities`. One with a single result has nothing there
    /// and answers ordinal zero from `return_type_identity`, so a caller that
    /// only ever asks for ordinal zero sees no difference between the two.
    pub fn result_type_identities(&self) -> &[Option<StructuredTypeIdentity>] {
        &self.result_type_identities
    }

    pub fn parameter_type_identities(&self) -> &[Option<StructuredTypeIdentity>] {
        &self.parameter_type_identities
    }

    /// The declared type of one parameter, by declaration ordinal.
    pub fn parameter_type_identity(&self, ordinal: usize) -> Option<&StructuredTypeIdentity> {
        self.parameter_type_identities.get(ordinal)?.as_ref()
    }

    pub fn result_type_identity(&self, ordinal: usize) -> Option<&StructuredTypeIdentity> {
        if self.result_type_identities.is_empty() {
            return (ordinal == 0)
                .then_some(self.return_type_identity.as_ref())
                .flatten();
        }
        self.result_type_identities.get(ordinal)?.as_ref()
    }

    pub fn into_return_type_identity(self) -> Option<StructuredTypeIdentity> {
        self.return_type_identity
    }

    pub fn underlying_type_identity(&self) -> Option<&StructuredTypeIdentity> {
        self.underlying_type_identity.as_ref()
    }

    pub fn into_underlying_type_identity(self) -> Option<StructuredTypeIdentity> {
        self.underlying_type_identity
    }

    /// This syntax site provides no readable body. Consumers that need to
    /// find a runnable sibling must apply the language's own rules.
    pub fn is_declaration_only(&self) -> bool {
        self.declaration_only
    }

    /// Whether a unit whose signature rows are `metadata` is declaration-only
    /// as a whole: it has signature rows and none of them is runnable.
    ///
    /// Python keeps each `@overload` stub as its own unit, so its one row
    /// decides alone. TypeScript merges every overload signature and the
    /// implementation of one callable into a single unit, so a unit with any
    /// runnable row is runnable even though its stub rows are not.
    pub fn unit_is_declaration_only(metadata: &[Self]) -> bool {
        !metadata.is_empty() && metadata.iter().all(Self::is_declaration_only)
    }

    pub fn callable_arity(&self) -> Option<CallableArity> {
        self.callable_arity
    }

    pub fn type_parameters(&self) -> &[String] {
        &self.type_parameters
    }

    /// Whether [`Self::type_parameters`] is a read answer rather than a
    /// default. See the field's documentation.
    pub const fn type_parameters_recorded(&self) -> bool {
        self.type_parameters_recorded
    }

    pub fn bare_return_type_parameter(&self) -> Option<&str> {
        self.bare_return_type_parameter.as_deref()
    }

    pub fn callable_linkage(&self) -> Option<CallableLinkage> {
        self.callable_linkage
    }

    pub const fn dispatch_extensibility(&self) -> Option<DispatchExtensibility> {
        self.dispatch_extensibility
    }

    pub fn extension_receiver_type(&self) -> Option<&str> {
        self.extension_receiver_type.as_deref()
    }

    pub fn extension_receiver_type_identity(&self) -> Option<&StructuredTypeIdentity> {
        self.extension_receiver_type_identity.as_ref()
    }

    pub const fn extension_receiver_is_unconstrained_type_parameter(&self) -> bool {
        self.extension_receiver_is_unconstrained_type_parameter
    }

    /// Whether this is the signature of a Kotlin `companion object`.
    pub const fn is_companion_object(&self) -> bool {
        self.companion_object
    }
}

fn matching_close_paren(label: &str, open_paren: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (index, ch) in label.get(open_paren..)?.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open_paren + index);
                }
            }
            _ => {}
        }
    }
    None
}

/// The process-global set of interned workspace roots.
///
/// Every file in a workspace carries the identical root, so half of every
/// `ProjectFile` comparison is known-equal by construction. Interning the root
/// turns that half into a pointer comparison: two `ProjectFile`s built from the
/// same normalized root share one `Arc<Path>`, so `Arc::ptr_eq` answers "same
/// root" without walking the path. The full path comparison stays as the
/// fallback, because a process can hold files from more than one workspace and
/// those must still order and compare by path.
///
/// The set never evicts. A root is one small `Arc<Path>`, and the number of
/// distinct workspace roots a process sees is bounded by the workspaces it
/// opens; a test process that opens a temporary root per test retains a few
/// dozen bytes each, which is not worth a reclamation scheme.
static PROJECT_ROOT_INTERNER: LazyLock<RwLock<HashSet<Arc<Path>>>> =
    LazyLock::new(|| RwLock::new(HashSet::default()));

thread_local! {
    /// The last root this thread interned, keyed by the *un-normalized* input.
    ///
    /// Construction is overwhelmingly repetitive -- the same root, over and
    /// over, from one walk -- so a one-entry thread-local cache answers almost
    /// every call without touching the global lock and without paying
    /// `normalize`'s allocation.
    static LAST_INTERNED_ROOT: RefCell<Option<(PathBuf, Arc<Path>)>> =
        const { RefCell::new(None) };
}

fn intern_project_root(root: PathBuf) -> Arc<Path> {
    if let Some(cached) = LAST_INTERNED_ROOT.with(|cell| {
        cell.borrow()
            .as_ref()
            .filter(|(input, _)| *input == root)
            .map(|(_, interned)| Arc::clone(interned))
    }) {
        return cached;
    }

    let normalized = root.clone().normalize();
    let existing = PROJECT_ROOT_INTERNER
        .read()
        .expect("project root interner poisoned")
        .get(normalized.as_path())
        .map(Arc::clone);
    let interned = match existing {
        Some(interned) => interned,
        None => {
            let mut guard = PROJECT_ROOT_INTERNER
                .write()
                .expect("project root interner poisoned");
            match guard.get(normalized.as_path()) {
                Some(interned) => Arc::clone(interned),
                None => {
                    let interned: Arc<Path> = Arc::from(normalized.as_path());
                    guard.insert(Arc::clone(&interned));
                    interned
                }
            }
        }
    };

    LAST_INTERNED_ROOT.with(|cell| {
        *cell.borrow_mut() = Some((root, Arc::clone(&interned)));
    });
    interned
}

/// The hash `Hash for ProjectFile` used to recompute on every touch: the root
/// path followed by the relative path, fed to one hasher.
///
/// Fixed-seed `FxHasher` rather than the caller's hasher, because the point is
/// to compute this once at construction rather than once per touch. The value
/// is stable within a build and nothing persists or transmits it -- `Hash for
/// ProjectFile` only ever feeds in-memory `HashMap` / `HashSet` / `moka` keys
/// -- so stability within a build is all it has to be.
fn project_file_path_hash(root: &Path, rel_path: &Path) -> u64 {
    let mut hasher = rustc_hash::FxHasher::default();
    root.hash(&mut hasher);
    rel_path.hash(&mut hasher);
    hasher.finish()
}

/// Reserved top-level workspace-relative directory for synthetic Bifrost
/// locators (for example `"__bifrost__/rust-field-members"`). Paths under this
/// namespace name synthetic engine entities, never project source files.
pub const SYNTHETIC_LOCATOR_NAMESPACE: &str = "__bifrost__";

/// Whether a workspace-relative path sits inside Bifrost's reserved synthetic
/// locator namespace (`__bifrost__/...`).
///
/// Uses OS-independent path components so both `/` and Windows `\` separators
/// match, while a bare `"__bifrost__"` or nested `"src/__bifrost__/..."` does
/// not. Leading `.` and internal `..` segments are folded lexically so
/// unnormalized paths agree with [`ProjectFile`].
pub fn is_synthetic_locator_path(path: &Path) -> bool {
    let mut components = path
        .components()
        .skip_while(|component| matches!(component, std::path::Component::CurDir));
    let Some(std::path::Component::Normal(first)) = components.next() else {
        return false;
    };
    if first != SYNTHETIC_LOCATOR_NAMESPACE {
        return false;
    }
    let mut depth = 1usize;
    for component in components {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return false,
        }
    }
    depth >= 2
}

#[derive(Debug)]
struct ProjectFileInner {
    /// Interned, so files sharing a workspace share one allocation and
    /// `Arc::ptr_eq` decides the root half of a comparison.
    root: Arc<Path>,
    rel_path: PathBuf,
    /// Computed once, at construction. `Hash` writes it rather than re-walking
    /// both paths on every `HashMap` / `moka` touch.
    path_hash: u64,
    /// The language the extension registry gives this path, and whether no
    /// language claims the extension at all. Both are pure functions of
    /// `rel_path`, and both are asked repeatedly per file -- once per
    /// `CodeUnit` rendered from it, once per candidate row filtered by its
    /// storage key -- so they are answered once here rather than by walking
    /// the path backwards to its extension on every question (issue #1928
    /// measured 4.08% of a chromium probe phase inside
    /// `Components::parse_next_component_back`).
    language: Language,
    unclaimed_extension: bool,
}

#[derive(Clone)]
pub struct ProjectFile(Arc<ProjectFileInner>);

impl ProjectFile {
    /// Borrow the allocation owner, shared root and relative-path capacity for
    /// an allocation-deduplicated heap census. No allocation is cloned.
    #[doc(hidden)]
    pub fn retained_parts(&self) -> (&Arc<impl Sized>, &Arc<Path>, usize) {
        (&self.0, &self.0.root, self.0.rel_path.capacity())
    }

    pub fn new(root: impl Into<PathBuf>, rel_path: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let rel_path = rel_path.into();

        assert!(root.is_absolute(), "project root must be absolute");
        assert!(
            !rel_path.is_absolute(),
            "project file path must be relative"
        );

        Self::from_interned_root(intern_project_root(root), rel_path.normalize())
    }

    /// Another file under the same workspace root.
    ///
    /// The root is already interned here, so this skips the interner entirely.
    /// Prefer it over `ProjectFile::new(file.root().to_path_buf(), rel)` at the
    /// probe sites that build candidate siblings by the thousand.
    pub fn with_rel_path(&self, rel_path: impl Into<PathBuf>) -> Self {
        let rel_path = rel_path.into();
        assert!(
            !rel_path.is_absolute(),
            "project file path must be relative"
        );
        Self::from_interned_root(Arc::clone(&self.0.root), rel_path.normalize())
    }

    fn from_interned_root(root: Arc<Path>, rel_path: PathBuf) -> Self {
        let path_hash = project_file_path_hash(&root, &rel_path);
        let language = Language::from_path(&rel_path);
        let unclaimed_extension = Language::path_is_unclaimed(&rel_path);
        Self(Arc::new(ProjectFileInner {
            root,
            rel_path,
            path_hash,
            language,
            unclaimed_extension,
        }))
    }

    pub fn root(&self) -> &Path {
        &self.0.root
    }

    /// The language whose extension registry owns this path, decided once at
    /// construction. `analyzer::common::language_for_file` is the same answer
    /// reached through the free function every caller already uses.
    pub fn language(&self) -> Language {
        self.0.language
    }

    /// Whether no analyzable language claims this path's extension -- the
    /// eligibility rule for include-driven language inference (#1837). See
    /// include-driven language inference for what rests on it.
    pub fn has_unclaimed_extension(&self) -> bool {
        self.0.unclaimed_extension
    }

    /// The language whose spelling rules name a declaration found in this file.
    /// See `analyzer::common::declaration_language_for_file`, which is where
    /// the rule is explained and which delegates here.
    pub fn declaration_language(&self) -> Language {
        crate::analyzer::common::declaration_language_of(
            self.0.language,
            self.0.unclaimed_extension,
        )
    }

    /// Whether two files sit under the same workspace root. Interning makes the
    /// pointer test decide it; the path comparison covers roots that reached
    /// this process by different paths, which is what keeps files from
    /// different workspaces comparing correctly.
    fn roots_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0.root, &other.0.root) || self.0.root == other.0.root
    }

    pub fn rel_path(&self) -> &Path {
        &self.0.rel_path
    }

    /// The file-specific text bytes this identity owns.
    ///
    /// The workspace root is shared by every file under it, so accounting that
    /// reports owned text must not include it: the same workspace mounted at a
    /// different path must produce the same owned-text census.
    pub fn path_text_bytes(&self) -> usize {
        self.0.rel_path.as_os_str().len()
    }

    /// Conservative retained allocation for one owned file identity.
    ///
    /// This includes the handle, both `Arc` allocation headers, the private
    /// identity payload, and the owned path buffers. The interned root is
    /// deliberately counted for every file: callers may deduplicate it when
    /// they retain a whole workspace set, but repeated accounting is safe and
    /// avoids undercounting when this handle is the last non-interner owner.
    pub fn retained_bytes(&self) -> usize {
        const ARC_HEADER_BYTES: usize = 2 * std::mem::size_of::<usize>();
        std::mem::size_of::<Self>()
            .saturating_add(ARC_HEADER_BYTES)
            .saturating_add(std::mem::size_of::<ProjectFileInner>())
            .saturating_add(self.0.rel_path.capacity())
            .saturating_add(ARC_HEADER_BYTES)
            .saturating_add(self.0.root.as_os_str().len())
    }

    /// The allocations behind this handle that its container holds inline:
    /// both `Arc` payloads and the path buffers. The handle itself is counted
    /// by the container that holds it.
    pub fn retained_heap_bytes(&self) -> usize {
        self.retained_bytes()
            .saturating_sub(std::mem::size_of::<Self>())
    }

    /// Allocator-sized ownership estimate for an evictable cache. The raw
    /// retained_* methods remain available to refusing admission authorities.
    pub fn allocated_heap_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        allocation_size(2 * std::mem::size_of::<usize>() + std::mem::size_of::<ProjectFileInner>())
            .saturating_add(allocation_size(self.0.rel_path.capacity()))
            .saturating_add(allocation_size(
                2 * std::mem::size_of::<usize>() + self.0.root.as_os_str().len(),
            ))
    }

    pub fn abs_path(&self) -> PathBuf {
        self.0.root.join(&self.0.rel_path)
    }

    pub fn parent(&self) -> PathBuf {
        self.0
            .rel_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default()
    }

    /// Whether the path names an existing entry. A link that resolves
    /// outside the workspace exists, so update handling classifies it as a
    /// link (an omission the listing rechecks); reading it is refused.
    pub fn exists(&self) -> bool {
        match crate::contained_read::metadata(self.root(), self.rel_path()) {
            Ok(_) => true,
            Err(error) => crate::contained_read::refusal(&error).is_some(),
        }
    }

    pub fn write(&self, contents: impl AsRef<str>) -> io::Result<()> {
        if let Some(parent) = self.abs_path().parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(self.abs_path(), contents.as_ref())
    }
}

impl fmt::Debug for ProjectFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectFile")
            .field("root", &self.0.root)
            .field("rel_path", &self.0.rel_path)
            .finish()
    }
}

impl PartialEq for ProjectFile {
    /// Path equality, reached by the cheapest sufficient test.
    ///
    /// `ProjectFile` is cloned everywhere, so two handles to one allocation are
    /// the common case; interned roots make "same workspace" a pointer test;
    /// and `path_hash` is a pure function of the two paths, so unequal hashes
    /// prove inequality without touching either path. Only a same-root,
    /// same-hash pair reaches the path comparison.
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.0, &other.0) {
            return true;
        }
        if self.0.path_hash != other.0.path_hash {
            return false;
        }
        self.roots_eq(other) && self.0.rel_path == other.0.rel_path
    }
}

impl Eq for ProjectFile {}

impl Hash for ProjectFile {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.0.path_hash);
    }
}

impl Ord for ProjectFile {
    /// Path order: root, then relative path. Unchanged; the pointer tests only
    /// decide the root comparison earlier when they can.
    fn cmp(&self, other: &Self) -> Ordering {
        if Arc::ptr_eq(&self.0, &other.0) {
            return Ordering::Equal;
        }
        if Arc::ptr_eq(&self.0.root, &other.0.root) {
            return self.0.rel_path.cmp(&other.0.rel_path);
        }
        match self.0.root.cmp(&other.0.root) {
            Ordering::Equal => self.0.rel_path.cmp(&other.0.rel_path),
            ordering => ordering,
        }
    }
}

impl PartialOrd for ProjectFile {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for ProjectFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.rel_path.display())
    }
}

/// Where a persisted unit's package prefix is anchored when it is re-resolved
/// at hydration time. `None` on the unit means "use the language adapter's
/// default anchor". This is process-local provenance recorded by the extractor;
/// it is never itself persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageAnchor {
    /// Anchored at the file's own module package, popped up `pop` levels
    /// (`pop` is relative to the file-package boundary, floor 0).
    OwnModule { pop: u8 },
    /// Anchored at the crate root of the file's crate.
    CrateRoot,
}

#[derive(Debug, Clone)]
struct CodeUnitInner {
    source: ProjectFile,
    kind: CodeUnitType,
    signature: Option<String>,
    synthetic: bool,
    fq: FqName,
    package_segment_count: usize,
    package_anchor: Option<PackageAnchor>,
    rendered_name: RenderedCodeUnitName,
    rust_placement: Option<Arc<RustCodeUnitPlacement>>,
}

#[derive(Debug, Clone)]
struct RustCodeUnitPlacement {
    crate_key: [u8; 32],
    container: Arc<str>,
    module: FqName,
    crate_root: FqName,
    multiple_placements: bool,
    physical: CodeUnit,
}

#[derive(Debug, Clone)]
struct RenderedCodeUnitName {
    display: String,
    package_end: usize,
    short_start: usize,
    identifier_start: usize,
    owner_identifier: Option<(usize, usize)>,
}

impl RenderedCodeUnitName {
    /// Render the name ONCE and take every projection as a span of it.
    ///
    /// Each projection this records -- the package prefix, the declaration
    /// tail, the terminal identifier, the owner's terminal identifier -- is a
    /// contiguous span of the full rendering, which is why they can be stored
    /// as offsets at all. `FqName::render_native` reports those spans directly,
    /// so a unit costs one string and one pass over its segments instead of
    /// four to six renderings of overlapping prefixes and suffixes. Hydrating a
    /// candidate row builds one of these per row, which is what put
    /// `SegmentInterner::resolve` and `malloc` at the top of issue #1928's
    /// chromium probe profile.
    fn new(source: &ProjectFile, fq: &FqName, package_segment_count: usize) -> Self {
        let language = source.declaration_language();
        let rendered = fq.render_native(language, segment_interner());
        let owner_identifier = (fq.len() >= 2).then(|| {
            (
                rendered.segment_start(fq.len() - 2),
                rendered.segment_end(fq.len() - 2),
            )
        });
        let package_end = rendered.prefix_end(package_segment_count);
        let short_start = rendered.suffix_start(package_segment_count);
        let identifier_start = rendered.segment_start(fq.len() - 1);
        debug_assert!(
            package_end <= short_start
                && short_start <= identifier_start
                && identifier_start < rendered.text().len(),
            "CodeUnit projections must nest inside its rendering \
             (package_end={package_end}, short_start={short_start}, \
             identifier_start={identifier_start}, display={:?})",
            rendered.text()
        );
        Self {
            package_end,
            short_start,
            identifier_start,
            owner_identifier,
            display: rendered.into_text(),
        }
    }
}

#[derive(Clone)]
pub struct CodeUnit(Arc<CodeUnitInner>);

/// A declaration identity suitable for indexing blob-local facts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PhysicalDeclarationKey(CodeUnit);

impl PhysicalDeclarationKey {
    pub fn as_unit(&self) -> &CodeUnit {
        &self.0
    }
}

/// The fully qualified name a child declaration extends: its lexical parent's
/// structured name when nested, otherwise the language-computed package name.
pub fn child_fq_base(parent: Option<&CodeUnit>, fallback: impl FnOnce() -> FqName) -> FqName {
    parent.map_or_else(fallback, |unit| unit.fq().clone())
}

/// The text every declaration id starts with. The name tools derive the letter
/// runs a generated identity segment (`owner$decl:v1:<digest>$anon$0`) can hold
/// from this and the other generator constants (#21856).
pub const DECLARATION_ID_PREFIX: &str = "decl:v1:";

/// Stable, exact identity of one declaration in a workspace.
///
/// The digest contains only structured analyzer identity: language, normalized
/// workspace-relative path, declaration kind, every FQ segment's kind and text,
/// the package boundary, signature presence/value, and synthetic status. Absolute
/// paths and process-local interner IDs never enter it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeclarationId(String);

impl DeclarationId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeclarationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Stable identity of one exact source site for a declaration.
///
/// A declaration can have more than one indexed range (for example a header
/// declaration and a definition). The analyzer declaration identity names the
/// declaration; the half-open byte span names one of its sites. Display names,
/// source lines, and columns are deliberately absent.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeclarationSiteId(String);

impl DeclarationSiteId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DeclarationSiteId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Counts each Arc-backed declaration allocation once in an owned collection.
#[derive(Default)]
pub struct CodeUnitAllocationCensus {
    seen: crate::hash::HashSet<*const ()>,
}

impl CodeUnitAllocationCensus {
    /// Heap bytes owned by this declaration, excluding its inline handle.
    pub fn allocated_heap_bytes(&mut self, unit: &CodeUnit) -> usize {
        let identity = Arc::as_ptr(&unit.0).cast::<()>();
        if self.seen.insert(identity) {
            unit.allocated_bytes()
                .saturating_sub(std::mem::size_of::<CodeUnit>())
        } else {
            0
        }
    }
}

impl CodeUnit {
    /// Actual declaration allocation and its exclusive owned heap. Source-file
    /// owners are separate; identities remain valid only while this unit lives.
    pub fn retained_parts(&self) -> (&Arc<impl Sized>, &ProjectFile, usize) {
        (
            &self.0,
            &self.0.source,
            self.owned_declaration_heap(|size| size),
        )
    }

    fn owned_declaration_heap(&self, size: fn(usize) -> usize) -> usize {
        let heap = self
            .0
            .signature
            .as_ref()
            .map_or(0, |text| size(text.capacity()))
            .saturating_add(size(self.0.fq.retained_heap_bytes()))
            .saturating_add(size(self.0.rendered_name.display.capacity()));
        let Some(placement) = self.0.rust_placement.as_ref() else {
            return heap;
        };
        let header = 2 * std::mem::size_of::<usize>();
        heap.saturating_add(size(header + std::mem::size_of::<RustCodeUnitPlacement>()))
            .saturating_add(size(header + placement.container.len()))
            .saturating_add(size(placement.module.retained_heap_bytes()))
            .saturating_add(size(placement.crate_root.retained_heap_bytes()))
            .saturating_add(size(header + std::mem::size_of::<CodeUnitInner>()))
            .saturating_add(placement.physical.owned_declaration_heap(size))
    }

    /// Conservative allocation census, charging shared declaration storage in full.
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(2 * std::mem::size_of::<usize>())
            .saturating_add(std::mem::size_of::<CodeUnitInner>())
            .saturating_add(self.0.source.retained_heap_bytes())
            .saturating_add(self.owned_declaration_heap(|size| size))
    }

    /// Allocator-sized declaration ownership for P retention caches.
    pub fn allocated_bytes(&self) -> usize {
        use crate::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            .saturating_add(allocation_size(
                2 * std::mem::size_of::<usize>() + std::mem::size_of::<CodeUnitInner>(),
            ))
            .saturating_add(self.0.source.allocated_heap_bytes())
            .saturating_add(self.owned_declaration_heap(allocation_size))
    }

    /// Compute this declaration's versioned, process-independent identity.
    pub fn declaration_id(&self) -> DeclarationId {
        let mut hasher = CanonicalHasher::new(b"bifrost.declaration.v1");
        hasher.field(
            "language",
            self.source()
                .declaration_language()
                .config_label()
                .as_bytes(),
        );
        let relative_path = self
            .source()
            .rel_path()
            .to_string_lossy()
            .replace('\\', "/");
        hasher.field("path", relative_path.as_bytes());
        hasher.field("kind", self.kind().identity_label().as_bytes());
        if let Some(placement) = &self.0.rust_placement {
            hasher.field("rust_crate", &placement.crate_key);
            hasher.field("rust_container", placement.container.as_bytes());
        }
        let interner = segment_interner();
        hasher.sequence("fq_segments", self.fq().segments(), |digest, segment| {
            let (text, kind) = interner.resolve(*segment);
            digest.field("segment_kind", kind.name().as_bytes());
            digest.field("segment_text", text.as_bytes());
        });
        hasher.field(
            "package_segment_count",
            &u64::try_from(self.package_segment_count())
                .expect("usize fits u64 on supported targets")
                .to_be_bytes(),
        );
        match self.signature() {
            Some(signature) => {
                hasher.field("signature_present", b"true");
                hasher.field("signature", signature.as_bytes());
            }
            None => hasher.field("signature_present", b"false"),
        }
        hasher.field(
            "synthetic",
            if self.is_synthetic() {
                b"true"
            } else {
                b"false"
            },
        );
        DeclarationId(format!(
            "{DECLARATION_ID_PREFIX}{}",
            lower_hex_string(&hasher.finish())
        ))
    }

    /// Name one exact site of this declaration by its identity and byte span.
    pub fn declaration_site_id(&self, start_byte: usize, end_byte: usize) -> DeclarationSiteId {
        assert!(
            start_byte <= end_byte,
            "a declaration site must be a valid half-open byte span"
        );
        DeclarationSiteId(format!("{}:{start_byte}-{end_byte}", self.declaration_id()))
    }

    pub fn new(
        source: ProjectFile,
        kind: CodeUnitType,
        package_name: impl Into<String>,
        short_name: impl Into<String>,
    ) -> Self {
        Self::with_signature(source, kind, package_name, short_name, None, false)
    }

    pub fn with_signature(
        source: ProjectFile,
        kind: CodeUnitType,
        package_name: impl Into<String>,
        short_name: impl Into<String>,
        signature: Option<String>,
        synthetic: bool,
    ) -> Self {
        let package_name = package_name.into();
        let short_name = short_name.into();
        let mut fq = FqName::new();
        let package_segment_count = if package_name.is_empty() {
            0
        } else {
            fq.push(segment_interner().intern(&package_name, SegmentKind::Package));
            1
        };
        let tail_kind = match kind {
            CodeUnitType::Class => SegmentKind::Type,
            CodeUnitType::Module => SegmentKind::Package,
            CodeUnitType::FileScope => SegmentKind::Path,
            _ => SegmentKind::Member,
        };
        fq.push(segment_interner().intern(&short_name, tail_kind));
        Self::from_fq(
            source,
            kind,
            fq,
            package_segment_count,
            signature,
            synthetic,
        )
    }

    /// Extractor entry point for an authoritative structured name. The textual
    /// projections locate and validate its package boundary, then are
    /// discarded; they are never stored as identity.
    pub fn with_signature_and_fq(
        source: ProjectFile,
        kind: CodeUnitType,
        package_name: impl Into<String>,
        short_name: impl Into<String>,
        signature: Option<String>,
        synthetic: bool,
        fq: FqName,
    ) -> Self {
        let package_name = package_name.into();
        let short_name = short_name.into();
        assert!(
            !fq.is_empty() && !short_name.is_empty(),
            "short_name must not be empty (kind={kind:?}, package_name={package_name:?}, source={source}, signature={signature:?}, synthetic={synthetic})"
        );
        let language = source.declaration_language();
        // One rendering answers every candidate boundary: the prefix and suffix
        // renderings the boundary search compares are spans of it, so this is a
        // scan over offsets rather than 2*(len+1) renderings of one name.
        let rendered = fq.render_native(language, segment_interner());
        let package_segment_count = (0..=fq.len())
            .find(|&prefix_len| {
                rendered.text()[..rendered.prefix_end(prefix_len)] == *package_name
                    && rendered.text()[rendered.suffix_start(prefix_len)..] == *short_name
            })
            .unwrap_or_else(|| {
                panic!(
                    "FqName does not contain the supplied package/short boundary \
                     (kind={kind:?}, language={language:?}, package_name={package_name:?}, \
                     short_name={short_name:?}, fq={:?})",
                    rendered.text(),
                )
            });
        Self::from_fq(
            source,
            kind,
            fq,
            package_segment_count,
            signature,
            synthetic,
        )
    }

    pub fn from_fq(
        source: ProjectFile,
        kind: CodeUnitType,
        fq: FqName,
        package_segment_count: usize,
        signature: Option<String>,
        synthetic: bool,
    ) -> Self {
        assert!(!fq.is_empty(), "CodeUnit FqName must not be empty");
        assert!(
            package_segment_count < fq.len(),
            "CodeUnit package prefix must leave a non-empty declaration tail"
        );
        let rendered_name = RenderedCodeUnitName::new(&source, &fq, package_segment_count);
        Self(Arc::new(CodeUnitInner {
            source,
            kind,
            signature,
            synthetic,
            fq,
            package_segment_count,
            package_anchor: None,
            rendered_name,
            rust_placement: None,
        }))
    }

    /// Project the selected Rust module placement onto a source declaration.
    /// Blob-local metadata continues to be addressed by the physical unit.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn with_rust_placement(
        &self,
        crate_key: [u8; 32],
        container: Arc<str>,
        module: FqName,
        crate_root: FqName,
        multiple_placements: bool,
        fq: FqName,
        package_segment_count: usize,
    ) -> Self {
        assert!(self.0.rust_placement.is_none());
        let mut unit = Self::from_fq(
            self.source().clone(),
            self.kind(),
            fq,
            package_segment_count,
            self.signature().map(str::to_owned),
            self.is_synthetic(),
        );
        Arc::get_mut(&mut unit.0)
            .expect("new unit is uniquely owned")
            .rust_placement = Some(Arc::new(RustCodeUnitPlacement {
            crate_key,
            container,
            module,
            crate_root,
            multiple_placements,
            physical: self.clone(),
        }));
        unit
    }

    /// The CodeUnit key used by physical source facts and parser projections.
    #[doc(hidden)]
    pub fn physical_unit(&self) -> &Self {
        self.0
            .rust_placement
            .as_ref()
            .map_or(self, |placement| &placement.physical)
    }

    #[doc(hidden)]
    pub fn physical_declaration_key(&self) -> PhysicalDeclarationKey {
        PhysicalDeclarationKey(self.physical_unit().clone())
    }

    #[doc(hidden)]
    pub fn rust_placement_crate(&self) -> Option<[u8; 32]> {
        self.rust_placement_key().map(|(key, _)| *key)
    }

    /// Selected placement's full mounted module package prefix (for example
    /// `pkg.api`, or `pkg.main` for an `include!()` at `src/main.rs`'s root).
    #[doc(hidden)]
    pub fn rust_placement_module(&self) -> Option<&FqName> {
        self.0
            .rust_placement
            .as_ref()
            .map(|placement| &placement.module)
    }

    /// Selected placement's full `crate::` root prefix (possibly multi-segment,
    /// such as `pkg.bin.tool`, or empty for a manifest-free detached root).
    #[doc(hidden)]
    pub fn rust_placement_crate_root(&self) -> Option<&FqName> {
        self.0
            .rust_placement
            .as_ref()
            .map(|placement| &placement.crate_root)
    }

    #[doc(hidden)]
    pub fn rust_placement_container(&self) -> Option<&str> {
        self.0
            .rust_placement
            .as_ref()
            .map(|placement| placement.container.as_ref())
    }

    fn rust_placement_key(&self) -> Option<(&[u8; 32], &str)> {
        self.0
            .rust_placement
            .as_ref()
            .map(|placement| (&placement.crate_key, placement.container.as_ref()))
    }

    #[doc(hidden)]
    pub fn at_same_rust_placement(&self, other: &Self) -> bool {
        self.rust_placement_key() == other.rust_placement_key()
    }

    /// A physical native definition identity cannot discriminate these placements.
    #[doc(hidden)]
    pub fn has_multiple_rust_placements(&self) -> bool {
        self.0
            .rust_placement
            .as_ref()
            .is_some_and(|placement| placement.multiple_placements)
    }

    /// Construct a unit from an extractor-provided structured name.
    pub fn new_fq(
        source: ProjectFile,
        kind: CodeUnitType,
        package_name: impl Into<String>,
        short_name: impl Into<String>,
        fq: FqName,
    ) -> Self {
        Self::with_signature_and_fq(source, kind, package_name, short_name, None, false, fq)
    }

    /// Construct a field whose structured member name extends its parent's FQ name.
    pub fn new_member_field(
        source: ProjectFile,
        package_name: impl Into<String>,
        parent: &CodeUnit,
        member_name: impl AsRef<str>,
    ) -> Self {
        let member_name = member_name.as_ref();
        Self::new_fq(
            source,
            CodeUnitType::Field,
            package_name,
            format!("{}.{}", parent.short_name(), member_name),
            parent
                .fq()
                .clone()
                .with_pushed(segment_interner().intern(member_name, SegmentKind::Member)),
        )
    }

    pub fn file_scope(source: ProjectFile) -> Self {
        let short_name = source.rel_path().to_string_lossy().replace('\\', "/");
        Self::with_signature(
            source,
            CodeUnitType::FileScope,
            String::new(),
            short_name,
            None,
            true,
        )
    }

    pub fn source(&self) -> &ProjectFile {
        &self.0.source
    }

    pub fn kind(&self) -> CodeUnitType {
        self.0.kind
    }

    pub fn package_name(&self) -> &str {
        &self.0.rendered_name.display[..self.0.rendered_name.package_end]
    }

    pub fn short_name(&self) -> &str {
        &self.0.rendered_name.display[self.0.rendered_name.short_start..]
    }

    /// The extractor-provided text of the final structured name segment.
    ///
    /// Unlike [`Self::short_name`], this never includes an enclosing type chain.
    /// Consumers that need a member's own name must use this structured value
    /// instead of splitting a rendered language spelling.
    pub fn terminal_name(&self) -> &str {
        let terminal = self
            .0
            .fq
            .last()
            .expect("a CodeUnit qualified name always has a terminal segment");
        segment_interner().resolve(terminal).0
    }

    pub fn fq(&self) -> &FqName {
        &self.0.fq
    }

    pub fn package_segment_count(&self) -> usize {
        self.0.package_segment_count
    }

    pub fn package_fq(&self) -> FqName {
        self.0.fq.prefix(self.0.package_segment_count)
    }

    /// How many structured segments this declaration's own name has beyond its
    /// package prefix: `1` for a top-level declaration, more for a member or a
    /// nested type.
    ///
    /// This is the structured form of the "does `short_name` contain a `.`"
    /// question. That question cannot be answered from the rendered spelling,
    /// because a single segment may itself contain a `.` -- a Scala
    /// backtick-quoted name such as `` `zio.ZIO` `` (#2219), a JS/TS
    /// object-literal key, a Go import-path head. Asking the string made every
    /// such top-level declaration look like a member.
    pub fn declaration_segment_count(&self) -> usize {
        self.0.fq.len() - self.0.package_segment_count
    }

    /// The final parser-derived package segment, without recovering a
    /// component boundary from the rendered package spelling.
    pub fn package_terminal_name(&self) -> Option<&str> {
        let package = self
            .0
            .fq
            .segments()
            .get(self.0.package_segment_count.checked_sub(1)?)?;
        Some(segment_interner().resolve(*package).0)
    }

    /// This declaration's qualified name as its recorded segment texts, root to
    /// leaf.
    ///
    /// These are the boundaries the language extractor recorded, which the
    /// rendered `fq_name()` cannot always be split back into: a segment may
    /// itself contain `.`, `/` or `::` (a JS/TS object-literal key such as
    /// `"data/web-interface.csv"`, a Go import-path head such as `github.com`).
    /// Any consumer that needs the segments must read them here rather than
    /// re-split the rendered string (#2111).
    pub fn fq_segment_texts(&self) -> Vec<String> {
        let interner = segment_interner();
        self.0
            .fq
            .segments()
            .iter()
            .map(|&id| interner.resolve(id).0.to_string())
            .collect()
    }

    /// Diagnostic view of the structured `fq` as ordered `(kind_name, text)`
    /// pairs. Available in every build profile so integration tests can assert
    /// that a cache round-trip preserved every segment's kind and text, not
    /// merely the joined string, without exposing the crate-private
    /// `SegmentKind` or interner types. Reads already-interned segments and
    /// allocates the returned vector and strings only when called.
    pub fn fq_segments_debug(&self) -> Vec<(&'static str, String)> {
        let interner = crate::analyzer::fq_name::segment_interner();
        self.0
            .fq
            .segments()
            .iter()
            .map(|&id| {
                let (text, kind) = interner.resolve(id);
                (kind.name(), text.to_string())
            })
            .collect()
    }

    pub fn signature(&self) -> Option<&str> {
        self.0.signature.as_deref()
    }

    pub fn is_synthetic(&self) -> bool {
        self.0.synthetic
    }

    pub fn is_anonymous(&self) -> bool {
        ["$anon$", "$lambda$", "$enum$"]
            .iter()
            .any(|marker| self.short_name().contains(marker))
    }

    pub fn fq_name(&self) -> String {
        self.fq_name_str().to_owned()
    }

    /// The borrowed form of [`Self::fq_name`], for consumers that render the
    /// qualified name without owning a copy.
    pub fn fq_name_str(&self) -> &str {
        &self.0.rendered_name.display
    }

    // This is the structural identifier used by lookup, import, and usage code.
    // For user-facing names, prefer the display helpers in `analyzer::common`
    // so languages like Scala can render idiomatic names without changing the
    // matching semantics encoded here.
    pub fn identifier(&self) -> &str {
        &self.0.rendered_name.display[self.0.rendered_name.identifier_start..]
    }

    /// The terminal segment of this declaration's structural owner, if any.
    /// This is derived directly from the penultimate [`FqName`] segment; it
    /// never guesses an owner boundary by splitting the rendered name.
    pub fn owner_identifier(&self) -> Option<&str> {
        self.0
            .rendered_name
            .owner_identifier
            .map(|(start, end)| &self.0.rendered_name.display[start..end])
    }

    /// Whether this declaration's structural owner is a type-like scope -- a
    /// class, struct, enum, trait, interface, object, or nested type -- rather
    /// than a package, module, file path, or another callable.
    ///
    /// [`CodeUnitType`] coarsens every callable to
    /// [`CodeUnitType::Function`], so this is what recovers the member leaf a
    /// consumer needs to tell a method from a module-level function. It reads
    /// the penultimate [`FqName`] segment's recorded kind; it never splits the
    /// rendered name, and it never treats "has an owner segment" as "is a
    /// member of a type", which would make every Go or Python top-level
    /// function a method of its package.
    pub fn owner_is_type_scope(&self) -> bool {
        let segments = self.0.fq.segments();
        segments.len() >= 2
            && matches!(
                segment_interner().resolve(segments[segments.len() - 2]).1,
                SegmentKind::Type | SegmentKind::Companion | SegmentKind::Nested
            )
    }

    /// Record where this unit's package prefix is anchored, so persistence can
    /// store a content-stable tail instead of a path-derived absolute prefix.
    pub fn with_package_anchor(mut self, anchor: PackageAnchor) -> Self {
        Arc::make_mut(&mut self.0).package_anchor = Some(anchor);
        self
    }

    /// The extractor-recorded anchor, or `None` to mean "use the language
    /// adapter's default anchor".
    pub fn package_anchor(&self) -> Option<PackageAnchor> {
        self.0.package_anchor
    }

    // Rebuilders clone the inner and mutate one field: reconstructing via
    // `from_fq` would silently drop `package_anchor` and re-persist a
    // path-derived absolute prefix.
    pub fn without_signature(&self) -> Self {
        let mut inner = (*self.0).clone();
        inner.signature = None;
        Self(Arc::new(inner))
    }

    pub fn with_synthetic(&self, synthetic: bool) -> Self {
        let mut inner = (*self.0).clone();
        inner.synthetic = synthetic;
        Self(Arc::new(inner))
    }

    pub fn is_class(&self) -> bool {
        self.0.kind == CodeUnitType::Class
    }

    pub fn is_function(&self) -> bool {
        self.is_callable()
    }

    pub fn is_callable(&self) -> bool {
        self.0.kind.is_callable_kind()
    }

    pub fn is_field(&self) -> bool {
        self.0.kind == CodeUnitType::Field
    }

    pub fn is_module(&self) -> bool {
        self.0.kind == CodeUnitType::Module
    }

    pub fn is_macro(&self) -> bool {
        self.0.kind == CodeUnitType::Macro
    }

    pub fn is_file_scope(&self) -> bool {
        self.0.kind == CodeUnitType::FileScope
    }
}

impl fmt::Debug for CodeUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeUnit")
            .field("source", &self.0.source)
            .field("kind", &self.0.kind)
            .field("fq", &self.0.fq)
            .field("package_segment_count", &self.0.package_segment_count)
            .field("package_name", &self.package_name())
            .field("short_name", &self.short_name())
            .field("signature", &self.0.signature)
            .field("synthetic", &self.0.synthetic)
            .finish()
    }
}

impl PartialEq for CodeUnit {
    fn eq(&self, other: &Self) -> bool {
        self.0.source == other.0.source
            && self.0.kind == other.0.kind
            && self.0.fq == other.0.fq
            && self.0.package_segment_count == other.0.package_segment_count
            && self.0.signature == other.0.signature
            && self.0.synthetic == other.0.synthetic
            && self.rust_placement_key() == other.rust_placement_key()
    }
}

impl Eq for CodeUnit {}

impl Hash for CodeUnit {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.source.hash(state);
        self.0.kind.hash(state);
        self.0.fq.hash(state);
        self.0.package_segment_count.hash(state);
        self.0.signature.hash(state);
        self.0.synthetic.hash(state);
        self.rust_placement_key().hash(state);
    }
}

impl Ord for CodeUnit {
    /// Display order first (rendered package and short name, kind, source,
    /// signature, synthetic), then the structured name, so `cmp` returns
    /// `Equal` exactly when `==` holds. Two names can render identically yet
    /// differ in segment kinds or segment boundaries; without the structured
    /// tie-break a `BTreeSet<CodeUnit>` merged such units.
    fn cmp(&self, other: &Self) -> Ordering {
        self.package_name()
            .cmp(other.package_name())
            .then_with(|| self.short_name().cmp(other.short_name()))
            .then_with(|| self.0.kind.cmp(&other.0.kind))
            .then_with(|| self.0.source.cmp(&other.0.source))
            .then_with(|| self.0.signature.cmp(&other.0.signature))
            .then_with(|| self.0.synthetic.cmp(&other.0.synthetic))
            .then_with(|| self.rust_placement_key().cmp(&other.rust_placement_key()))
            .then_with(|| {
                if self.0.fq == other.0.fq {
                    return Ordering::Equal;
                }
                // `SegmentId` values follow process-local interning order, so
                // compare the interned text and kind instead. The interner
                // holds one id per (text, kind) pair, which makes this order
                // agree with `FqName` equality.
                self.0
                    .fq
                    .resolved_segments()
                    .map(|(text, kind)| (text, kind.hash_tag()))
                    .cmp(
                        other
                            .0
                            .fq
                            .resolved_segments()
                            .map(|(text, kind)| (text, kind.hash_tag())),
                    )
            })
            .then_with(|| {
                self.0
                    .package_segment_count
                    .cmp(&other.0.package_segment_count)
            })
    }
}

impl PartialOrd for CodeUnit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A byte span and its producer's line coordinates.
///
/// Ordinary declaration ranges use 1-based lines. Synthetic file-scope ranges
/// and parsed declaration-name token ranges use 0-based lines. Consumers must
/// use the convention of the producer that supplied the range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Range {
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
}

/// The persisted facts required to render one file's declaration summary or
/// enumerate its declarations without hydrating the complete file state.
///
/// This deliberately differs from `FileState`: it is a read model for summary
/// rendering and omits unrelated imports, types, graph edges, and diagnostics.
#[derive(Debug, Clone, Default)]
pub struct SummaryFileProjection {
    /// Completeness of this file's published declaration inventory.
    pub parse_completeness: ParseCompleteness,
    /// The roots of the rendering hierarchy. A wrapper analyzer may prune
    /// synthetic entries from this list and from `children`, so neither is a
    /// declaration inventory.
    pub top_level_declarations: Vec<CodeUnit>,
    /// Every declaration the file publishes, in a deterministic order. This
    /// mirrors `FileState::declarations` and is the authoritative per-file
    /// inventory: it reaches declarations that no rendering hierarchy exposes,
    /// such as a named method inside an anonymous class. File scopes are
    /// excluded, matching the workspace declaration inventory.
    pub declarations: Vec<CodeUnit>,
    pub signatures: HashMap<CodeUnit, Vec<String>>,
    pub ranges: HashMap<CodeUnit, Vec<Range>>,
    pub children: HashMap<CodeUnit, Vec<CodeUnit>>,
}

/// Test evidence attached to a symbol-search candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSymbolTestVerdict {
    Test,
    Production,
    /// Local evidence proves production, but a parent may gate the whole file.
    LocalProductionNeedsFileCheck,
    /// Local evidence could not be read; retry the declaration classifier.
    Unknown,
}

/// Persisted facts needed to rank and render one symbol-search result without
/// hydrating the complete source file state.
#[derive(Debug, Clone)]
pub struct SearchSymbolCandidate {
    pub code_unit: CodeUnit,
    pub primary_range: Option<Range>,
    /// Whether the declaration has another persisted physical occurrence.
    /// This lets consumers avoid loading every range merely to distinguish
    /// the overwhelmingly common single-occurrence case.
    pub has_multiple_ranges: bool,
    /// The second persisted physical occurrence, when present.
    pub secondary_range: Option<Range>,
    /// Whether persisted occurrences continue beyond `secondary_range`.
    pub has_more_ranges: bool,
    /// Whether complete per-occurrence signature metadata proves that every
    /// physical range is a callable definition rather than a prototype.
    pub all_ranges_are_definitions: bool,
    /// Whether the persisted declaration represents a type alias. This keeps
    /// `search_symbols` rendering out of the complete file-state path.
    pub is_type_alias: bool,
    /// Per-declaration and, where needed, file-level test evidence (#1102, #11385).
    pub test_verdict: SearchSymbolTestVerdict,
}

/// A tree-sitter parse-error span captured during analysis so the LSP
/// diagnostic handler can skip re-parsing on every request. `kind` records
/// whether tree-sitter flagged the span as an `ERROR` node or a `MISSING`
/// child; for missing nodes we also keep the grammar's expected-node name so
/// the diagnostic message reads "missing foo".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub range: Range,
    pub kind: ParseErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// A tree-sitter `ERROR` node — unexpected/unparseable input.
    Error,
    /// A `MISSING` node — the parser inserted a placeholder for a token the
    /// grammar required. The wrapped string is the node kind that was
    /// expected (e.g. `"}"`, `";"`).
    Missing(String),
    /// A construct the parse opened and never closed before the end of the
    /// file, so the tree's root is the ERROR node tree-sitter wraps around
    /// whatever was still open (#3501). The wrapped string is the opening
    /// token (e.g. `"#ifndef"`, `"{"`), and the range is that token's.
    Unclosed(String),
}

/// Whether every declaration a file publishes is a reading of a completed
/// parse, persisted with the file's other analysis facts (#3501).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ParseCompleteness {
    /// No published declaration depends on a construct the parse left open.
    #[default]
    Complete,
    /// The parse ended inside a construct it never closed, and at least one
    /// published declaration lies inside that construct, so its scope and
    /// nesting are a recovery claim. The file is never reported complete.
    Partial,
}

impl ParseCompleteness {
    /// The value the analyzer store persists.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
        }
    }

    /// The value for a recognized persisted label.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "complete" => Some(Self::Complete),
            "partial" => Some(Self::Partial),
            _ => None,
        }
    }
}

/// Comment line counts and span lines for a [`CodeUnit`], with optional roll-up
/// of nested declarations (e.g. methods inside a class). Mirrors brokk-shared
/// `CommentDensityStats` field-for-field so report output stays byte-for-byte
/// equivalent to brokk-core MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentDensityStats {
    pub fq_name: String,
    pub relative_path: String,
    pub header_comment_lines: u32,
    pub inline_comment_lines: u32,
    /// Lines covered by this declaration's ranges (may sum overload ranges).
    pub span_lines: u32,
    /// Header lines including nested declarations (for class-like units equals own plus children).
    pub rolled_up_header_comment_lines: u32,
    /// Inline lines including nested declarations.
    pub rolled_up_inline_comment_lines: u32,
    /// Span lines including nested declarations (sum of descendant spans for roll-up).
    pub rolled_up_span_lines: u32,
}

/// Tunable weights for test-assertion smell detection. Mirrors the Brokk
/// analyzer defaults so MCP output stays behaviorally aligned when Bifrost is
/// used as a drop-in replacement for this tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestAssertionWeights {
    pub no_assertion_weight: i32,
    pub tautological_assertion_weight: i32,
    pub constant_truth_weight: i32,
    pub constant_equality_weight: i32,
    pub nullness_only_weight: i32,
    pub shallow_assertion_only_weight: i32,
    pub overspecified_literal_weight: i32,
    pub anonymous_test_double_weight: i32,
    pub repeated_anonymous_test_double_weight: i32,
    pub meaningful_assertion_credit: i32,
    pub meaningful_assertion_credit_cap: i32,
    pub large_literal_length_threshold: i32,
}

impl TestAssertionWeights {
    pub fn defaults() -> Self {
        Self {
            no_assertion_weight: 5,
            tautological_assertion_weight: 6,
            constant_truth_weight: 4,
            constant_equality_weight: 4,
            nullness_only_weight: 2,
            shallow_assertion_only_weight: 2,
            overspecified_literal_weight: 2,
            anonymous_test_double_weight: 3,
            repeated_anonymous_test_double_weight: 5,
            meaningful_assertion_credit: 1,
            meaningful_assertion_credit_cap: 4,
            large_literal_length_threshold: 120,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestAssertionSmell {
    pub file: ProjectFile,
    pub enclosing_fq_name: String,
    pub assertion_kind: String,
    pub score: i32,
    pub assertion_count: i32,
    pub reasons: Vec<String>,
    pub excerpt: String,
    pub start_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestAssertionAnalysis {
    pub findings: Vec<TestAssertionSmell>,
    /// Candidates consumed from an explicit work budget. `None` means the
    /// analyzer preserves its legacy unbounded implementation.
    pub inspected_candidates: Option<usize>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneSmellWeights {
    pub min_normalized_tokens: i32,
    pub min_similarity_percent: i32,
    pub shingle_size: i32,
    pub min_shared_shingles: i32,
    pub ast_similarity_percent: i32,
}

impl CloneSmellWeights {
    pub fn defaults() -> Self {
        Self {
            min_normalized_tokens: 12,
            min_similarity_percent: 60,
            shingle_size: 2,
            min_shared_shingles: 3,
            ast_similarity_percent: 70,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneSmell {
    pub file: ProjectFile,
    pub enclosing_fq_name: String,
    pub peer_file: ProjectFile,
    pub peer_enclosing_fq_name: String,
    pub score: i32,
    pub normalized_token_count: i32,
    pub reasons: Vec<String>,
    pub excerpt: String,
    pub peer_excerpt: String,
}

/// Tunable weights for the exception-handling smell heuristic. Mirrors
/// brokk-shared `IAnalyzer.ExceptionSmellWeights` field-for-field; callers
/// can override individual fields by passing positive values and otherwise
/// fall back to [`ExceptionSmellWeights::defaults`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionSmellWeights {
    pub generic_throwable_weight: i32,
    pub generic_exception_weight: i32,
    pub generic_runtime_exception_weight: i32,
    pub empty_body_weight: i32,
    pub comment_only_body_weight: i32,
    pub small_body_weight: i32,
    pub log_only_weight: i32,
    pub meaningful_body_credit_per_statement: i32,
    pub meaningful_body_statement_threshold: i32,
    pub small_body_max_statements: i32,
}

impl ExceptionSmellWeights {
    /// Default weights copied verbatim from brokk-shared
    /// `IAnalyzer.ExceptionSmellWeights.defaults()` — keep these in lock-step
    /// so identical input files produce identical scores across the two MCP
    /// servers.
    pub fn defaults() -> Self {
        Self {
            generic_throwable_weight: 5,
            generic_exception_weight: 3,
            generic_runtime_exception_weight: 2,
            empty_body_weight: 5,
            comment_only_body_weight: 4,
            small_body_weight: 2,
            log_only_weight: 2,
            meaningful_body_credit_per_statement: 1,
            meaningful_body_statement_threshold: 6,
            small_body_max_statements: 2,
        }
    }
}

/// One suspicious catch handler reported by the analyzer. Mirrors
/// brokk-shared `IAnalyzer.ExceptionHandlingSmell`. Not serde-derived —
/// the embedded [`ProjectFile`] is only constructed inside the analyzer
/// and the report layer rebuilds the rendered table from these in-memory
/// values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionHandlingSmell {
    pub file: ProjectFile,
    pub enclosing_fq_name: String,
    pub catch_type: String,
    pub score: i32,
    pub body_statement_count: u32,
    pub reasons: Vec<String>,
    pub excerpt: String,
    /// Source byte offset of the `catch` clause; used as the deterministic
    /// tie-breaker when two findings share score, file, and enclosing symbol.
    /// Not surfaced in the markdown report — kept here so callers ranking or
    /// deduping can stay stable.
    pub start_byte: usize,
}

/// Capability-honest result of analyzing one file for exception-handling
/// smells. An empty [`Self::Analyzed`] result is authoritative; unsupported
/// semantics and analysis failures must never be represented as clean files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExceptionHandlingAnalysis {
    Analyzed(Vec<ExceptionHandlingSmell>),
    Unsupported { reason: String },
    Failed { message: String },
}

/// Whether `byte` lies in the half-open byte range `[start_byte, end_byte)`.
pub const fn byte_range_contains(start_byte: usize, end_byte: usize, byte: usize) -> bool {
    start_byte <= byte && byte < end_byte
}

impl Range {
    pub fn contains(&self, other: &Range) -> bool {
        self.start_byte <= other.start_byte && self.end_byte >= other.end_byte
    }

    /// Mirrors brokk-shared `Range.isEmpty()` so the maintainability-size
    /// heuristic skips degenerate ranges identically to the JVM analyzer.
    pub fn is_empty(&self) -> bool {
        self.start_line == self.end_line && self.start_byte == self.end_byte
    }

    /// Number of source lines this range spans. Matches brokk-shared
    /// `IAnalyzer.spanLines(Range)`: empty ranges report `0`, non-empty
    /// ranges report at least `1`.
    ///
    /// API note: brokk-shared puts this on `IAnalyzer` (static helper);
    /// bifrost places it on `Range` because the computation depends only
    /// on the range's own fields. Do not "re-align" by adding a trait
    /// method — the current placement is intentional.
    pub fn span_lines(&self) -> u32 {
        if self.is_empty() {
            return 0;
        }
        let diff = self.end_line.saturating_sub(self.start_line) + 1;
        diff.max(1) as u32
    }
}

/// Tunable thresholds for the long-method / god-object maintainability-size
/// heuristic. Mirrors brokk-shared `IAnalyzer.MaintainabilitySizeSmellWeights`
/// field-for-field; the brokk-core MCP wrapper falls back to
/// [`MaintainabilitySizeSmellWeights::defaults`] whenever a knob is `<= 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainabilitySizeSmellWeights {
    pub long_method_span_lines: i32,
    pub high_complexity_threshold: i32,
    pub god_object_span_lines: i32,
    pub god_object_direct_children: i32,
    pub god_object_functions: i32,
    pub helper_sprawl_functions: i32,
    pub helper_sprawl_workflow_lines: i32,
    pub file_module_leeway_multiplier: i32,
}

impl MaintainabilitySizeSmellWeights {
    /// Default thresholds copied verbatim from brokk-shared
    /// `IAnalyzer.MaintainabilitySizeSmellWeights.defaults()`. Keep these in
    /// lock-step so identical input files produce identical scores across
    /// the two MCP servers.
    pub fn defaults() -> Self {
        Self {
            long_method_span_lines: 80,
            high_complexity_threshold: 10,
            god_object_span_lines: 300,
            god_object_direct_children: 20,
            god_object_functions: 15,
            helper_sprawl_functions: 10,
            helper_sprawl_workflow_lines: 60,
            file_module_leeway_multiplier: 2,
        }
    }
}

/// One oversized function/class/module finding reported by the
/// maintainability-size heuristic. Mirrors brokk-shared
/// `IAnalyzer.MaintainabilitySizeSmell`. Not serde-derived — the embedded
/// [`CodeUnit`] only round-trips through analyzer state, and the report
/// layer renders directly from these in-memory values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainabilitySizeSmell {
    pub code_unit: CodeUnit,
    pub range: Range,
    pub score: i32,
    pub own_span_lines: u32,
    pub descendant_span_lines: u32,
    pub direct_child_count: u32,
    pub function_count: u32,
    pub nested_type_count: u32,
    pub max_function_span_lines: u32,
    pub max_cyclomatic_complexity: u32,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredImportPath {
    pub segments: Vec<String>,
    /// Parser-derived import form. This lets consumers distinguish
    /// `import pkg.mod` from `from pkg import mod` without reparsing text.
    #[serde(default)]
    pub kind: Option<StructuredImportPathKind>,
    /// Lexical namespace/package prefixes at the import declaration, ordered
    /// from outermost to innermost and derived by the language parser.
    #[serde(default)]
    pub lexical_prefixes: Vec<String>,
    /// Parser-derived lexical containers surrounding the import, ordered
    /// outermost to innermost.
    #[serde(default)]
    pub lexical_scopes: Vec<StructuredImportScope>,
    /// Start byte of the import declaration, used for source-order visibility.
    #[serde(default)]
    pub declaration_start_byte: usize,
}

impl StructuredImportPath {
    /// Render all path segments joined by `separator`. Shared by adapters
    /// that reimplement plain segment-joining over this model, e.g. go's
    /// `/`-joined package path and scala's `.`-joined qualified names. Only
    /// a drop-in replacement for call sites that join the *whole* segment
    /// list; slicing/prefix joins over a subset of segments stay bespoke.
    pub fn render_segments(&self, separator: &str) -> String {
        self.segments.join(separator)
    }

    pub const fn is_static_member_import(&self) -> bool {
        matches!(self.kind, Some(StructuredImportPathKind::StaticMember))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StructuredImportPathKind {
    Namespace,
    ImportFrom,
    /// A member import declared with a `static` token (Java's
    /// `import static a.b.C.member;`). The parser records the token so
    /// consumers never re-derive staticness from `raw_snippet` text.
    StaticMember,
    /// A Rust `extern crate` declaration. The parser records this distinct
    /// binding form because it introduces the crate itself rather than the
    /// names exported by a `use` path.
    ExternCrate,
    /// A PHP include/require whose path was folded to a workspace-relative
    /// file path.
    FileInclude,
    /// A PHP include/require whose target depends on runtime state.
    DynamicInclude,
}

impl StructuredImportPathKind {
    /// The spelling this variant is stored under in
    /// `source_imports.path_kind`. That column's `CHECK` lists exactly these
    /// strings, so the enum and the schema's closed vocabulary stay one
    /// declaration apart instead of drifting.
    pub const fn persist_tag(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::ImportFrom => "import_from",
            Self::StaticMember => "static_member",
            Self::ExternCrate => "extern_crate",
            Self::FileInclude => "file_include",
            Self::DynamicInclude => "dynamic_include",
        }
    }

    pub fn from_persist_tag(tag: &str) -> Option<Self> {
        match tag {
            "namespace" => Some(Self::Namespace),
            "import_from" => Some(Self::ImportFrom),
            "static_member" => Some(Self::StaticMember),
            "extern_crate" => Some(Self::ExternCrate),
            "file_include" => Some(Self::FileInclude),
            "dynamic_include" => Some(Self::DynamicInclude),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredImportScope {
    pub start_byte: usize,
    pub end_byte: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportInfo {
    pub raw_snippet: String,
    pub is_wildcard: bool,
    /// The import is anchored outside its ordinary lexical context. C#'s
    /// `global using` and Rust's leading-`::` use path are examples. It is
    /// recorded by the parser because consumers otherwise have to recover the
    /// anchor from `raw_snippet` text.
    #[serde(default)]
    pub is_global: bool,
    pub identifier: Option<String>,
    pub alias: Option<String>,
    /// Parser-derived path components. Language adapters should populate this
    /// from syntax-tree fields instead of making consumers recover structure
    /// from `raw_snippet`.
    #[serde(default)]
    pub path: Option<StructuredImportPath>,
    /// Byte span of the token that spells the name this import binds in the
    /// importing scope: the alias token when the import is renamed, the
    /// imported name's own token otherwise. This is what tells two rows of one
    /// declaration (`from pkg import alpha, beta`) apart structurally. `None`
    /// when the adapter cannot point at one token: a wildcard binds no single
    /// name, and some desugared forms spell the bound name only inside a
    /// compound token.
    #[serde(default)]
    pub binder_span: Option<crate::analyzer::structural::facts::Span>,
}

impl ImportInfo {
    /// The name this import binds in the importing scope: the explicit
    /// `alias` if the language recorded one, otherwise the parsed
    /// `identifier`, otherwise the tail (last segment) of the structured
    /// import path when the parser recorded one and neither of the above is
    /// present.
    ///
    /// This is the common `alias ?? identifier ?? tail-of-path` desugar shape
    /// shared by several language adapters. It is intentionally narrow: a
    /// site should only switch to it when its own fallback order and
    /// tail-of-path semantics agree with this one exactly (some languages
    /// normalize separators, split on a different delimiter, or fall back to
    /// something other than the last path segment — those stay bespoke).
    pub fn local_name(&self) -> Option<&str> {
        self.alias
            .as_deref()
            .or(self.identifier.as_deref())
            .or_else(|| {
                self.path
                    .as_ref()
                    .and_then(|path| path.segments.last())
                    .map(String::as_str)
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticDiagnostic {
    pub range: Range,
    pub source: &'static str,
    pub kind: &'static str,
    pub message: String,
}

/// The structured surface that a semantic name lookup checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticDiagnosticDomain {
    LexicalScope { file: PathBuf, range: Range },
    Module { name: String },
    Package { name: String },
    Type { name: String },
    MemberSurface { owner: String, member: String },
}

/// Complete evidence that a symbol does not exist in a checked domain.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SemanticAbsenceProof {
    pub range: Range,
    pub domain: SemanticDiagnosticDomain,
    pub boundary: BoundaryStatus,
}

/// A typed cause that prevents a semantic lookup from proving absence.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticDiagnosticIncompleteReason {
    CanonicalFactsUnavailable {
        detail: String,
    },
    MissingDependencyDiscovery {
        boundary: BoundaryStatus,
    },
    StaleGeneration {
        expected: u64,
        actual: u64,
    },
    Cancelled,
    Truncated,
    UnsupportedSemantics {
        detail: String,
    },
    DynamicBehavior {
        detail: String,
    },
    RuntimeUnavailable {
        detail: String,
    },
    CorruptSemanticPack {
        detail: String,
    },
    UnsupportedGeneratedSurface {
        detail: String,
    },
    PackExtractionGap {
        pack_id: String,
        declaration: String,
    },
    TypeForwardBoundary {
        detail: String,
    },
}

impl SemanticDiagnosticIncompleteReason {
    pub fn missing_dependency_discovery(boundary: BoundaryStatus) -> Self {
        Self::MissingDependencyDiscovery { boundary }
    }
}

/// The result of one structured lookup made while collecting diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticDiagnosticOutcome {
    Resolved {
        range: Range,
        boundary: BoundaryStatus,
    },
    Ambiguous {
        range: Range,
        boundaries: Vec<BoundaryStatus>,
    },
    Absent(SemanticAbsenceProof),
    Incomplete {
        range: Option<Range>,
        reasons: Vec<SemanticDiagnosticIncompleteReason>,
    },
}

/// Whether every diagnostic candidate in one request had complete evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticDiagnosticReportStatus {
    Complete,
    Incomplete,
}

/// Semantic diagnostics and the structured proof or suppression result behind them.
///
/// The fields stay private so a caller cannot add an error without a complete
/// [`SemanticAbsenceProof`]. Parse diagnostics use a separate LSP path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticDiagnosticReport {
    diagnostics: Vec<SemanticDiagnostic>,
    outcomes: Vec<SemanticDiagnosticOutcome>,
    status: SemanticDiagnosticReportStatus,
}

impl Default for SemanticDiagnosticReport {
    fn default() -> Self {
        Self {
            diagnostics: Vec::new(),
            outcomes: Vec::new(),
            status: SemanticDiagnosticReportStatus::Complete,
        }
    }
}

impl SemanticDiagnosticReport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Convert diagnostics that a language collector proved absent from the
    /// complete workspace-local lexical surface it checked.
    pub fn from_workspace_absences(
        file: &ProjectFile,
        diagnostics: Vec<SemanticDiagnostic>,
    ) -> Self {
        let mut report = Self::new();
        for diagnostic in diagnostics {
            let range = diagnostic.range;
            report.push_absent(
                SemanticAbsenceProof {
                    range,
                    domain: SemanticDiagnosticDomain::LexicalScope {
                        file: file.rel_path().to_path_buf(),
                        range,
                    },
                    boundary: BoundaryStatus::WorkspaceLocal,
                },
                diagnostic,
            );
        }
        report
    }

    pub fn push_resolved(&mut self, range: Range, boundary: BoundaryStatus) {
        self.outcomes
            .push(SemanticDiagnosticOutcome::Resolved { range, boundary });
    }

    pub fn push_ambiguous(&mut self, range: Range, boundaries: Vec<BoundaryStatus>) {
        assert!(!boundaries.is_empty(), "ambiguity must name a boundary");
        self.outcomes
            .push(SemanticDiagnosticOutcome::Ambiguous { range, boundaries });
    }

    pub fn push_absent(&mut self, proof: SemanticAbsenceProof, diagnostic: SemanticDiagnostic) {
        assert!(
            matches!(
                proof.boundary,
                BoundaryStatus::WorkspaceLocal | BoundaryStatus::ExternalIndexed
            ),
            "absence proof requires a complete boundary"
        );
        assert_eq!(
            proof.range, diagnostic.range,
            "absence proof and diagnostic must identify the same source range"
        );
        self.outcomes.push(SemanticDiagnosticOutcome::Absent(proof));
        self.diagnostics.push(diagnostic);
    }

    pub fn push_incomplete(
        &mut self,
        range: Option<Range>,
        reasons: Vec<SemanticDiagnosticIncompleteReason>,
    ) {
        assert!(
            !reasons.is_empty(),
            "incomplete outcome must state a reason"
        );
        self.outcomes
            .push(SemanticDiagnosticOutcome::Incomplete { range, reasons });
        self.status = SemanticDiagnosticReportStatus::Incomplete;
    }

    /// Replace otherwise-proven absences whose checked domain intersects an
    /// external knowledge gap. The diagnostic paired with a degraded absence
    /// is removed because incomplete evidence must never emit an error.
    pub fn degrade_absences(
        &mut self,
        mut reason_for: impl FnMut(
            &SemanticDiagnosticDomain,
        ) -> Option<SemanticDiagnosticIncompleteReason>,
    ) {
        let mut diagnostics = std::mem::take(&mut self.diagnostics).into_iter();
        let mut retained = Vec::new();
        for outcome in &mut self.outcomes {
            let SemanticDiagnosticOutcome::Absent(proof) = outcome else {
                continue;
            };
            let diagnostic = diagnostics
                .next()
                .expect("every absence outcome has one diagnostic");
            if let Some(reason) = reason_for(&proof.domain) {
                *outcome = SemanticDiagnosticOutcome::Incomplete {
                    range: Some(proof.range),
                    reasons: vec![reason],
                };
                self.status = SemanticDiagnosticReportStatus::Incomplete;
            } else {
                retained.push(diagnostic);
            }
        }
        debug_assert!(
            diagnostics.next().is_none(),
            "every semantic diagnostic has one absence outcome"
        );
        self.diagnostics = retained;
    }

    pub fn diagnostics(&self) -> &[SemanticDiagnostic] {
        &self.diagnostics
    }

    pub fn outcomes(&self) -> &[SemanticDiagnosticOutcome] {
        &self.outcomes
    }

    /// Iterate over every reason that made one of this report's outcomes incomplete.
    pub fn incomplete_reasons(&self) -> impl Iterator<Item = &SemanticDiagnosticIncompleteReason> {
        self.outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                SemanticDiagnosticOutcome::Incomplete { reasons, .. } => Some(reasons),
                _ => None,
            })
            .flatten()
    }

    pub fn status(&self) -> SemanticDiagnosticReportStatus {
        self.status
    }

    pub fn into_diagnostics(self) -> Vec<SemanticDiagnostic> {
        self.diagnostics
    }
}

pub fn push_absent_diagnostic(
    report: &mut SemanticDiagnosticReport,
    diagnostic_count: &mut usize,
    absence: SemanticAbsenceProof,
    source: &'static str,
    kind: &'static str,
    message: String,
) {
    let range = absence.range;
    report.push_absent(
        absence,
        SemanticDiagnostic {
            range,
            source,
            kind,
            message,
        },
    );
    *diagnostic_count += 1;
}

impl std::ops::Deref for SemanticDiagnosticReport {
    type Target = [SemanticDiagnostic];

    fn deref(&self) -> &Self::Target {
        self.diagnostics()
    }
}

impl IntoIterator for SemanticDiagnosticReport {
    type Item = SemanticDiagnostic;
    type IntoIter = std::vec::IntoIter<SemanticDiagnostic>;

    fn into_iter(self) -> Self::IntoIter {
        self.diagnostics.into_iter()
    }
}

/// The published value domains of the `language` and `unit_kind` row fields are
/// hand-written label lists, because neither `config_label` nor
/// `display_lowercase` can be mapped over its enum in a const. These tests pin
/// each list to the function it mirrors (issue #2515).
#[cfg(test)]
mod value_domain_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#2515: valid language labels could drift outside the relational predicate domain")]
    fn every_language_config_label_is_published_in_variant_order() {
        let mapped = Language::ALL
            .iter()
            .map(|language| language.config_label())
            .collect::<Vec<_>>();
        assert_eq!(mapped, Language::CONFIG_LABELS);
        for language in Language::ANALYZABLE {
            assert!(Language::ALL.contains(&language), "{language:?}");
        }
        // `none` is a published value a row can carry, but it names no
        // analyzable language, so only the analyzable labels round-trip.
        for language in Language::ANALYZABLE {
            assert_eq!(
                Language::from_config_label(language.config_label()),
                Some(language)
            );
        }
    }

    #[test]
    #[hardwon("#2515: valid unit-kind labels could drift outside the relational predicate domain")]
    fn every_code_unit_kind_label_is_published_in_variant_order() {
        let mapped = CodeUnitType::ALL
            .iter()
            .map(CodeUnitType::display_lowercase)
            .collect::<Vec<_>>();
        assert_eq!(mapped, CodeUnitType::DISPLAY_LOWERCASE_LABELS);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclarationKind {
    Parameter,
    TypeParameter,
    ReceiverParameter,
    ImportAlias,
    StatementLabel,
    LocalVariable,
    CatchParameter,
    EnhancedForVariable,
    LambdaParameter,
    PatternVariable,
    ResourceVariable,
    /// A named field whose containing type has no workspace CodeUnit.
    Field,
    /// An item declared inside an executable or block scope.
    ///
    /// Rust items are scope-wide lexical binders even inside a block, so a
    /// reference resolves to them exactly, but the parser-unit inventory is
    /// module-owned and cannot represent them. Publishing them as out-of-graph
    /// canonical source declarations gives navigation a located, honest,
    /// non-navigable target instead of an unavailable operation.
    BlockLocalItem,
    /// A block-local type declaration with no parser CodeUnit.
    BlockLocalType,
}

impl DeclarationKind {
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "parameter" => Some(Self::Parameter),
            "type_parameter" => Some(Self::TypeParameter),
            "receiver_parameter" => Some(Self::ReceiverParameter),
            "import_alias" => Some(Self::ImportAlias),
            "statement_label" => Some(Self::StatementLabel),
            "local_variable" => Some(Self::LocalVariable),
            "catch_parameter" => Some(Self::CatchParameter),
            "enhanced_for_variable" => Some(Self::EnhancedForVariable),
            "lambda_parameter" => Some(Self::LambdaParameter),
            "pattern_variable" => Some(Self::PatternVariable),
            "resource_variable" => Some(Self::ResourceVariable),
            "field" => Some(Self::Field),
            "block_local_item" => Some(Self::BlockLocalItem),
            "block_local_type" => Some(Self::BlockLocalType),
            _ => None,
        }
    }

    /// Stable snake_case label for wire output and rendering.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Parameter => "parameter",
            Self::TypeParameter => "type_parameter",
            Self::ReceiverParameter => "receiver_parameter",
            Self::ImportAlias => "import_alias",
            Self::StatementLabel => "statement_label",
            Self::LocalVariable => "local_variable",
            Self::CatchParameter => "catch_parameter",
            Self::EnhancedForVariable => "enhanced_for_variable",
            Self::LambdaParameter => "lambda_parameter",
            Self::PatternVariable => "pattern_variable",
            Self::ResourceVariable => "resource_variable",
            Self::Field => "field",
            Self::BlockLocalItem => "block_local_item",
            Self::BlockLocalType => "block_local_type",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclarationInfo {
    pub identifier: String,
    pub kind: DeclarationKind,
    pub range: Range,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeBaseMetrics {
    pub file_count: usize,
    pub declaration_count: usize,
}

impl CodeBaseMetrics {
    pub fn new(file_count: usize, declaration_count: usize) -> Self {
        Self {
            file_count,
            declaration_count,
        }
    }
}

pub fn metrics_from_declarations(
    declarations: impl IntoIterator<Item = CodeUnit>,
) -> CodeBaseMetrics {
    let declarations: Vec<CodeUnit> = declarations.into_iter().collect();
    let file_count = declarations
        .iter()
        .map(|cu| cu.source().clone())
        .collect::<BTreeSet<_>>()
        .len();
    CodeBaseMetrics::new(file_count, declarations.len())
}

#[cfg(test)]
mod structured_type_identity_tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    fn hash(identity: &StructuredTypeIdentity) -> u64 {
        let mut hasher = DefaultHasher::new();
        identity.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn flat_identity_operations_are_stack_safe_on_deep_types() {
        std::thread::Builder::new()
            .name("flat-structured-type".to_string())
            .stack_size(64 * 1024)
            .spawn(|| {
                let mut builder = StructuredTypeIdentityBuilder::default();
                let name = StructuredTypeName::new(
                    vec!["example.com/service".to_string(), "Service".to_string()],
                    Vec::new(),
                    false,
                )
                .expect("structured name");
                let mut root = builder.named(name).expect("named node");
                for _ in 1..MAX_STRUCTURED_TYPE_IDENTITY_NODES {
                    root = builder.pointer(root).expect("pointer node");
                }
                assert!(
                    builder.pointer(root).is_none(),
                    "builder must reject identities beyond the fixed admission cap"
                );
                let identity = builder.finish(root).expect("deep flat identity");
                assert!(
                    identity.clone().wrap_pointer().is_none(),
                    "finished identities must preserve the same admission cap"
                );

                let cloned = identity.clone();
                assert_eq!(identity, cloned);
                assert_eq!(hash(&identity), hash(&cloned));

                let bytes = bincode::serialize(&identity).expect("serialize flat identity");
                let decoded: StructuredTypeIdentity =
                    bincode::deserialize(&bytes).expect("deserialize flat identity");
                assert_eq!(identity, decoded);
                assert_eq!(hash(&identity), hash(&decoded));

                let metadata = SignatureMetadata::new("deep", Vec::new())
                    .with_return_type_identity(Some(decoded));
                let bytes = bincode::serialize(&metadata).expect("serialize signature metadata");
                let decoded: SignatureMetadata =
                    bincode::deserialize(&bytes).expect("deserialize signature metadata");
                assert_eq!(metadata, decoded);
            })
            .expect("spawn small-stack thread")
            .join()
            .expect("flat structured-type operations must not overflow");
    }

    #[test]
    fn bounded_regression_shared_child_dags_compare_and_hash_in_linear_arena_work() {
        const DEPTH: usize = 80;

        let leaf_name = || {
            StructuredTypeName::new(vec!["Leaf".to_string()], Vec::new(), false)
                .expect("structured leaf")
        };

        let mut shared_builder = StructuredTypeIdentityBuilder::default();
        let mut shared_root = shared_builder.named(leaf_name()).expect("shared leaf node");
        for _ in 0..DEPTH {
            shared_root = shared_builder
                .map(shared_root, shared_root)
                .expect("shared map node");
        }
        let shared = shared_builder
            .finish(shared_root)
            .expect("shared-child identity");

        // Build the same expanded shape with one level represented by two
        // distinct-but-equivalent subgraphs. Equality and hashing must not
        // depend on arena sharing.
        let mut split_builder = StructuredTypeIdentityBuilder::default();
        let left_leaf = split_builder.named(leaf_name()).expect("left leaf");
        let right_leaf = split_builder.named(leaf_name()).expect("right leaf");
        let left = split_builder
            .map(left_leaf, left_leaf)
            .expect("left shared map");
        let right = split_builder
            .map(right_leaf, right_leaf)
            .expect("right shared map");
        let mut split_root = split_builder.map(left, right).expect("split map root");
        for _ in 2..DEPTH {
            split_root = split_builder
                .map(split_root, split_root)
                .expect("shared split-map node");
        }
        let split = split_builder
            .finish(split_root)
            .expect("differently shared identity");

        assert_eq!(shared, split);
        assert_eq!(hash(&shared), hash(&split));

        let mut visits = 0usize;
        assert_eq!(
            shared.structurally_eq_with(&split, || {
                visits += 1;
                true
            }),
            Some(true)
        );
        assert_eq!(
            visits,
            shared.nodes.len() + split.nodes.len(),
            "bounded equality must inspect each reachable arena node once"
        );
    }

    #[test]
    fn lvalue_and_rvalue_reference_shapes_have_distinct_stable_identities() {
        let name = || {
            StructuredTypeName::new(
                vec!["std".to_string(), "string".to_string()],
                Vec::new(),
                false,
            )
            .expect("structured name")
        };

        let mut lvalue_builder = StructuredTypeIdentityBuilder::default();
        let lvalue_leaf = lvalue_builder.named(name()).expect("lvalue leaf");
        let lvalue_root = lvalue_builder
            .reference(lvalue_leaf)
            .expect("lvalue reference");
        let lvalue = lvalue_builder.finish(lvalue_root).expect("lvalue identity");

        let mut rvalue_builder = StructuredTypeIdentityBuilder::default();
        let rvalue_leaf = rvalue_builder.named(name()).expect("rvalue leaf");
        let rvalue_root = rvalue_builder
            .rvalue_reference(rvalue_leaf)
            .expect("rvalue reference");
        let rvalue = rvalue_builder.finish(rvalue_root).expect("rvalue identity");

        assert_ne!(lvalue, rvalue);
        assert_ne!(hash(&lvalue), hash(&rvalue));
        assert!(lvalue.is_reference());
        assert!(rvalue.is_reference());
        assert!(matches!(
            lvalue.view(lvalue.root_id()),
            Some(StructuredTypeNodeView::Reference(_))
        ));
        assert!(matches!(
            rvalue.view(rvalue.root_id()),
            Some(StructuredTypeNodeView::RvalueReference(_))
        ));

        let decoded: StructuredTypeIdentity =
            bincode::deserialize(&bincode::serialize(&rvalue).expect("serialize rvalue identity"))
                .expect("deserialize rvalue identity");
        assert_eq!(rvalue, decoded);
        assert_eq!(hash(&rvalue), hash(&decoded));
    }

    #[test]
    fn deserialization_rejects_structured_identity_above_node_cap() {
        let name = StructuredTypeName::new(vec!["Service".to_string()], Vec::new(), false)
            .expect("structured name");
        let mut nodes = Vec::with_capacity(MAX_STRUCTURED_TYPE_IDENTITY_NODES + 1);
        nodes.push(StructuredTypeNode::Named(name));
        for index in 1..=MAX_STRUCTURED_TYPE_IDENTITY_NODES {
            nodes.push(StructuredTypeNode::Pointer(StructuredTypeNodeId(
                u32::try_from(index - 1).expect("bounded test index"),
            )));
        }
        let wire = StructuredTypeIdentityWire {
            nodes: BoundedStructuredTypeNodes(nodes),
            root: StructuredTypeNodeId(
                u32::try_from(MAX_STRUCTURED_TYPE_IDENTITY_NODES).expect("bounded test root"),
            ),
        };
        let bytes = bincode::serialize(&wire).expect("serialize oversized identity");

        assert!(
            bincode::deserialize::<StructuredTypeIdentity>(&bytes).is_err(),
            "deserialization must reject the oversized node sequence before accepting it"
        );
    }

    #[test]
    fn resource_bound_rejects_oversized_structured_name_length_prefixes() {
        let oversized_component_count =
            u64::try_from(MAX_STRUCTURED_TYPE_NAME_COMPONENTS + 1).unwrap();
        assert!(
            bincode::deserialize::<StructuredTypeName>(&oversized_component_count.to_le_bytes())
                .is_err(),
            "the path component count must be rejected from its length prefix"
        );

        let oversized_string_bytes =
            u64::try_from(MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES + 1).unwrap();
        let mut oversized_path_string = Vec::new();
        oversized_path_string.extend_from_slice(&1_u64.to_le_bytes());
        oversized_path_string.extend_from_slice(&oversized_string_bytes.to_le_bytes());
        assert!(
            bincode::deserialize::<StructuredTypeName>(&oversized_path_string).is_err(),
            "a path string must be rejected from its length prefix before reading its payload"
        );

        let mut oversized_lexical_string = Vec::new();
        oversized_lexical_string.extend_from_slice(&1_u64.to_le_bytes());
        oversized_lexical_string.extend_from_slice(&1_u64.to_le_bytes());
        oversized_lexical_string.push(b'S');
        oversized_lexical_string.extend_from_slice(&1_u64.to_le_bytes());
        oversized_lexical_string.extend_from_slice(&oversized_string_bytes.to_le_bytes());
        assert!(
            bincode::deserialize::<StructuredTypeName>(&oversized_lexical_string).is_err(),
            "a lexical-scope string must be rejected from its length prefix before reading its payload"
        );
    }

    #[test]
    fn resource_bound_rejects_oversized_generic_argument_length_prefix() {
        let mut builder = StructuredTypeIdentityBuilder::default();
        let name = StructuredTypeName::new(vec!["Service".to_string()], Vec::new(), false)
            .expect("structured name");
        let base = builder.named(name).expect("named node");
        let generic = builder.generic(base, Vec::new()).expect("generic node");
        let identity = builder.finish(generic).expect("structured identity");
        let mut bytes = bincode::serialize(&identity).expect("serialize generic identity");

        let argument_length_offset = bytes
            .len()
            .checked_sub(std::mem::size_of::<u64>() + std::mem::size_of::<u32>())
            .expect("generic identity wire suffix");
        assert_eq!(
            &bytes[argument_length_offset..argument_length_offset + std::mem::size_of::<u64>()],
            &0_u64.to_le_bytes(),
            "the empty generic argument vector precedes the root node id"
        );
        bytes[argument_length_offset..argument_length_offset + std::mem::size_of::<u64>()]
            .copy_from_slice(
                &u64::try_from(MAX_STRUCTURED_TYPE_IDENTITY_EDGES + 1)
                    .unwrap()
                    .to_le_bytes(),
            );

        assert!(
            bincode::deserialize::<StructuredTypeIdentity>(&bytes).is_err(),
            "the generic argument vector must be rejected from its length prefix"
        );
    }

    /// The encodings a persisted structured type identity can arrive in.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Wire {
        /// Bincode: every sequence and string announces its length before its
        /// elements, so the decoder can reject it from the length prefix.
        Bincode,
        /// JSON as the store writes it: a struct is an object, and no
        /// sequence announces its length.
        JsonMap,
        /// JSON with a struct written as an array of its fields.
        JsonSeq,
    }

    const BINCODE_AND_JSON: &[Wire] = &[Wire::Bincode, Wire::JsonMap];
    const NAME_WIRES: &[Wire] = &[Wire::Bincode, Wire::JsonMap, Wire::JsonSeq];

    enum Expect {
        Decodes,
        /// Rejected, and the error names the bound that stopped decoding.
        Rejected(&'static str),
        /// Rejected. Only the sequence forms read the lexical scope against
        /// the budget the path left, so only their error names the bound; the
        /// map form rejects the whole name after reading it.
        RejectedNamingBoundInSeqForm(&'static str),
    }

    /// Decodes and returns whether the decoded value equals the encoded one.
    type DecodeCase = Box<dyn Fn(Wire) -> Result<bool, String>>;

    fn encode<T: Serialize>(wire: Wire, value: &T) -> Vec<u8> {
        match wire {
            Wire::Bincode => bincode::serialize(value).expect("bincode encode"),
            Wire::JsonMap | Wire::JsonSeq => serde_json::to_vec(value).expect("json encode"),
        }
    }

    fn decode_seed<'de, S: DeserializeSeed<'de>>(
        wire: Wire,
        bytes: &'de [u8],
        seed: S,
    ) -> Result<S::Value, String> {
        match wire {
            Wire::Bincode => {
                use bincode::Options;
                // The options `bincode::serialize` and `bincode::deserialize` use.
                bincode::DefaultOptions::new()
                    .with_fixint_encoding()
                    .allow_trailing_bytes()
                    .deserialize_seed(seed, bytes)
                    .map_err(|error| error.to_string())
            }
            Wire::JsonMap | Wire::JsonSeq => {
                let mut deserializer = serde_json::Deserializer::from_slice(bytes);
                let value = seed
                    .deserialize(&mut deserializer)
                    .map_err(|error| error.to_string())?;
                deserializer.end().map_err(|error| error.to_string())?;
                Ok(value)
            }
        }
    }

    fn component_bounds() -> BoundedStructuredTypeNameComponentsSeed {
        BoundedStructuredTypeNameComponentsSeed {
            max_components: MAX_STRUCTURED_TYPE_NAME_COMPONENTS,
            max_string_bytes: MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES,
        }
    }

    fn components_case(components: Vec<String>) -> DecodeCase {
        Box::new(move |wire| {
            let bytes = encode(wire, &components);
            decode_seed(wire, &bytes, component_bounds()).map(|decoded| decoded == components)
        })
    }

    fn string_case(value: String) -> DecodeCase {
        Box::new(move |wire| {
            let bytes = encode(wire, &value);
            let seed = BoundedStructuredTypeStringSeed {
                max_bytes: MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES,
            };
            decode_seed(wire, &bytes, seed).map(|decoded| decoded == value)
        })
    }

    fn node_ids_case(count: usize) -> DecodeCase {
        let ids = vec![StructuredTypeNodeId(0); count];
        Box::new(move |wire| {
            let bytes = encode(wire, &ids);
            decode_seed(
                wire,
                &bytes,
                std::marker::PhantomData::<BoundedStructuredTypeNodeIds>,
            )
            .map(|decoded| decoded.0 == ids)
        })
    }

    fn identity_case(nodes: Vec<StructuredTypeNode>) -> DecodeCase {
        let root = StructuredTypeNodeId(u32::try_from(nodes.len() - 1).expect("bounded root"));
        let wire_value = StructuredTypeIdentityWire {
            nodes: BoundedStructuredTypeNodes(nodes),
            root,
        };
        Box::new(move |wire| {
            let bytes = encode(wire, &wire_value);
            decode_seed(
                wire,
                &bytes,
                std::marker::PhantomData::<StructuredTypeIdentity>,
            )
            .map(|decoded| decoded.nodes == wire_value.nodes.0 && decoded.root == root)
        })
    }

    fn name_case(path: Vec<String>, lexical_scope: Vec<String>) -> DecodeCase {
        // Not a `StructuredTypeName`: the over-cap inputs cannot be built.
        #[derive(Serialize)]
        struct NameFields {
            path: Vec<String>,
            lexical_scope: Vec<String>,
            absolute: bool,
        }
        let fields = NameFields {
            path,
            lexical_scope,
            absolute: true,
        };
        Box::new(move |wire| {
            let bytes = match wire {
                Wire::Bincode | Wire::JsonMap => encode(wire, &fields),
                Wire::JsonSeq => encode(
                    wire,
                    &(&fields.path, &fields.lexical_scope, fields.absolute),
                ),
            };
            decode_seed(wire, &bytes, std::marker::PhantomData::<StructuredTypeName>).map(
                |decoded| {
                    decoded.path == fields.path
                        && decoded.lexical_scope == fields.lexical_scope
                        && decoded.absolute
                },
            )
        })
    }

    fn named(component: String) -> StructuredTypeNode {
        StructuredTypeNode::Named(
            StructuredTypeName::new(vec![component], Vec::new(), false).expect("valid name"),
        )
    }

    fn repeated(count: usize, component: &str) -> Vec<String> {
        vec![component.to_string(); count]
    }

    #[test]
    fn bounded_decoders_accept_each_cap_and_reject_one_more() {
        const COMPONENTS: usize = MAX_STRUCTURED_TYPE_NAME_COMPONENTS;
        const BYTES: usize = MAX_STRUCTURED_TYPE_IDENTITY_STRING_BYTES;
        const NODES: usize = MAX_STRUCTURED_TYPE_IDENTITY_NODES;
        const EDGES: usize = MAX_STRUCTURED_TYPE_IDENTITY_EDGES;
        let text = |byte: &str, len: usize| byte.repeat(len);
        let pointer_chain = |len: usize| {
            let mut nodes = vec![named("Leaf".to_string())];
            for index in 1..len {
                nodes.push(StructuredTypeNode::Pointer(StructuredTypeNodeId(
                    u32::try_from(index - 1).expect("bounded index"),
                )));
            }
            nodes
        };
        // A generic node costs one edge for its base plus one per argument.
        let generic_with_arguments = |arguments: usize| {
            vec![
                named("Leaf".to_string()),
                StructuredTypeNode::Generic {
                    base: StructuredTypeNodeId(0),
                    arguments: vec![StructuredTypeNodeId(0); arguments],
                },
            ]
        };
        // Each name is within the cap by itself; the cap is on their total.
        let two_names_totaling = |second_len: usize| {
            vec![
                named(text("a", BYTES / 2)),
                named(text("b", second_len)),
                StructuredTypeNode::Map {
                    key: StructuredTypeNodeId(0),
                    value: StructuredTypeNodeId(1),
                },
            ]
        };

        let cases: Vec<(&str, &[Wire], Expect, DecodeCase)> = vec![
            (
                "components at the component cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                components_case(repeated(COMPONENTS, "a")),
            ),
            (
                "components one over the component cap",
                BINCODE_AND_JSON,
                Expect::Rejected("component cap"),
                components_case(repeated(COMPONENTS + 1, "a")),
            ),
            (
                "components totaling the byte cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                components_case(vec![text("a", BYTES - 1), "b".to_string()]),
            ),
            (
                "components one byte over the byte cap",
                BINCODE_AND_JSON,
                Expect::Rejected("string-byte cap"),
                components_case(vec![text("a", BYTES - 1), "bb".to_string()]),
            ),
            (
                "string at the byte cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                string_case(text("s", BYTES)),
            ),
            (
                "string one byte over the byte cap",
                BINCODE_AND_JSON,
                Expect::Rejected("string-byte cap"),
                string_case(text("s", BYTES + 1)),
            ),
            (
                "generic arguments at the edge cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                node_ids_case(EDGES),
            ),
            (
                "generic arguments one over the edge cap",
                BINCODE_AND_JSON,
                Expect::Rejected("edge cap"),
                node_ids_case(EDGES + 1),
            ),
            (
                "identity at the node cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                identity_case(pointer_chain(NODES)),
            ),
            (
                "identity one over the node cap",
                BINCODE_AND_JSON,
                Expect::Rejected("node cap"),
                identity_case(pointer_chain(NODES + 1)),
            ),
            (
                "identity at the edge cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                identity_case(generic_with_arguments(EDGES - 1)),
            ),
            (
                "identity one over the edge cap",
                BINCODE_AND_JSON,
                Expect::Rejected("edge cap"),
                identity_case(generic_with_arguments(EDGES)),
            ),
            (
                "identity names totaling the byte cap",
                BINCODE_AND_JSON,
                Expect::Decodes,
                identity_case(two_names_totaling(BYTES - BYTES / 2)),
            ),
            (
                "identity names one byte over the byte cap",
                BINCODE_AND_JSON,
                Expect::Rejected("string-byte cap"),
                identity_case(two_names_totaling(BYTES - BYTES / 2 + 1)),
            ),
            (
                "name path at the component cap",
                NAME_WIRES,
                Expect::Decodes,
                name_case(repeated(COMPONENTS, "a"), Vec::new()),
            ),
            (
                "name path one over the component cap",
                NAME_WIRES,
                Expect::Rejected("component cap"),
                name_case(repeated(COMPONENTS + 1, "a"), Vec::new()),
            ),
            (
                "name path and lexical scope sharing the component cap",
                NAME_WIRES,
                Expect::Decodes,
                name_case(repeated(1, "a"), repeated(COMPONENTS - 1, "s")),
            ),
            (
                "name path and lexical scope one over the shared component cap",
                NAME_WIRES,
                Expect::RejectedNamingBoundInSeqForm("component cap"),
                name_case(repeated(1, "a"), repeated(COMPONENTS, "s")),
            ),
            (
                "name lexical scope alone over the component cap",
                NAME_WIRES,
                Expect::Rejected("component cap"),
                name_case(repeated(1, "a"), repeated(COMPONENTS + 1, "s")),
            ),
            (
                "name path and lexical scope sharing the byte cap",
                NAME_WIRES,
                Expect::Decodes,
                name_case(vec![text("a", BYTES - 1)], vec!["s".to_string()]),
            ),
            (
                "name path and lexical scope one byte over the shared byte cap",
                NAME_WIRES,
                Expect::RejectedNamingBoundInSeqForm("string-byte cap"),
                name_case(vec![text("a", BYTES - 1)], vec!["ss".to_string()]),
            ),
            (
                "name components keep surrounding whitespace",
                NAME_WIRES,
                Expect::Decodes,
                name_case(vec![" Service\t".to_string()], vec!["\nouter ".to_string()]),
            ),
        ];

        for (label, wires, expect, decode) in &cases {
            for &wire in *wires {
                let result = decode(wire);
                match expect {
                    Expect::Decodes => assert_eq!(
                        result,
                        Ok(true),
                        "{label} over {wire:?} must decode to the encoded value"
                    ),
                    Expect::Rejected(bound) => {
                        let error = result.expect_err(label);
                        assert!(
                            error.contains(bound),
                            "{label} over {wire:?} must fail on the {bound}: {error}"
                        );
                    }
                    Expect::RejectedNamingBoundInSeqForm(bound) => {
                        let error = result.expect_err(label);
                        assert!(
                            wire == Wire::JsonMap || error.contains(bound),
                            "{label} over {wire:?} must fail on the {bound}: {error}"
                        );
                    }
                }
            }
        }

        // A format that streams a string's bytes without announcing how many
        // there are reaches the per-byte check instead of the length check.
        for (len, decodes) in [(BYTES, true), (BYTES + 1, false)] {
            let bytes = text("s", len).into_bytes();
            let unannounced = serde::de::value::SeqDeserializer::<_, serde::de::value::Error>::new(
                bytes.iter().copied().filter(|_| true),
            );
            let decoded = BoundedStructuredTypeStringSeed { max_bytes: BYTES }
                .deserialize(unannounced)
                .map_err(|error| error.to_string());
            if decodes {
                assert_eq!(decoded.as_deref().map(str::len), Ok(len));
            } else {
                let error = decoded.expect_err("unannounced string over the byte cap");
                assert!(error.contains("string-byte cap"), "{error}");
            }
        }
    }

    #[test]
    fn structured_name_map_form_rejects_duplicate_and_unknown_fields() {
        let valid = r#"{"path":["A"],"lexical_scope":["S"],"absolute":true}"#;
        let decoded: StructuredTypeName = serde_json::from_str(valid).expect("valid map form");
        assert_eq!(
            decoded,
            StructuredTypeName::new(vec!["A".to_string()], vec!["S".to_string()], true).unwrap()
        );

        for (json, error_fragment) in [
            (
                r#"{"path":["A"],"path":["B"],"lexical_scope":[],"absolute":false}"#,
                "duplicate field `path`",
            ),
            (
                r#"{"path":["A"],"lexical_scope":[],"lexical_scope":[],"absolute":false}"#,
                "duplicate field `lexical_scope`",
            ),
            (
                r#"{"path":["A"],"lexical_scope":[],"absolute":false,"absolute":true}"#,
                "duplicate field `absolute`",
            ),
            (
                r#"{"extra":["A"],"lexical_scope":[],"absolute":false}"#,
                "unknown field `extra`",
            ),
            (
                r#"{"path":["A"],"lexical_scope":[],"absolute":false,"extra":1}"#,
                "unknown field `extra`",
            ),
        ] {
            let error = serde_json::from_str::<StructuredTypeName>(json)
                .expect_err(json)
                .to_string();
            assert!(error.contains(error_fragment), "{json}: {error}");
        }
    }

    #[test]
    fn rerooted_map_identities_compare_by_reachable_shape() {
        let service =
            StructuredTypeName::new(vec!["Service".to_string()], Vec::new(), false).unwrap();
        let key = StructuredTypeName::new(vec!["string".to_string()], Vec::new(), false).unwrap();

        let mut map_builder = StructuredTypeIdentityBuilder::default();
        let key_id = map_builder.named(key.clone()).unwrap();
        let value_id = map_builder.named(service.clone()).unwrap();
        let map_id = map_builder.map(key_id, value_id).unwrap();
        let map = map_builder.finish(map_id).unwrap();
        let value = map.clone().into_container_element_with(|| true).unwrap();

        let mut named_builder = StructuredTypeIdentityBuilder::default();
        let named_id = named_builder.named(service).unwrap();
        let named = named_builder.finish(named_id).unwrap();

        assert_eq!(value, named);
        assert_eq!(hash(&value), hash(&named));

        let key_identity = map.into_map_key_with(|| true).unwrap();
        let mut named_builder = StructuredTypeIdentityBuilder::default();
        let named_id = named_builder.named(key).unwrap();
        let named = named_builder.finish(named_id).unwrap();

        assert_eq!(key_identity, named);
        assert_eq!(hash(&key_identity), hash(&named));
    }

    #[test]
    fn empty_interface_map_key_is_distinct_and_projects_value_after_roundtrip() {
        let service =
            StructuredTypeName::new(vec!["Service".to_string()], Vec::new(), false).unwrap();
        let string =
            StructuredTypeName::new(vec!["string".to_string()], Vec::new(), false).unwrap();

        let mut interface_builder = StructuredTypeIdentityBuilder::default();
        let interface_key = interface_builder.empty_interface().unwrap();
        let service_value = interface_builder.named(service.clone()).unwrap();
        let interface_root = interface_builder.map(interface_key, service_value).unwrap();
        let interface_map = interface_builder.finish(interface_root).unwrap();

        let decoded: StructuredTypeIdentity =
            bincode::deserialize(&bincode::serialize(&interface_map).unwrap()).unwrap();
        assert_eq!(interface_map, decoded);
        assert_eq!(hash(&interface_map), hash(&decoded));
        let key_identity = decoded.clone().into_map_key_with(|| true).unwrap();
        assert!(matches!(
            key_identity.view(key_identity.root_id()),
            Some(StructuredTypeNodeView::EmptyInterface)
        ));

        let projected = decoded
            .into_container_element_with(|| true)
            .expect("map value projection");
        let mut string_builder = StructuredTypeIdentityBuilder::default();
        let string_key = string_builder.named(string).unwrap();
        let string_value = string_builder.named(service.clone()).unwrap();
        let string_root = string_builder.map(string_key, string_value).unwrap();
        let string_map = string_builder.finish(string_root).unwrap();
        assert_ne!(interface_map, string_map);

        let mut named_builder = StructuredTypeIdentityBuilder::default();
        let named_id = named_builder.named(service).unwrap();
        let named = named_builder.finish(named_id).unwrap();
        assert_eq!(projected, named);
        assert_eq!(hash(&projected), hash(&named));
    }
}

#[cfg(test)]
mod structured_type_identity_properties {
    use super::*;
    use proptest::prelude::*;

    /// A plain recursive type shape. The generator builds identities from it,
    /// and its derived equality is the oracle for every identity operation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Tree {
        Named {
            path: Vec<String>,
            lexical_scope: Vec<String>,
            absolute: bool,
        },
        EmptyInterface,
        Pointer(Box<Tree>),
        Reference(Box<Tree>),
        RvalueReference(Box<Tree>),
        Array(Box<Tree>),
        Slice(Box<Tree>),
        Map(Box<Tree>, Box<Tree>),
        Generic(Box<Tree>, Vec<Tree>),
    }

    const WRAPPER_KINDS: u8 = 5;

    fn wrap(kind: u8, inner: Tree) -> Tree {
        let inner = Box::new(inner);
        match kind {
            0 => Tree::Pointer(inner),
            1 => Tree::Reference(inner),
            2 => Tree::RvalueReference(inner),
            3 => Tree::Array(inner),
            4 => Tree::Slice(inner),
            _ => unreachable!("wrapper kind {kind}"),
        }
    }

    /// A small alphabet, so that independently generated trees often share
    /// shapes and names and the equality checks see both outcomes.
    fn tree() -> impl Strategy<Value = Tree> {
        let component = || prop_oneof![Just("A".to_string()), Just("B".to_string())];
        let leaf = prop_oneof![
            4 => (
                proptest::collection::vec(component(), 1..=2),
                proptest::collection::vec(Just("m".to_string()), 0..=1),
                any::<bool>(),
            )
                .prop_map(|(path, lexical_scope, absolute)| Tree::Named {
                    path,
                    lexical_scope,
                    absolute,
                }),
            1 => Just(Tree::EmptyInterface),
        ];
        leaf.prop_recursive(4, 24, 3, |inner| {
            prop_oneof![
                (0..WRAPPER_KINDS, inner.clone()).prop_map(|(kind, tree)| wrap(kind, tree)),
                (inner.clone(), inner.clone())
                    .prop_map(|(key, value)| Tree::Map(Box::new(key), Box::new(value))),
                (inner.clone(), proptest::collection::vec(inner, 0..3))
                    .prop_map(|(base, arguments)| Tree::Generic(Box::new(base), arguments)),
            ]
        })
    }

    /// Pairs that are equal, independent, or differ only in their outer
    /// wrapper (for example `*T` against `&T`).
    fn tree_pair() -> impl Strategy<Value = (Tree, Tree)> {
        prop_oneof![
            tree().prop_map(|tree| (tree.clone(), tree)),
            (tree(), tree()),
            (tree(), 0..WRAPPER_KINDS, 0..WRAPPER_KINDS)
                .prop_map(|(tree, left, right)| (wrap(left, tree.clone()), wrap(right, tree))),
            (tree(), tree(), 0..WRAPPER_KINDS)
                .prop_map(|(left, right, kind)| (wrap(kind, left), wrap(kind, right))),
        ]
    }

    fn push(builder: &mut StructuredTypeIdentityBuilder, tree: &Tree) -> StructuredTypeNodeId {
        match tree {
            Tree::Named {
                path,
                lexical_scope,
                absolute,
            } => builder
                .named(
                    StructuredTypeName::new(path.clone(), lexical_scope.clone(), *absolute)
                        .expect("generated name is valid"),
                )
                .expect("named node"),
            Tree::EmptyInterface => builder.empty_interface().expect("empty interface"),
            Tree::Pointer(inner) => {
                let inner = push(builder, inner);
                builder.pointer(inner).expect("pointer")
            }
            Tree::Reference(inner) => {
                let inner = push(builder, inner);
                builder.reference(inner).expect("reference")
            }
            Tree::RvalueReference(inner) => {
                let inner = push(builder, inner);
                builder.rvalue_reference(inner).expect("rvalue reference")
            }
            Tree::Array(inner) => {
                let inner = push(builder, inner);
                builder.array(inner).expect("array")
            }
            Tree::Slice(inner) => {
                let inner = push(builder, inner);
                builder.slice(inner).expect("slice")
            }
            Tree::Map(key, value) => {
                let key = push(builder, key);
                let value = push(builder, value);
                builder.map(key, value).expect("map")
            }
            Tree::Generic(base, arguments) => {
                let base = push(builder, base);
                let arguments = arguments
                    .iter()
                    .map(|argument| push(builder, argument))
                    .collect();
                builder.generic(base, arguments).expect("generic")
            }
        }
    }

    fn build(tree: &Tree) -> StructuredTypeIdentity {
        let mut builder = StructuredTypeIdentityBuilder::default();
        let root = push(&mut builder, tree);
        builder.finish(root).expect("generated identity")
    }

    /// Reads an identity back into a tree through the public view interface.
    fn expand(identity: &StructuredTypeIdentity, id: StructuredTypeNodeId) -> Tree {
        let child = |id| Box::new(expand(identity, id));
        match identity.view(id).expect("reachable node is in the arena") {
            StructuredTypeNodeView::Named(name) => Tree::Named {
                path: name.path().to_vec(),
                lexical_scope: name.lexical_scope().to_vec(),
                absolute: name.is_absolute(),
            },
            StructuredTypeNodeView::EmptyInterface => Tree::EmptyInterface,
            StructuredTypeNodeView::Pointer(inner) => Tree::Pointer(child(inner)),
            StructuredTypeNodeView::Reference(inner) => Tree::Reference(child(inner)),
            StructuredTypeNodeView::RvalueReference(inner) => Tree::RvalueReference(child(inner)),
            StructuredTypeNodeView::Array(inner) => Tree::Array(child(inner)),
            StructuredTypeNodeView::Slice(inner) => Tree::Slice(child(inner)),
            StructuredTypeNodeView::Map { key, value } => Tree::Map(child(key), child(value)),
            StructuredTypeNodeView::Generic { base, arguments } => Tree::Generic(
                child(base),
                arguments
                    .iter()
                    .map(|argument| expand(identity, *argument))
                    .collect(),
            ),
        }
    }

    fn expand_root(identity: &StructuredTypeIdentity) -> Tree {
        expand(identity, identity.root_id())
    }

    fn hash(identity: &StructuredTypeIdentity) -> u64 {
        let mut hasher = DefaultHasher::new();
        identity.hash(&mut hasher);
        hasher.finish()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Every generated identity survives the bincode cache encoding and
        /// the serde_json store encoding: the decoded value equals the
        /// original, hashes the same, and still reads back as the generated
        /// tree. The container, map-key and generic-argument projections and
        /// the nominal name select the parts the tree itself names.
        #[test]
        fn identity_round_trips_and_reads_back_as_its_generated_tree(tree in tree()) {
            let identity = build(&tree);
            prop_assert_eq!(&expand_root(&identity), &tree);
            prop_assert_eq!(&identity, &identity.clone());

            let from_bincode: StructuredTypeIdentity =
                bincode::deserialize(&bincode::serialize(&identity).expect("bincode encode"))
                    .expect("bincode decode");
            let from_json: StructuredTypeIdentity =
                serde_json::from_str(&serde_json::to_string(&identity).expect("json encode"))
                    .expect("json decode");
            for decoded in [&from_bincode, &from_json] {
                prop_assert_eq!(decoded, &identity);
                prop_assert_eq!(hash(decoded), hash(&identity));
                prop_assert_eq!(&expand_root(decoded), &tree);
            }

            let element = match &tree {
                Tree::Array(element) | Tree::Slice(element) | Tree::Map(_, element) => {
                    Some(element.as_ref())
                }
                _ => None,
            };
            prop_assert_eq!(
                identity
                    .clone()
                    .into_container_element_with(|| true)
                    .map(|projected| expand_root(&projected)),
                element.cloned()
            );
            let key = match &tree {
                Tree::Map(key, _) => Some(key.as_ref().clone()),
                _ => None,
            };
            prop_assert_eq!(
                identity
                    .clone()
                    .into_map_key_with(|| true)
                    .map(|projected| expand_root(&projected)),
                key
            );
            let single_argument = match &tree {
                Tree::Generic(_, arguments) if arguments.len() == 1 => Some(arguments[0].clone()),
                _ => None,
            };
            prop_assert_eq!(
                identity
                    .clone()
                    .into_single_generic_argument_with(|| true)
                    .map(|projected| expand_root(&projected)),
                single_argument
            );

            let mut current = &tree;
            let nominal = loop {
                match current {
                    Tree::Named {
                        path,
                        lexical_scope,
                        absolute,
                    } => break Some((path.clone(), lexical_scope.clone(), *absolute)),
                    Tree::Pointer(inner)
                    | Tree::Reference(inner)
                    | Tree::RvalueReference(inner)
                    | Tree::Generic(inner, _) => current = inner,
                    _ => break None,
                }
            };
            prop_assert_eq!(
                identity.nominal_name().map(|name| (
                    name.path().to_vec(),
                    name.lexical_scope().to_vec(),
                    name.is_absolute()
                )),
                nominal
            );
        }

        /// Identity equality, bounded structural equality and hash agree with
        /// equality of the generated trees.
        #[test]
        fn identity_equality_matches_tree_equality((left, right) in tree_pair()) {
            let left_identity = build(&left);
            let right_identity = build(&right);
            let trees_equal = left == right;
            prop_assert_eq!(left_identity == right_identity, trees_equal);
            prop_assert_eq!(
                left_identity.structurally_eq_with(&right_identity, || true),
                Some(trees_equal)
            );
            if trees_equal {
                prop_assert_eq!(hash(&left_identity), hash(&right_identity));
            }
        }
    }
}

#[cfg(test)]
mod language_extension_contract_tests {
    use super::{Language, LanguageDialect};
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    #[hardwon("#3836: retired plugin registration cannot be the engine extension-coverage oracle")]
    fn every_declared_source_extension_has_its_expected_engine_dialect() {
        // Preserve the complete extension coverage formerly pinned by the Claude
        // registration, plus Ruby's conventional build-file extensions (#9320),
        // while exercising the current engine interface.
        // Headers use the engine's conservative C++ dialect; only .c selects C.
        let expected = [
            ("java", LanguageDialect::Standard(Language::Java)),
            ("go", LanguageDialect::Standard(Language::Go)),
            ("c", LanguageDialect::CppC),
            ("cc", LanguageDialect::Standard(Language::Cpp)),
            ("cpp", LanguageDialect::Standard(Language::Cpp)),
            ("cxx", LanguageDialect::Standard(Language::Cpp)),
            ("h", LanguageDialect::Standard(Language::Cpp)),
            ("hin", LanguageDialect::Standard(Language::Cpp)),
            ("hpp", LanguageDialect::Standard(Language::Cpp)),
            ("hh", LanguageDialect::Standard(Language::Cpp)),
            ("hxx", LanguageDialect::Standard(Language::Cpp)),
            ("js", LanguageDialect::Standard(Language::JavaScript)),
            ("mjs", LanguageDialect::Standard(Language::JavaScript)),
            ("cjs", LanguageDialect::Standard(Language::JavaScript)),
            ("jsx", LanguageDialect::JavaScriptJsx),
            ("ts", LanguageDialect::Standard(Language::TypeScript)),
            ("tsx", LanguageDialect::TypeScriptTsx),
            ("mts", LanguageDialect::Standard(Language::TypeScript)),
            ("cts", LanguageDialect::Standard(Language::TypeScript)),
            ("py", LanguageDialect::Standard(Language::Python)),
            ("rs", LanguageDialect::Standard(Language::Rust)),
            ("php", LanguageDialect::Standard(Language::Php)),
            ("scala", LanguageDialect::Standard(Language::Scala)),
            ("cs", LanguageDialect::Standard(Language::CSharp)),
            ("rb", LanguageDialect::Standard(Language::Ruby)),
            ("ru", LanguageDialect::Standard(Language::Ruby)),
            ("rake", LanguageDialect::Standard(Language::Ruby)),
            ("gemspec", LanguageDialect::Standard(Language::Ruby)),
            ("kt", LanguageDialect::Standard(Language::Kotlin)),
            ("kts", LanguageDialect::Standard(Language::Kotlin)),
        ];
        let declared: BTreeSet<_> = Language::ANALYZABLE
            .into_iter()
            .flat_map(|language| language.extensions().iter().copied())
            .collect();
        assert_eq!(
            declared,
            expected
                .iter()
                .map(|(extension, _)| *extension)
                .collect::<BTreeSet<_>>()
        );
        for (extension, dialect) in expected {
            let filename = format!("Probe.{extension}");
            let path = Path::new(&filename);
            let language = Language::from_path(path);
            assert_eq!(language, dialect.language(), "{filename}");
            assert_eq!(
                LanguageDialect::for_path(language, path),
                dialect,
                "{filename}"
            );
        }
        // Conventional extensionless build files are claimed by exact name,
        // so include inference no longer adopts them (#9320).
        for filename in ["Gemfile", "Rakefile", "rakefile", "Guardfile"] {
            let path = Path::new("app").join(filename);
            assert_eq!(Language::from_path(&path), Language::Ruby, "{filename}");
            assert!(!Language::path_is_unclaimed(&path), "{filename}");
        }
        assert_eq!(
            Language::from_path(Path::new("Gemfile.lock")),
            Language::None
        );
    }
}

#[cfg(test)]
use crate::test_support::absolute_test_root;

/// Equivalence and mechanism pins for `ProjectFile`'s identity fast paths.
///
/// `ProjectFile` is the codebase's central identity type: every ordered
/// container, every analyzer map and every moka key rides on its `Ord`, `Eq`
/// and `Hash`. The fast paths added for the identity-cost work must not be
/// visible through those three traits, so the equivalence pins compare them
/// against the pre-change definitions, frozen here as `reference_*`.
///
/// The mechanism pins are separate on purpose: an equivalence pin passes with
/// or without the fast path, so each mechanism also gets a pin that fails when
/// the mechanism is reverted.
#[cfg(test)]
mod project_file_identity_tests {
    use super::*;

    /// `Ord for ProjectFile` as it read before the fast paths.
    fn reference_cmp(left: &ProjectFile, right: &ProjectFile) -> Ordering {
        match left.root().cmp(right.root()) {
            Ordering::Equal => left.rel_path().cmp(right.rel_path()),
            ordering => ordering,
        }
    }

    /// `PartialEq for ProjectFile` as it read before the fast paths.
    fn reference_eq(left: &ProjectFile, right: &ProjectFile) -> bool {
        left.root() == right.root() && left.rel_path() == right.rel_path()
    }

    /// Paths chosen to exercise the orderings that a naive fast path breaks:
    /// prefixes of one another, differing only in depth, differing only in
    /// case, and sorting differently as strings than as component sequences.
    const REL_PATHS: [&str; 12] = [
        "a.rs",
        "a/b.rs",
        "a/b/c.rs",
        "a-b.rs",
        "a.b.rs",
        "b.rs",
        "A.rs",
        "src/lib.rs",
        "src/a/mod.rs",
        "src/a.rs",
        "z/y/x.rs",
        "./a.rs",
    ];

    fn corpus() -> Vec<ProjectFile> {
        let mut files = Vec::new();
        for root in [
            absolute_test_root("identity-corpus-one"),
            absolute_test_root("identity-corpus-two"),
            absolute_test_root("identity-corpus-one-longer"),
        ] {
            for rel in REL_PATHS {
                files.push(ProjectFile::new(root.clone(), rel));
            }
        }
        files
    }

    #[test]
    fn ord_matches_the_pre_change_definition_over_every_pair() {
        let files = corpus();
        for left in &files {
            for right in &files {
                assert_eq!(
                    left.cmp(right),
                    reference_cmp(left, right),
                    "order drifted for {left:?} vs {right:?}"
                );
                assert_eq!(
                    left == right,
                    reference_eq(left, right),
                    "equality drifted for {left:?} vs {right:?}"
                );
            }
        }
    }

    #[test]
    fn equal_files_have_equal_hashes() {
        let files = corpus();
        for file in &files {
            let clone = ProjectFile::new(file.root().to_path_buf(), file.rel_path());
            assert_eq!(hash_of(file), hash_of(&clone));
        }
    }

    /// The root interner keeps a one-entry cache per thread. Alternating roots
    /// on one thread must still give each file the root it was built with, and
    /// the same relative path under two roots must stay two files. The oracle
    /// is the input roots.
    #[test]
    fn alternating_roots_on_one_thread_keep_each_files_own_root() {
        let root_a = absolute_test_root("intern-alternation-a");
        let root_b = absolute_test_root("intern-alternation-b");

        let first_a = ProjectFile::new(root_a.clone(), "a.rs");
        let b = ProjectFile::new(root_b.clone(), "a.rs");
        let second_a = ProjectFile::new(root_a.clone(), "a.rs");

        assert_eq!(first_a.root(), root_a.as_path());
        assert_eq!(b.root(), root_b.as_path());
        assert_eq!(second_a.root(), root_a.as_path());
        assert_eq!(b.abs_path(), root_b.join("a.rs"));
        assert_ne!(first_a, b);
        assert_ne!(second_a, b);
        assert_eq!(first_a, second_a);
    }

    /// Un-normalized spellings of a root or a relative path must build the
    /// same file as the normalized spelling, or one file splits into several
    /// map and cache keys. `.` and `..` survive `Path` equality, so these rows
    /// fail unless construction normalizes them. The oracle is the fixed
    /// lexically normalized root and relative path.
    #[test]
    fn unnormalized_spellings_build_the_normalized_file() {
        use crate::analyzer::project::{FileSetProject, Project};

        let root = absolute_test_root("spelling-root");
        let expected_rel = Path::new("src").join("b.rs");
        let expected = ProjectFile::new(root.clone(), expected_rel.clone());
        let spellings = [
            (root.clone(), PathBuf::from("./src/b.rs")),
            (root.clone(), PathBuf::from("src/a/../b.rs")),
            (root.clone(), PathBuf::from("src/./b.rs")),
            (root.clone(), PathBuf::from("src//b.rs")),
            (root.join("x").join(".."), PathBuf::from("src/b.rs")),
            (root.join("."), PathBuf::from("./src/b.rs")),
            (
                PathBuf::from(format!("{}/", root.display())),
                PathBuf::from("src/b.rs"),
            ),
        ];
        for (root_spelling, rel_spelling) in spellings {
            let file = ProjectFile::new(root_spelling.clone(), rel_spelling.clone());
            let context = format!("{root_spelling:?} + {rel_spelling:?}");
            assert_eq!(file.root(), root.as_path(), "{context}");
            assert_eq!(file.rel_path(), expected_rel.as_path(), "{context}");
            assert_eq!(file, expected, "{context}");
            assert_eq!(hash_of(&file), hash_of(&expected), "{context}");
            assert_eq!(
                expected.with_rel_path(rel_spelling.clone()),
                expected,
                "{context}"
            );

            let listed = FileSetProject::new(root_spelling.clone(), [rel_spelling.clone()])
                .all_files()
                .unwrap();
            assert_eq!(listed, BTreeSet::from([expected.clone()]), "{context}");
        }
    }

    fn hash_of(file: &ProjectFile) -> u64 {
        let mut hasher = DefaultHasher::new();
        file.hash(&mut hasher);
        hasher.finish()
    }
}

#[cfg(test)]
mod owner_scope_tests {
    use super::*;
    use crate::analyzer::fq_name::SegmentKind;

    /// A member of a type and a member of a package both have an owner
    /// segment, and only the first is a method. Recovering the leaf that
    /// [`CodeUnitType::Function`] coarsens therefore has to read the owner
    /// segment's recorded kind: taking "has an owner" for "is a member of a
    /// type" would make every Go or Python top-level function a method of its
    /// package.
    #[test]
    fn a_type_owner_is_a_member_scope_and_a_package_owner_is_not() {
        let interner = segment_interner();
        let root = if cfg!(windows) {
            PathBuf::from(r"C:\owner-scope")
        } else {
            PathBuf::from("/owner-scope")
        };
        let file = ProjectFile::new(root, "app/widget.py");
        let unit = |fq: FqName, package_segment_count: usize| {
            CodeUnit::from_fq(
                file.clone(),
                CodeUnitType::Function,
                fq,
                package_segment_count,
                None,
                false,
            )
        };

        let method = unit(
            FqName::new()
                .with_pushed(interner.intern("app", SegmentKind::Package))
                .with_pushed(interner.intern("Widget", SegmentKind::Type))
                .with_pushed(interner.intern("render", SegmentKind::Member)),
            1,
        );
        assert!(method.owner_is_type_scope());

        let module_function = unit(
            FqName::new()
                .with_pushed(interner.intern("app", SegmentKind::Package))
                .with_pushed(interner.intern("render", SegmentKind::Member)),
            1,
        );
        assert_eq!(module_function.owner_identifier(), Some("app"));
        assert!(!module_function.owner_is_type_scope());
    }
}

#[cfg(test)]
mod declaration_id_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn declaration_id_excludes_the_absolute_workspace_root() {
        let left = CodeUnit::with_signature(
            ProjectFile::new(absolute_test_root("workspace-a"), "src/Widget.java"),
            CodeUnitType::Function,
            "example.Widget",
            "run",
            Some("(int)".to_string()),
            false,
        );
        let right = CodeUnit::with_signature(
            ProjectFile::new(absolute_test_root("workspace-b"), "src/Widget.java"),
            CodeUnitType::Function,
            "example.Widget",
            "run",
            Some("(int)".to_string()),
            false,
        );
        assert_eq!(left.declaration_id(), right.declaration_id());
        assert!(left.declaration_id().as_str().starts_with("decl:v1:"));
    }

    #[test]
    fn declaration_id_distinguishes_overloads_and_structured_segment_kinds() {
        let file = ProjectFile::new(absolute_test_root("workspace"), "src/Widget.java");
        let integer = CodeUnit::with_signature(
            file.clone(),
            CodeUnitType::Function,
            "example.Widget",
            "run",
            Some("(int)".to_string()),
            false,
        );
        let string = CodeUnit::with_signature(
            file.clone(),
            CodeUnitType::Function,
            "example.Widget",
            "run",
            Some("(String)".to_string()),
            false,
        );
        assert_ne!(integer.declaration_id(), string.declaration_id());

        let interner = segment_interner();
        let package_tail = FqName::new()
            .with_pushed(interner.intern("example", SegmentKind::Package))
            .with_pushed(interner.intern("Widget", SegmentKind::Package));
        let type_tail = FqName::new()
            .with_pushed(interner.intern("example", SegmentKind::Package))
            .with_pushed(interner.intern("Widget", SegmentKind::Type));
        let package_unit = CodeUnit::from_fq(
            file.clone(),
            CodeUnitType::Class,
            package_tail,
            1,
            None,
            false,
        );
        let type_unit = CodeUnit::from_fq(file, CodeUnitType::Class, type_tail, 1, None, false);
        assert_eq!(package_unit.fq_name(), type_unit.fq_name());
        assert_ne!(package_unit.declaration_id(), type_unit.declaration_id());
    }

    /// `decl:v1` ids are persisted and public, so their values are pinned,
    /// not only compared with each other. Each expected id was computed
    /// outside Rust (Python `hashlib.sha256` over the documented
    /// `CanonicalHasher` framing of language, path, kind label, segment kinds
    /// and texts, package segment count, signature, and synthetic flag). A
    /// change to any line needs a new identity version, not a re-bless.
    #[test]
    fn declaration_ids_match_pinned_v1_values() {
        let root = absolute_test_root("workspace");
        let java = ProjectFile::new(root.clone(), "src/Widget.java");
        let interner = segment_interner();
        let three_segments = FqName::new()
            .with_pushed(interner.intern("example", SegmentKind::Package))
            .with_pushed(interner.intern("Widget", SegmentKind::Type))
            .with_pushed(interner.intern("run", SegmentKind::Member));
        let units = [
            CodeUnit::new(java.clone(), CodeUnitType::Class, "example", "Widget"),
            CodeUnit::new(java.clone(), CodeUnitType::Function, "example", "run"),
            CodeUnit::new(java.clone(), CodeUnitType::Field, "example", "count"),
            CodeUnit::new(java.clone(), CodeUnitType::Module, "example", "util"),
            CodeUnit::new(java.clone(), CodeUnitType::Macro, "example", "LOG"),
            CodeUnit::new(java.clone(), CodeUnitType::FileScope, "", "src/Widget.java"),
            CodeUnit::new(java.clone(), CodeUnitType::Class, "", "Widget"),
            CodeUnit::with_signature(
                java.clone(),
                CodeUnitType::Function,
                "example.Widget",
                "run",
                Some("(int)".to_string()),
                false,
            ),
            CodeUnit::with_signature(
                java.clone(),
                CodeUnitType::Function,
                "example.Widget",
                "run",
                Some("(int)".to_string()),
                true,
            ),
            CodeUnit::file_scope(ProjectFile::new(root, "src/lib.rs")),
            CodeUnit::from_fq(
                java.clone(),
                CodeUnitType::Function,
                three_segments.clone(),
                0,
                None,
                false,
            ),
            CodeUnit::from_fq(java, CodeUnitType::Function, three_segments, 2, None, false),
        ];
        let rendered = units
            .iter()
            .map(|unit| {
                let segments = unit
                    .fq()
                    .segments()
                    .iter()
                    .map(|segment| {
                        let (text, kind) = interner.resolve(*segment);
                        format!("{}:{text}", kind.name())
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "{} [{segments}] package={} synthetic={} {}",
                    unit.kind().identity_label(),
                    unit.package_segment_count(),
                    unit.is_synthetic(),
                    unit.declaration_site_id(0, 0),
                )
            })
            .collect::<Vec<_>>();
        let expected = [
            "class [Package:example Type:Widget] package=1 synthetic=false decl:v1:cd9221ad9fdb5cdd3465d26665c1e50da6c923f3b888f4f49296a8c0a90e9341:0-0",
            "function [Package:example Member:run] package=1 synthetic=false decl:v1:5da473d9b6a519526cbf9f394cb53b03a7df5c71044f2082cfba688ea17d387f:0-0",
            "field [Package:example Member:count] package=1 synthetic=false decl:v1:f2e93fc13965d2cc21da9eb09e2069211cf57ebd17ee6dca37474ec895a561f4:0-0",
            "module [Package:example Package:util] package=1 synthetic=false decl:v1:2ccfe1afef1d3ca6fc9a98863e73adbe56c04c0dd24bbae6a6839e59cade87e0:0-0",
            "macro [Package:example Member:LOG] package=1 synthetic=false decl:v1:ff8c1917af557cfe9691c68d0cf4b779ee8053a5a143edacdec44e51c092f5c0:0-0",
            "file_scope [Path:src/Widget.java] package=0 synthetic=false decl:v1:9b55b4d400bd60d12071af316bde7f62d4e08512d9cbe935e6b9899405f005e0:0-0",
            "class [Type:Widget] package=0 synthetic=false decl:v1:0e2d1413dc1034483a06d01bde9a08f944a08a5f9fb4f9fb954a05095a294135:0-0",
            "function [Package:example.Widget Member:run] package=1 synthetic=false decl:v1:4a1c3e8b3427cd00d99b418f95d16d21118cafcb546d8402a338b32b8c4e29e6:0-0",
            "function [Package:example.Widget Member:run] package=1 synthetic=true decl:v1:012dfc134d11b13f03e8128a9d19f2563008f2618b042a6d2e087181018ba0b2:0-0",
            "file_scope [Path:src/lib.rs] package=0 synthetic=true decl:v1:c56b489532184e1962e261f7b193799fdd9c98a7faeafe2b819355aa4224ab27:0-0",
            "function [Package:example Type:Widget Member:run] package=0 synthetic=false decl:v1:cf3b169fec98e5c1f7b23ee2509ce5b99c1500c08c2d003103ad6514920afd20:0-0",
            "function [Package:example Type:Widget Member:run] package=2 synthetic=false decl:v1:9c928334e0ed861c185780a69ac9e1afd910cc1749238d45573c84653c6dcdd8:0-0",
        ];
        assert_eq!(rendered, expected);
    }

    #[test]
    #[hardwon("91550be61936: CodeUnit Ord merged units that Eq distinguishes")]
    fn units_that_render_alike_but_differ_in_segment_kinds_stay_distinct_in_order() {
        let file = ProjectFile::new(absolute_test_root("workspace"), "src/Widget.java");
        let interner = segment_interner();
        let unit_with_tail_kind = |kind| {
            let fq = FqName::new()
                .with_pushed(interner.intern("example", SegmentKind::Package))
                .with_pushed(interner.intern("Widget", kind));
            CodeUnit::from_fq(file.clone(), CodeUnitType::Class, fq, 1, None, false)
        };
        let package_unit = unit_with_tail_kind(SegmentKind::Package);
        let type_unit = unit_with_tail_kind(SegmentKind::Type);
        assert_eq!(
            (package_unit.package_name(), package_unit.short_name()),
            (type_unit.package_name(), type_unit.short_name()),
            "the pair must collide on every rendered ordering key"
        );

        assert_ne!(package_unit, type_unit);
        assert_ne!(package_unit.cmp(&type_unit), Ordering::Equal);
        assert_eq!(
            package_unit.cmp(&type_unit),
            type_unit.cmp(&package_unit).reverse()
        );
        let set: BTreeSet<CodeUnit> = [package_unit.clone(), type_unit.clone()].into();
        assert_eq!(set.len(), 2, "{set:?}");
        assert!(set.contains(&package_unit) && set.contains(&type_unit));
    }

    #[test]
    fn declaration_site_id_is_the_declaration_id_plus_exact_byte_span() {
        let unit = CodeUnit::with_signature(
            ProjectFile::new(absolute_test_root("workspace"), "src/Widget.java"),
            CodeUnitType::Function,
            "example.Widget",
            "run",
            Some("(int)".to_string()),
            false,
        );
        let declaration_id = unit.declaration_id();

        assert_eq!(
            unit.declaration_site_id(12, 47).as_str(),
            format!("{declaration_id}:12-47")
        );
        assert_ne!(
            unit.declaration_site_id(12, 47),
            unit.declaration_site_id(52, 87)
        );
    }
}

#[cfg(test)]
mod codeunit_identity_properties {
    use super::*;
    use proptest::prelude::*;

    /// One generated unit. Every field draws from a tiny domain so that equal
    /// and near-equal pairs are common.
    #[derive(Debug, Clone)]
    struct UnitSpec {
        kind: CodeUnitType,
        segments: Vec<(&'static str, SegmentKind)>,
        package_segment_count: usize,
        signature: Option<&'static str>,
        synthetic: bool,
    }

    fn unit_spec() -> impl Strategy<Value = UnitSpec> {
        let segment = (
            prop::sample::select(vec!["a", "b"]),
            prop::sample::select(SegmentKind::ALL.to_vec()),
        );
        (
            prop::sample::select(CodeUnitType::ALL.to_vec()),
            prop::collection::vec(segment, 1..=3),
            0_usize..3,
            prop::sample::select(vec![None, Some("(a)"), Some("(b)")]),
            any::<bool>(),
        )
            .prop_map(
                |(kind, segments, package_segment_count, signature, synthetic)| {
                    let package_segment_count = package_segment_count.min(segments.len() - 1);
                    UnitSpec {
                        kind,
                        segments,
                        package_segment_count,
                        signature,
                        synthetic,
                    }
                },
            )
    }

    /// A base spec and a second spec that is the base with at most one field
    /// redrawn, so pairs that differ in exactly one identity field are common.
    fn spec_pair() -> impl Strategy<Value = (UnitSpec, UnitSpec)> {
        (unit_spec(), unit_spec(), 0_usize..6).prop_map(|(base, fresh, field)| {
            let mut other = base.clone();
            match field {
                0 => {}
                1 => other.kind = fresh.kind,
                2 => {
                    // Keep the length so the package boundary stays valid.
                    other.segments = base
                        .segments
                        .iter()
                        .zip(fresh.segments.iter().cycle())
                        .map(|(_, segment)| *segment)
                        .collect();
                }
                3 => {
                    other.package_segment_count =
                        fresh.package_segment_count.min(base.segments.len() - 1)
                }
                4 => other.signature = fresh.signature,
                _ => other.synthetic = fresh.synthetic,
            }
            (base, other)
        })
    }

    fn anchor() -> impl Strategy<Value = Option<PackageAnchor>> {
        prop_oneof![
            Just(None),
            Just(Some(PackageAnchor::CrateRoot)),
            (0_u8..3).prop_map(|pop| Some(PackageAnchor::OwnModule { pop })),
        ]
    }

    fn build(file: &ProjectFile, spec: &UnitSpec, anchor: Option<PackageAnchor>) -> CodeUnit {
        let interner = segment_interner();
        let fq = spec
            .segments
            .iter()
            .fold(FqName::new(), |fq, (text, kind)| {
                fq.with_pushed(interner.intern(text, *kind))
            });
        let unit = CodeUnit::from_fq(
            file.clone(),
            spec.kind,
            fq,
            spec.package_segment_count,
            spec.signature.map(str::to_string),
            spec.synthetic,
        );
        match anchor {
            Some(anchor) => unit.with_package_anchor(anchor),
            None => unit,
        }
    }

    fn std_hash(unit: &CodeUnit) -> u64 {
        let mut hasher = DefaultHasher::new();
        unit.hash(&mut hasher);
        hasher.finish()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// `Eq`, `Hash` and the persisted `declaration_id` must agree on what
        /// one declaration is. The package anchor is persistence metadata and
        /// belongs to none of them.
        #[test]
        fn equality_hash_and_declaration_id_agree(
            (left_spec, right_spec) in spec_pair(),
            left_anchor in anchor(),
            right_anchor in anchor(),
        ) {
            let file = ProjectFile::new(absolute_test_root("workspace"), "src/Widget.java");
            let left = build(&file, &left_spec, left_anchor);
            let right = build(&file, &right_spec, right_anchor);
            prop_assert_eq!(left == right, left.declaration_id() == right.declaration_id());
            if left == right {
                prop_assert_eq!(std_hash(&left), std_hash(&right));
            }
        }
    }
}

/// Cost pins for the per-declaration identity work issue #1928 profiled.
///
/// These count operations, never wall-clock time. A regression here is a
/// construction path that renders one name several times over, or that walks a
/// path back to its extension per declaration instead of per file -- exactly
/// the shapes that put `SegmentInterner::resolve`, `malloc`, and
/// `Components::parse_next_component_back` at the top of the chromium probe
/// profile.
#[cfg(test)]
mod identity_cost_tests {
    use super::*;
    use crate::analyzer::fq_name::{SegmentInterner, SegmentKind, counters};
    use brokk_bifrost_test_macros::hardwon;

    fn absolute_root() -> PathBuf {
        absolute_test_root("identity-cost")
    }

    #[test]
    #[hardwon(
        "#14928: mounted Rust declarations omitted their placement and physical owner from retained bytes"
    )]
    fn mounted_rust_declaration_accounts_for_placement() {
        let file = ProjectFile::new(absolute_root(), "src/generated.rs");
        let physical = CodeUnit::new(file, CodeUnitType::Class, "probe.generated", "Widget");
        let container: Arc<str> = "crate::outer".into();
        let module = FqName::from_package_components(&[
            "probe".to_string(),
            "bin".to_string(),
            "tool".to_string(),
            "outer".to_string(),
        ]);
        let crate_root = FqName::from_package_components(&[
            "probe".to_string(),
            "bin".to_string(),
            "tool".to_string(),
        ]);
        let mounted = physical.with_rust_placement(
            [7; 32],
            Arc::clone(&container),
            module.clone(),
            crate_root.clone(),
            false,
            physical.fq().clone(),
            physical.package_segment_count(),
        );
        assert_eq!(mounted.rust_placement_module(), Some(&module));
        assert_eq!(mounted.rust_placement_crate_root(), Some(&crate_root));
        let minimum = std::mem::size_of::<RustCodeUnitPlacement>()
            + container.len()
            + module.retained_heap_bytes()
            + crate_root.retained_heap_bytes()
            + physical.retained_parts().2
            + std::mem::size_of::<CodeUnitInner>();
        assert!(mounted.retained_parts().2 >= physical.retained_parts().2 + minimum);
        assert!(mounted.retained_bytes() >= physical.retained_bytes() + minimum);
        assert!(mounted.allocated_bytes() >= physical.allocated_bytes() + minimum);
    }

    /// A C++-shaped name with a `::`-joined namespace head, a type, and a
    /// member: four segments, the shape a chromium candidate row hydrates to.
    fn cpp_unit_fq(interner: &SegmentInterner) -> (FqName, usize) {
        let mut fq = FqName::new();
        fq.push(interner.intern("blink", SegmentKind::Package));
        fq.push(interner.intern("scheduler", SegmentKind::Package));
        fq.push(interner.intern("MainThreadTaskQueue", SegmentKind::Type));
        fq.push(interner.intern("ShutdownTaskQueue", SegmentKind::Member));
        (fq, 2)
    }

    /// Building a `CodeUnit` from an already-interned name resolves each
    /// segment exactly once and interns nothing.
    ///
    /// It used to render the name six times over -- the full display, the
    /// package prefix, the declaration tail, the terminal identifier, and for a
    /// name with an owner the owner prefix and the owner's terminal --
    /// resolving every segment again for each, and allocating a `String` and a
    /// segment `SmallVec` per rendering. For this four-segment name that was
    /// 4+2+2+1+3+1 = 13 resolves and six strings; it is now 4 and one.
    #[test]
    #[hardwon("#1928: each CodeUnit projection re-rendered its qualified name per candidate")]
    fn building_a_code_unit_resolves_each_segment_once() {
        let interner = segment_interner();
        let file = ProjectFile::new(absolute_root(), "third_party/blink/task_queue.cc");
        let (fq, package_segment_count) = cpp_unit_fq(interner);
        let segments = fq.len();

        counters::reset();
        let unit = CodeUnit::from_fq(
            file,
            CodeUnitType::Function,
            fq,
            package_segment_count,
            None,
            false,
        );
        let (resolves, interns) = counters::counts();

        assert_eq!(
            resolves, segments as u64,
            "one rendering of the name, not one per projection"
        );
        assert_eq!(interns, 0, "an already-interned name re-interns nothing");
        // The projections the single rendering is sliced into are unchanged.
        assert_eq!(
            unit.fq_name(),
            "blink::scheduler.MainThreadTaskQueue.ShutdownTaskQueue"
        );
        assert_eq!(unit.package_name(), "blink::scheduler");
        assert_eq!(unit.short_name(), "MainThreadTaskQueue.ShutdownTaskQueue");
        assert_eq!(unit.identifier(), "ShutdownTaskQueue");
        assert_eq!(unit.owner_identifier(), Some("MainThreadTaskQueue"));
    }

    /// Hydrating many rows of one file -- the candidate-loading shape -- pays
    /// the per-segment interner cost once per declaration, with no per-row
    /// multiplier from the projections each `CodeUnit` exposes.
    #[test]
    #[hardwon("#1928: hydrating each file row repeated qualified-name work per projection")]
    fn hydrating_rows_of_one_file_scales_by_segment_not_by_projection() {
        const ROWS: usize = 64;
        let interner = segment_interner();
        let file = ProjectFile::new(absolute_root(), "third_party/blink/renderer.cc");
        let (base, package_segment_count) = cpp_unit_fq(interner);

        let names: Vec<FqName> = (0..ROWS)
            .map(|row| {
                base.prefix(3)
                    .with_pushed(interner.intern(&format!("Method{row}"), SegmentKind::Member))
            })
            .collect();

        counters::reset();
        for fq in names {
            CodeUnit::from_fq(
                file.clone(),
                CodeUnitType::Function,
                fq,
                package_segment_count,
                None,
                false,
            );
        }
        let (resolves, interns) = counters::counts();

        assert_eq!(resolves, (ROWS * 4) as u64);
        assert_eq!(interns, 0);
    }

    /// A file answers its language from the value it computed at construction,
    /// so a declaration never re-derives it from the path.
    #[test]
    #[hardwon("#1878: extensionless included headers used neutral declaration spelling")]
    fn project_file_answers_language_questions_without_reparsing_the_path() {
        let cpp = ProjectFile::new(absolute_root(), "src/renderer.cc");
        assert_eq!(cpp.language(), Language::Cpp);
        assert_eq!(cpp.declaration_language(), Language::Cpp);
        assert!(!cpp.has_unclaimed_extension());

        // An extensionless vendored header: unclaimed, so a declaration found
        // in it is spelled by the claiming analyzer's language (#1878).
        let extensionless = ProjectFile::new(absolute_root(), "third_party/tbb/include/mutex");
        assert_eq!(extensionless.language(), Language::None);
        assert!(extensionless.has_unclaimed_extension());
        assert_eq!(
            extensionless.declaration_language(),
            crate::analyzer::common::INCLUDE_CLAIMING_LANGUAGE
        );
    }

    /// The path-only answer agrees with the file answer on every shape the
    /// registry distinguishes: an extension a language claims, a
    /// reference-only sibling extension no analyzer parses, and an extension
    /// no list claims at all, which include inference adopts (#1837, #3391).
    #[test]
    #[hardwon("#3391: extension claims must not give semantic results to the wrong language")]
    fn declaration_language_for_rel_path_agrees_with_the_file() {
        for path in [
            "src/renderer.cc",
            "src/renderer.hpp",
            "pkg/module.py",
            "crates/engine/src/lib.rs",
            "web/src/App.tsx",
            "web/src/main.mjs",
            "src/main/java/app/Widget.java",
            "src/util/Helper.kt",
            "src/Widget.vue",
            "third_party/tbb/include/mutex",
            "__bifrost__/rust-field-members",
        ] {
            let file = ProjectFile::new(absolute_root(), path);
            assert_eq!(
                file.declaration_language(),
                crate::analyzer::common::declaration_language_for_rel_path(std::path::Path::new(
                    path
                )),
                "{path}"
            );
        }
    }

    #[test]
    fn synthetic_bifrost_locator_paths_are_not_unclaimed_or_claimed_by_cpp() {
        for synthetic in [
            "__bifrost__/rust-field-members",
            "./__bifrost__/rust-field-members",
            "__bifrost__/nested/entity",
            "__bifrost__/a/../b",
        ] {
            assert!(
                is_synthetic_locator_path(Path::new(synthetic)),
                "{synthetic}"
            );
            assert!(
                !Language::path_is_unclaimed(Path::new(synthetic)),
                "{synthetic}"
            );
        }
        for non_synthetic in [
            "__bifrost__",
            "__bifrost__/",
            "__bifrost__/a/..",
            "__bifrost__/../src/lib.rs",
            "src/__bifrost__/entity",
            "__bifrost__other/entity",
            "/__bifrost__/rust-field-members",
        ] {
            assert!(
                !is_synthetic_locator_path(Path::new(non_synthetic)),
                "{non_synthetic}"
            );
        }

        let file = ProjectFile::new(absolute_root(), "__bifrost__/rust-field-members");
        assert_eq!(file.language(), Language::None);
        assert!(!file.has_unclaimed_extension());
        assert_eq!(file.declaration_language(), Language::None);
        assert_eq!(
            crate::analyzer::common::workspace_language_for_file(&file),
            Language::None
        );
        assert!(!crate::analyzer::common::languages_may_analyze(
            &BTreeSet::from([Language::Cpp, Language::Rust]),
            &file,
        ));
    }
}

#[cfg(test)]
mod source_declared_visibility_tests {
    use super::*;

    #[test]
    fn source_visibility_override_preserves_callable_flags_and_read_status() {
        let unread = SignatureMetadata::new("run()", Vec::new())
            .with_source_declared_visibility(DeclaredVisibility::Public);
        assert_eq!(
            unread.callable_declared_visibility(),
            Some(DeclaredVisibility::Public)
        );
        assert!(!unread.callable_is_static());
        assert!(!unread.callable_is_constructor());
        assert!(!unread.callable_modifiers_recorded());
        assert!(!unread.callable_is_native());

        let recorded = SignatureMetadata::new("run()", Vec::new())
            .with_callable_modifiers(true, true, DeclaredVisibility::Private)
            .with_callable_native(true)
            .with_source_declared_visibility(DeclaredVisibility::Protected);
        assert_eq!(
            recorded.callable_declared_visibility(),
            Some(DeclaredVisibility::Protected)
        );
        assert!(recorded.callable_is_static());
        assert!(recorded.callable_is_constructor());
        assert!(recorded.callable_modifiers_recorded());
        assert!(recorded.callable_is_native());
    }
}

#[cfg(test)]
mod structured_import_path_kind_tests {
    use super::StructuredImportPathKind;

    #[test]
    fn persisted_tags_round_trip_and_preserve_existing_spellings() {
        for (kind, tag) in [
            (StructuredImportPathKind::Namespace, "namespace"),
            (StructuredImportPathKind::ImportFrom, "import_from"),
            (StructuredImportPathKind::StaticMember, "static_member"),
            (StructuredImportPathKind::ExternCrate, "extern_crate"),
            (StructuredImportPathKind::FileInclude, "file_include"),
            (StructuredImportPathKind::DynamicInclude, "dynamic_include"),
        ] {
            assert_eq!(kind.persist_tag(), tag);
            assert_eq!(StructuredImportPathKind::from_persist_tag(tag), Some(kind));
        }
        assert_eq!(
            StructuredImportPathKind::from_persist_tag("not-a-path-kind"),
            None
        );
    }
}

#[cfg(test)]
mod semantic_diagnostic_report_tests {
    use super::*;
    use crate::analyzer::common::test_range as range;

    fn diagnostic(range: Range) -> SemanticDiagnostic {
        SemanticDiagnostic {
            range,
            source: "test",
            kind: "unrecognized_symbol",
            message: "Unrecognized symbol `Missing`".to_string(),
        }
    }

    #[test]
    fn report_emits_only_a_diagnostic_with_complete_absence_proof() {
        let location = range(2);
        let mut report = SemanticDiagnosticReport::new();
        report.push_resolved(location, BoundaryStatus::ExternalIndexed);
        report.push_ambiguous(
            location,
            vec![
                BoundaryStatus::WorkspaceLocal,
                BoundaryStatus::ExternalIndexed,
            ],
        );
        report.push_incomplete(
            Some(location),
            vec![SemanticDiagnosticIncompleteReason::Cancelled],
        );

        assert!(report.diagnostics().is_empty());
        assert_eq!(report.status(), SemanticDiagnosticReportStatus::Incomplete);

        report.push_absent(
            SemanticAbsenceProof {
                range: location,
                domain: SemanticDiagnosticDomain::Type {
                    name: "example.Owner".to_string(),
                },
                boundary: BoundaryStatus::ExternalIndexed,
            },
            diagnostic(location),
        );

        assert_eq!(report.diagnostics(), &[diagnostic(location)]);
        assert_eq!(report.status(), SemanticDiagnosticReportStatus::Incomplete);
        assert_eq!(report.outcomes().len(), 4);
        assert!(matches!(
            report.outcomes().last(),
            Some(SemanticDiagnosticOutcome::Absent(proof))
                if proof.boundary == BoundaryStatus::ExternalIndexed
        ));
    }

    #[test]
    fn report_retains_each_typed_incomplete_reason_without_an_error() {
        let reasons = vec![
            SemanticDiagnosticIncompleteReason::MissingDependencyDiscovery {
                boundary: BoundaryStatus::ExternalDeclaredUnindexed,
            },
            SemanticDiagnosticIncompleteReason::StaleGeneration {
                expected: 4,
                actual: 3,
            },
            SemanticDiagnosticIncompleteReason::Cancelled,
            SemanticDiagnosticIncompleteReason::Truncated,
            SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: "macro expansion".to_string(),
            },
            SemanticDiagnosticIncompleteReason::DynamicBehavior {
                detail: "runtime member".to_string(),
            },
            SemanticDiagnosticIncompleteReason::RuntimeUnavailable {
                detail: "pack activation unavailable".to_string(),
            },
            SemanticDiagnosticIncompleteReason::CorruptSemanticPack {
                detail: "invalid manifest".to_string(),
            },
            SemanticDiagnosticIncompleteReason::UnsupportedGeneratedSurface {
                detail: "generated sources are not indexed".to_string(),
            },
        ];
        let mut report = SemanticDiagnosticReport::new();
        report.push_incomplete(Some(range(7)), reasons.clone());

        assert!(report.diagnostics().is_empty());
        assert_eq!(
            report.outcomes(),
            &[SemanticDiagnosticOutcome::Incomplete {
                range: Some(range(7)),
                reasons,
            }]
        );
    }

    #[test]
    fn workspace_conversion_records_the_checked_lexical_domain() {
        let file = ProjectFile::new(std::env::current_dir().unwrap(), "src/Main.java");
        let location = range(11);
        let report =
            SemanticDiagnosticReport::from_workspace_absences(&file, vec![diagnostic(location)]);

        assert_eq!(report.diagnostics(), &[diagnostic(location)]);
        assert_eq!(report.status(), SemanticDiagnosticReportStatus::Complete);
        assert!(matches!(
            report.outcomes(),
            [SemanticDiagnosticOutcome::Absent(SemanticAbsenceProof {
                range,
                domain: SemanticDiagnosticDomain::LexicalScope { file, range: domain_range },
                boundary: BoundaryStatus::WorkspaceLocal,
            })] if *range == location
                && file == &PathBuf::from("src/Main.java")
                && *domain_range == location
        ));
    }

    #[test]
    #[should_panic(expected = "absence proof and diagnostic must identify the same source range")]
    fn report_rejects_an_error_without_matching_absence_evidence() {
        let mut report = SemanticDiagnosticReport::new();
        report.push_absent(
            SemanticAbsenceProof {
                range: range(1),
                domain: SemanticDiagnosticDomain::Module {
                    name: "example".to_string(),
                },
                boundary: BoundaryStatus::WorkspaceLocal,
            },
            diagnostic(range(2)),
        );
    }

    #[test]
    #[should_panic(expected = "absence proof requires a complete boundary")]
    fn report_rejects_absence_at_an_unknown_boundary() {
        let location = range(3);
        let mut report = SemanticDiagnosticReport::new();
        report.push_absent(
            SemanticAbsenceProof {
                range: location,
                domain: SemanticDiagnosticDomain::Package {
                    name: "unknown.external".to_string(),
                },
                boundary: BoundaryStatus::ExternalUnknown,
            },
            diagnostic(location),
        );
    }
}

#[cfg(test)]
mod range_and_paren_properties {
    use super::{Range, matching_close_paren};
    use proptest::prelude::*;

    /// Balanced parenthesis text mixed with plain and multi-byte characters.
    fn balanced() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            Just(String::new()),
            Just("x".to_string()),
            Just("e\u{301}".to_string())
        ];
        leaf.prop_recursive(4, 24, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(|parts| parts.concat()),
                inner.prop_map(|body| format!("({body})")),
            ]
        })
    }

    /// Source text and a byte range inside it, with the range's lines counted
    /// from the text itself.
    fn text_and_range() -> impl Strategy<Value = (String, Range)> {
        proptest::collection::vec(prop_oneof![Just('a'), Just('\n'), Just('b')], 0..12)
            .prop_flat_map(|chars| {
                let len = chars.len();
                (Just(chars), 0..=len, 0..=len)
            })
            .prop_map(|(chars, a, b)| {
                let (start, end) = (a.min(b), a.max(b));
                let text: String = chars.into_iter().collect();
                let line_of = |offset: usize| text[..offset].matches('\n').count();
                let range = Range {
                    start_byte: start,
                    end_byte: end,
                    start_line: line_of(start),
                    end_line: line_of(end),
                };
                (text, range)
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// A group built as `(` + balanced body + `)` is closed by exactly its
        /// last character, whatever surrounds it. The expected index is known
        /// from construction rather than from scanning.
        #[test]
        fn close_paren_of_a_constructed_group_is_its_last_character(
            prefix in "[a-z(), ]{0,6}",
            body in balanced(),
            suffix in "[a-z(), ]{0,6}",
        ) {
            let text = format!("{prefix}({body}){suffix}");
            let open = prefix.len();
            prop_assert_eq!(matching_close_paren(&text, open), Some(open + 1 + body.len()));
        }

        /// With the final `)` removed and nothing that could close the group
        /// after it, no match exists. A `)` where the scan starts closes an
        /// empty depth and is also rejected.
        #[test]
        fn unclosed_or_unopened_groups_have_no_match(
            body in balanced(),
            suffix in "[a-z ]{0,6}",
        ) {
            let unclosed = format!("({body}{suffix}");
            prop_assert_eq!(matching_close_paren(&unclosed, 0), None);
            let unopened = format!("){body}");
            prop_assert_eq!(matching_close_paren(&unopened, 0), None);
        }

        /// An offset outside the text, or inside a multi-byte character, has no
        /// match rather than panicking.
        #[test]
        fn unusable_offsets_have_no_match(body in balanced(), past_end in 0usize..4) {
            let text = format!("({body})");
            prop_assert_eq!(matching_close_paren(&text, text.len() + 1 + past_end), None);
            let accented = "e\u{301}()";
            prop_assert_eq!(matching_close_paren(accented, 2), None);
        }

        /// `contains` compares byte bounds only: `outer` contains `inner` when
        /// every byte of `inner` is a byte of `outer`. An empty `inner` is
        /// contained when its position lies within `outer`, ends included.
        #[test]
        fn contains_means_byte_subset(
            outer in (0usize..12, 0usize..8),
            inner in (0usize..12, 0usize..8),
            outer_lines in (0usize..5, 0usize..5),
            inner_lines in (0usize..5, 0usize..5),
        ) {
            let range = |(start, length): (usize, usize), (start_line, end_line)| Range {
                start_byte: start,
                end_byte: start + length,
                start_line,
                end_line,
            };
            let outer = range(outer, outer_lines);
            let inner = range(inner, inner_lines);
            let expected = if inner.start_byte == inner.end_byte {
                outer.start_byte <= inner.start_byte && inner.start_byte <= outer.end_byte
            } else {
                (inner.start_byte..inner.end_byte)
                    .all(|byte| (outer.start_byte..outer.end_byte).contains(&byte))
            };
            prop_assert_eq!(outer.contains(&inner), expected);
        }

        /// For a range cut from real text, `is_empty` is exactly "the cut text
        /// is empty", including a cut that starts on a line break.
        #[test]
        fn is_empty_means_no_text_selected((text, range) in text_and_range()) {
            prop_assert_eq!(
                range.is_empty(),
                text[range.start_byte..range.end_byte].is_empty()
            );
        }
    }
}

#[cfg(test)]
mod code_unit_order_properties {
    use super::{CodeUnit, CodeUnitType, FqName, ProjectFile, SegmentKind, absolute_test_root};
    use crate::analyzer::fq_name::segment_interner;
    use proptest::prelude::*;
    use std::cmp::Ordering;

    /// The independent fields of one generated unit.
    #[derive(Clone, Debug)]
    struct UnitSpec {
        texts: Vec<&'static str>,
        segment_kinds: Vec<SegmentKind>,
        package_count: prop::sample::Index,
        path: &'static str,
        kind: CodeUnitType,
        signature: Option<String>,
        synthetic: bool,
    }

    /// Segment texts and kinds are chosen so that structurally different
    /// names often render to the same text: `a.b` as one segment against `a`,
    /// `b` as two, `a$b` against a `Nested` `b`, and `Package`/`Type`/`Unknown`
    /// kinds that all join with `.`.
    fn unit_spec(len: usize) -> impl Strategy<Value = UnitSpec> {
        (
            proptest::collection::vec(prop::sample::select(vec!["a", "b", "a.b", "a$b"]), len),
            proptest::collection::vec(
                prop::sample::select(vec![
                    SegmentKind::Package,
                    SegmentKind::Type,
                    SegmentKind::Member,
                    SegmentKind::Nested,
                    SegmentKind::Unknown,
                ]),
                len,
            ),
            any::<prop::sample::Index>(),
            prop::sample::select(vec!["src/A.java", "src/B.java"]),
            prop::sample::select(vec![CodeUnitType::Class, CodeUnitType::Function]),
            prop::option::of(Just("(int)".to_string())),
            any::<bool>(),
        )
            .prop_map(
                |(texts, segment_kinds, package_count, path, kind, signature, synthetic)| {
                    UnitSpec {
                        texts,
                        segment_kinds,
                        package_count,
                        path,
                        kind,
                        signature,
                        synthetic,
                    }
                },
            )
    }

    /// `base` with each field replaced by `other`'s where `take` says so, so
    /// that generated units often agree on every field but one.
    fn mix(base: &UnitSpec, other: &UnitSpec, take: [bool; 7]) -> UnitSpec {
        UnitSpec {
            texts: if take[0] {
                other.texts.clone()
            } else {
                base.texts.clone()
            },
            segment_kinds: if take[1] {
                other.segment_kinds.clone()
            } else {
                base.segment_kinds.clone()
            },
            package_count: if take[2] {
                other.package_count
            } else {
                base.package_count
            },
            path: if take[3] { other.path } else { base.path },
            kind: if take[4] { other.kind } else { base.kind },
            signature: if take[5] {
                other.signature.clone()
            } else {
                base.signature.clone()
            },
            synthetic: if take[6] {
                other.synthetic
            } else {
                base.synthetic
            },
        }
    }

    fn build(spec: &UnitSpec) -> CodeUnit {
        let interner = segment_interner();
        let mut fq = FqName::new();
        for (text, kind) in spec.texts.iter().zip(&spec.segment_kinds) {
            fq.push(interner.intern(text, *kind));
        }
        CodeUnit::from_fq(
            ProjectFile::new(absolute_test_root("workspace"), spec.path),
            spec.kind,
            fq,
            spec.package_count.index(spec.texts.len()),
            spec.signature.clone(),
            spec.synthetic,
        )
    }

    /// Three units over one segment count, the second and third each a copy
    /// of the first with a random subset of fields replaced.
    fn unit_triple() -> impl Strategy<Value = [CodeUnit; 3]> {
        (1usize..=3).prop_flat_map(|len| {
            (
                unit_spec(len),
                unit_spec(len),
                unit_spec(len),
                any::<[bool; 7]>(),
                any::<[bool; 7]>(),
            )
                .prop_map(|(a, b, c, take_b, take_c)| {
                    [
                        build(&a),
                        build(&mix(&a, &b, take_b)),
                        build(&mix(&a, &c, take_c)),
                    ]
                })
        })
    }

    /// The rendered keys the order compared before the structured tie-break.
    fn display_key(
        unit: &CodeUnit,
    ) -> (&str, &str, CodeUnitType, &ProjectFile, Option<&str>, bool) {
        (
            unit.package_name(),
            unit.short_name(),
            unit.kind(),
            unit.source(),
            unit.signature(),
            unit.is_synthetic(),
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// `cmp` is a total order consistent with `==`: `Equal` exactly for
        /// equal units, antisymmetric, and transitive. Units that differ on a
        /// rendered key keep the order those keys give, so sorted output does
        /// not change for them.
        #[test]
        fn code_unit_order_agrees_with_equality([a, b, c] in unit_triple()) {
            for (x, y) in [(&a, &b), (&b, &c), (&a, &c)] {
                prop_assert_eq!(x.cmp(y) == Ordering::Equal, x == y, "{:?} vs {:?}", x, y);
                prop_assert_eq!(x.cmp(y), y.cmp(x).reverse());
                let display = display_key(x).cmp(&display_key(y));
                if display != Ordering::Equal {
                    prop_assert_eq!(x.cmp(y), display);
                }
            }
            if a <= b && b <= c {
                prop_assert!(a <= c, "{:?} <= {:?} <= {:?}", a, b, c);
            }
        }
    }
}

#[cfg(test)]
mod parse_completeness_label_tests {
    use super::ParseCompleteness;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: an unrecognized persisted parse completeness label panicked the reader"
    )]
    fn only_the_persisted_labels_round_trip() {
        for completeness in [ParseCompleteness::Complete, ParseCompleteness::Partial] {
            assert_eq!(
                ParseCompleteness::from_label(completeness.label()),
                Some(completeness)
            );
        }
        for corrupt in ["corrupt", "", "Complete", "PARTIAL", "complete "] {
            assert_eq!(ParseCompleteness::from_label(corrupt), None, "{corrupt:?}");
        }
    }
}

impl crate::retention_budget::RetainedBytes for StructuredTypeName {
    fn retained_bytes(&self) -> usize {
        let Self {
            path: _,
            lexical_scope: _,
            absolute: _,
        } = self;
        std::mem::size_of::<Self>() + self.estimated_retained_bytes()
    }
}

impl crate::retention_budget::RetainedBytes for CppTemplateExpression {
    fn retained_bytes(&self) -> usize {
        let Self { text, term } = self;
        std::mem::size_of::<Self>() + text.retained_bytes() - std::mem::size_of::<String>()
            + term.retained_bytes()
            - std::mem::size_of::<CppTemplateTerm>()
    }
}

impl crate::retention_budget::RetainedBytes for CppTemplateTerm {
    fn retained_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>();
        let mut stack = vec![self];
        while let Some(term) = stack.pop() {
            match term {
                Self::Parameter(name) => {
                    bytes += name.retained_bytes() - std::mem::size_of::<String>()
                }
                Self::Atom { kind, text } => {
                    bytes += kind.retained_bytes() + text.retained_bytes()
                        - 2 * std::mem::size_of::<String>()
                }
                Self::Node { kind, children } => {
                    bytes += kind.retained_bytes() - std::mem::size_of::<String>();
                    bytes += crate::allocation_size::allocation_size(
                        children.capacity() * std::mem::size_of::<Self>(),
                    );
                    stack.extend(children);
                }
            }
        }
        bytes
    }
}
