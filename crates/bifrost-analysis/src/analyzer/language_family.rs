//! Language-family grouping shared by query plans and diagnostic results.

use brokk_bifrost_core::analyzer::Language;
use serde::{Deserialize, Serialize};

/// Languages whose findings share the same adapter or resolution family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLanguageFamily {
    Jvm,
    JsTs,
    Rust,
    Python,
    Go,
    Cpp,
    CSharp,
    Php,
    Ruby,
}

impl DiagnosticLanguageFamily {
    pub fn of_language(language: Language) -> Option<Self> {
        Some(match language {
            Language::Java | Language::Kotlin | Language::Scala => Self::Jvm,
            Language::JavaScript | Language::TypeScript => Self::JsTs,
            Language::Rust => Self::Rust,
            Language::Python => Self::Python,
            Language::Go => Self::Go,
            Language::Cpp => Self::Cpp,
            Language::CSharp => Self::CSharp,
            Language::Php => Self::Php,
            Language::Ruby => Self::Ruby,
            Language::None => return None,
        })
    }

    pub fn matches_language(self, language: Language) -> bool {
        Self::of_language(language) == Some(self)
    }

    pub const fn languages(self) -> &'static [Language] {
        match self {
            Self::Jvm => &[Language::Java, Language::Kotlin, Language::Scala],
            Self::JsTs => &[Language::JavaScript, Language::TypeScript],
            Self::Rust => &[Language::Rust],
            Self::Python => &[Language::Python],
            Self::Go => &[Language::Go],
            Self::Cpp => &[Language::Cpp],
            Self::CSharp => &[Language::CSharp],
            Self::Php => &[Language::Php],
            Self::Ruby => &[Language::Ruby],
        }
    }

    pub fn from_config_label(label: &str) -> Option<Self> {
        Language::from_config_label(label).and_then(Self::of_language)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Jvm => "jvm",
            Self::JsTs => "js_ts",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Go => "go",
            Self::Cpp => "cpp",
            Self::CSharp => "c_sharp",
            Self::Php => "php",
            Self::Ruby => "ruby",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "jvm" => Some(Self::Jvm),
            "js_ts" => Some(Self::JsTs),
            "rust" => Some(Self::Rust),
            "python" => Some(Self::Python),
            "go" => Some(Self::Go),
            "cpp" => Some(Self::Cpp),
            "c_sharp" => Some(Self::CSharp),
            "php" => Some(Self::Php),
            "ruby" => Some(Self::Ruby),
            _ => None,
        }
    }
}
