use brokk_bifrost_core::analyzer::common::language_for_file;

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::ProjectFile;
use std::ffi::OsStr;

pub fn is_java_module_descriptor_file(file: &ProjectFile) -> bool {
    language_for_file(file) == Language::Java
        && file.rel_path().file_name() == Some(OsStr::new("module-info.java"))
}

pub use brokk_bifrost_store_api::query::rebase_project_file_to_root;
