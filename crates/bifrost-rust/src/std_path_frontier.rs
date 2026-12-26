//! Namespaces and opaque regions in Rust path resolution.

use tree_sitter::Node;

/// The namespace a frontier question is asked in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RustFrontierNamespace {
    Type,
    Value,
    Macro,
}

/// Whether source content or the provider leaves a binding unresolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RustFrontierStableClass {
    Content,
    Provider,
}

/// A region whose items or names the file-local binding proof cannot see.
#[derive(Clone, Debug)]
pub enum RustOpaqueRegion<'tree> {
    /// An item carrying an attribute outside the inert whitelist (a derive or an attribute
    /// macro), or a macro call in item position or in STATEMENT position of any enclosing
    /// block. A statement-position macro's items and `use` declarations are visible in the
    /// whole block, before and after the call.
    Item { node: Node<'tree> },
    /// One glob leaf of a `use` declaration. The path is the written syntax
    /// and its resolution depends on the unit's edition.
    Glob {
        declaration: Node<'tree>,
        path: Box<[Box<str>]>,
        leading_absolute: bool,
    },
}
