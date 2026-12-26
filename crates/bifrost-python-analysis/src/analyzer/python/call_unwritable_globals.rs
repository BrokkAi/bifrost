//! Which module globals a Python call with an unseen body cannot write (#21675).
//!
//! Paranoid call modeling assumes such a call can put its arguments into any
//! global. Two kinds of slot are exempt here, each for a proved reason:
//!
//! - a module variable bound once, to an immutable literal; and
//! - `os` or `os.path` when the procedure uses only listed members of it, and
//!   those members: string constants, and functions that keep no data between
//!   calls and that the procedure only calls.
//!
//! No workspace file may replace either. Code outside the workspace that
//! patches an application's own constant or `os.path` is not modeled.
//!
//! Every other module stays writable: `cache.put(raw)` and a later
//! `cache.get()` exchange data through state the call sites do not show.

use super::lookup_helpers::python_workspace_module_exists;
use super::mutation_facts::selected_module_name;
use super::type_flow::{node_at_span, prepared_for_procedure, python_analyzer};
use brokk_bifrost_analysis::analyzer::AnalyzerDefinitionLookup;
use brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator;
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::python_workspace_module_member_mutation_free;
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractLocation, AccessPathRoot, AccessSelector, ProcedureHandle,
};
use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::model::StructuredImportPathKind;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_python::imports::python_import_infos_from_node;
use brokk_bifrost_python::source_facts::PythonModuleGlobalSourceFacts;
use tree_sitter::Node;

const MAX_MUTATION_SCAN_NODES: usize = 200_000;

/// `os.path` is one of the other two, so a write through any name replaces the
/// member of all of them.
const PATH_MODULES: &[&str] = &["ntpath", "os.path", "posixpath"];

/// Path functions that compute their result from the text of their arguments.
/// `abspath` and `realpath` also read the working directory and the links in
/// the file system, which no location of the plan represents.
const PATH_FUNCTIONS: &[&str] = &[
    "abspath",
    "basename",
    "commonpath",
    "commonprefix",
    "dirname",
    "isabs",
    "join",
    "normcase",
    "normpath",
    "realpath",
    "split",
    "splitdrive",
    "splitext",
];

/// Functions of `os` that only convert their argument. The others read or write
/// the environment, the working directory or the file system.
const OS_FUNCTIONS: &[&str] = &["fsdecode", "fsencode", "fspath"];

/// Immutable `str` constants of `os` and its path modules.
const CONSTANTS: &[&str] = &[
    "altsep", "curdir", "extsep", "linesep", "name", "pardir", "pathsep", "sep",
];

/// The functions of `module` that keep no caller data between calls, or `None`
/// for a module this file proves nothing about.
fn stateless_functions(module: &str) -> Option<&'static [&'static str]> {
    if module == "os" {
        Some(OS_FUNCTIONS)
    } else {
        PATH_MODULES.contains(&module).then_some(PATH_FUNCTIONS)
    }
}

pub(super) fn call_unwritable_globals(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
    locations: &[&AbstractLocation],
    cancellation: &CancellationToken,
) -> Vec<bool> {
    let unproved = || vec![false; locations.len()];
    let keep_going = || !cancellation.is_cancelled();
    let Some(file) = file_for_locator(workspace, procedure.semantics().locator()) else {
        return unproved();
    };
    let Ok(prepared) = prepared_for_procedure(workspace, procedure, &file) else {
        return unproved();
    };
    let python = python_analyzer(workspace);
    let Some(facts) = python.module_global_source_facts(&file, &prepared, &keep_going) else {
        return unproved();
    };
    let Some(module) = selected_module_name(python, &file) else {
        return unproved();
    };
    let slots = GlobalSlots {
        workspace,
        procedure,
        prepared: &prepared,
        facts: &facts,
        module: &module,
        cancellation,
    };
    locations
        .iter()
        .map(|location| slots.call_unwritable(location).unwrap_or(false))
        .collect()
}

struct GlobalSlots<'a> {
    workspace: &'a WorkspaceAnalyzer,
    procedure: &'a ProcedureHandle,
    prepared: &'a PreparedSyntaxTree,
    facts: &'a PythonModuleGlobalSourceFacts,
    module: &'a str,
    cancellation: &'a CancellationToken,
}

impl GlobalSlots<'_> {
    /// `None` and `Some(false)` both leave the location writable.
    fn call_unwritable(&self, location: &AbstractLocation) -> Option<bool> {
        let path = location.path();
        let AccessPathRoot::Static(root) = path.root() else {
            return None;
        };
        if !path.is_exact() || root.scope().key() != self.procedure.artifact().key() {
            return None;
        }
        let binding = self.node(root.locator().anchor().span())?;
        let name = self.text(binding)?;
        if !self.facts.module_binds_name_once(name) || !self.member_unreplaced(self.module, name) {
            return None;
        }
        match self.import_statement(binding) {
            Some(statement) => {
                // The slot is named by the procedure that reads it, so its
                // reads are exactly the ones in that procedure's body.
                if root.locator().declaration()
                    != self.procedure.semantics().locator().declaration()
                {
                    return None;
                }
                let members = path
                    .selectors()
                    .iter()
                    .map(|selector| match selector {
                        AccessSelector::Field(member) => {
                            self.text(self.node(member.locator().anchor().span())?)
                        }
                        AccessSelector::Property(_) | AccessSelector::Index(_) => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                self.import_holds_no_caller_data(statement, name, &members)
            }
            None => {
                let initializer = self.facts.initializer_range(name)?;
                let value = self
                    .prepared
                    .tree()
                    .root_node()
                    .descendant_for_byte_range(initializer.start_byte, initializer.end_byte)?;
                Some(path.selectors().is_empty() && is_immutable_literal(value))
            }
        }
    }

    /// Whether `name.members` is a stateless standard module, or a member of
    /// one that carries no caller data the way the procedure uses it.
    fn import_holds_no_caller_data(
        &self,
        statement: Node<'_>,
        name: &str,
        members: &[&str],
    ) -> Option<bool> {
        let source = self.prepared.source();
        let mut imports = python_import_infos_from_node(statement, source)
            .into_iter()
            .filter(|import| !import.is_wildcard && import.local_name() == Some(name));
        let import = imports.next()?;
        if imports.next().is_some() {
            return None;
        }
        let written = import.path?;
        if written.kind != Some(StructuredImportPathKind::Namespace)
            || self.is_workspace_module(written.segments.first()?)
        {
            return None;
        }
        // `import a.b` binds `a` and makes `a.b` a module; `import a.b as c`
        // binds `a.b` itself.
        let bound = if import.alias.is_some() {
            written.segments.len()
        } else {
            1
        };
        let (bound, submodules) = written.segments.split_at_checked(bound)?;
        let mut module = bound.join(".");
        let mut submodules = submodules.iter().map(String::as_str);
        let mut submodule = submodules.next();
        let mut members_left = members.iter().copied();
        let leaf = loop {
            let Some(member) = members_left.next() else {
                break None;
            };
            let unreplaced = if PATH_MODULES.contains(&module.as_str()) {
                PATH_MODULES
                    .iter()
                    .all(|alias| self.member_unreplaced(alias, member))
            } else {
                self.member_unreplaced(&module, member)
            };
            if !unreplaced {
                return None;
            }
            if !is_submodule(&module, submodule, member) {
                break Some(member);
            }
            module = format!("{module}.{member}");
            submodule = submodules.next();
        };
        if members_left.next().is_some() {
            return None;
        }
        let functions = stateless_functions(&module)?;
        match leaf {
            Some(member) if CONSTANTS.contains(&member) => Some(true),
            Some(member) if functions.contains(&member) => {
                self.every_read_is(name, members, is_callee)
            }
            Some(_) => None,
            None => self.every_read_is(name, members, |read| {
                is_attribute_object(read)
                    && read
                        .parent()
                        .and_then(|attribute| attribute.child_by_field_name("attribute"))
                        .and_then(|member| self.text(member))
                        .is_some_and(|member| {
                            is_submodule(&module, submodule, member)
                                || CONSTANTS.contains(&member)
                                || functions.contains(&member)
                        })
            }),
        }
    }

    /// Whether `module` can name a workspace module instead of the standard one.
    fn is_workspace_module(&self, module: &str) -> bool {
        let support = AnalyzerDefinitionLookup::new(self.workspace.analyzer(), Language::None);
        python_workspace_module_exists(python_analyzer(self.workspace), &support, module)
            || self.cancellation.is_cancelled()
    }

    /// Whether every read of `name.members` in the procedure satisfies `holds`.
    fn every_read_is(
        &self,
        name: &str,
        members: &[&str],
        holds: impl Fn(Node<'_>) -> bool,
    ) -> Option<bool> {
        let callable = self.node(self.procedure.semantics().locator().anchor().span())?;
        let mut pending = vec![callable];
        while let Some(node) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return None;
            }
            if node.kind() == "identifier"
                && self.text(node) == Some(name)
                && let Some(read) = self.member_read(node, members)
                && !holds(read)
            {
                return Some(false);
            }
            pending.extend(node.children(&mut node.walk()));
        }
        Some(true)
    }

    /// The attribute chain `root.members` starting at `root`, when it is one.
    fn member_read<'tree>(&self, root: Node<'tree>, members: &[&str]) -> Option<Node<'tree>> {
        let mut node = root;
        for member in members {
            let parent = node.parent().filter(|_| is_attribute_object(node))?;
            if self.text(parent.child_by_field_name("attribute")?) != Some(member) {
                return None;
            }
            node = parent;
        }
        Some(node)
    }

    fn member_unreplaced(&self, module: &str, member: &str) -> bool {
        python_analyzer(self.workspace).cached_module_member_mutation_free(module, member, || {
            python_workspace_module_member_mutation_free(
                self.workspace.analyzer(),
                module,
                member,
                MAX_MUTATION_SCAN_NODES,
                &|| !self.cancellation.is_cancelled(),
            )
        })
    }

    fn import_statement<'tree>(&self, binding: Node<'tree>) -> Option<Node<'tree>> {
        std::iter::successors(binding.parent(), |node| node.parent())
            .take_while(|node| {
                matches!(
                    node.kind(),
                    "dotted_name" | "aliased_import" | "import_statement"
                )
            })
            .find(|node| node.kind() == "import_statement")
    }

    fn node(
        &self,
        span: brokk_bifrost_analysis::analyzer::semantic::SourceSpan,
    ) -> Option<Node<'_>> {
        node_at_span(self.prepared, span)
    }

    fn text(&self, node: Node<'_>) -> Option<&str> {
        node.utf8_text(self.prepared.source().as_bytes()).ok()
    }
}

/// Whether `module.member` is a module, given the next segment the import wrote.
/// `os.path` is the one standard module that is an attribute without being
/// imported by its dotted name.
fn is_submodule(module: &str, written: Option<&str>, member: &str) -> bool {
    written == Some(member) || (module == "os" && member == "path")
}

fn is_field(parent: Node<'_>, field: &str, child: Node<'_>) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|node| node.id() == child.id())
}

fn is_attribute_object(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| parent.kind() == "attribute" && is_field(parent, "object", node))
}

fn is_callee(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|parent| parent.kind() == "call" && is_field(parent, "function", node))
}

/// Whether evaluating `node` always gives a value nothing can write into.
fn is_immutable_literal(node: Node<'_>) -> bool {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        match node.kind() {
            // An interpolated string is still an immutable `str`.
            "string" | "concatenated_string" | "integer" | "float" | "true" | "false" | "none" => {}
            "parenthesized_expression" | "tuple" | "unary_operator" | "binary_operator" => {
                pending.extend(node.named_children(&mut node.walk()));
            }
            _ => return false,
        }
    }
    true
}
