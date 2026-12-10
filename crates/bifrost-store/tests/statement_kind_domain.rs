//! Keep the public statement-reachability domain in step with every language hook.
//! Inspect Rust syntax, including explicit returns, instead of guessing from
//! tree-sitter node names or maintaining a second list of emitted labels.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};
use syn::{Expr, Member, Stmt};

fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

#[derive(Default)]
struct Inventory<'a> {
    hooks: Vec<String>,
    functions: BTreeMap<String, Vec<&'a syn::ItemFn>>,
}

impl<'a> Visit<'a> for Inventory<'a> {
    fn visit_expr_struct(&mut self, node: &'a syn::ExprStruct) {
        for field in &node.fields {
            if node
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "ProcedureSyntaxRoles")
                && matches!(&field.member, Member::Named(name) if name == "statement_kind")
            {
                let Expr::Path(path) = &field.expr else {
                    panic!("statement_kind hook must be a local function path");
                };
                assert!(
                    path.qself.is_none() && path.path.segments.len() == 1,
                    "classify the new statement_kind hook path"
                );
                self.hooks.push(path.path.segments[0].ident.to_string());
            }
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_item_fn(&mut self, node: &'a syn::ItemFn) {
        self.functions
            .entry(node.sig.ident.to_string())
            .or_default()
            .push(node);
        visit::visit_item_fn(self, node);
    }
}

// Only expression forms whose return values are understood are accepted. A
// helper, constant, macro, or new control-flow form must be classified here;
// silently ignoring it could turn this guard into a false negative.
fn values(expr: &Expr, labels: &mut BTreeSet<String>) {
    match expr {
        Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Str(value) => {
                labels.insert(value.value());
            }
            _ => panic!("statement kind must be a string literal"),
        },
        Expr::Path(path) if path.path.is_ident("None") => (),
        Expr::Call(call) if matches!(&*call.func, Expr::Path(path) if path.path.is_ident("Some")) =>
        {
            assert_eq!(call.args.len(), 1);
            values(&call.args[0], labels);
        }
        Expr::MethodCall(call) if call.method == "then_some" => {
            assert_eq!(call.args.len(), 1);
            values(&call.args[0], labels);
        }
        Expr::Match(m) => {
            for arm in &m.arms {
                values(&arm.body, labels);
            }
        }
        Expr::If(i) => {
            block_value(&i.then_branch, labels);
            if let Some((_, otherwise)) = &i.else_branch {
                values(otherwise, labels);
            }
        }
        Expr::Block(b) => block_value(&b.block, labels),
        Expr::Paren(p) => values(&p.expr, labels),
        Expr::Return(ret) => {
            if let Some(expr) = &ret.expr {
                values(expr, labels);
            }
        }
        _ => panic!("unclassified statement_kind return expression: {expr:?}"),
    }
}

fn block_value(block: &syn::Block, labels: &mut BTreeSet<String>) {
    if let Some(Stmt::Expr(expr, None)) = block.stmts.last() {
        values(expr, labels);
    }
}

struct Returns<'a>(&'a mut BTreeSet<String>);
impl<'ast> Visit<'ast> for Returns<'_> {
    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if let Some(expr) = &node.expr {
            values(expr, self.0);
        }
    }
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {
        // A closure's return is not a return from the hook.
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16732: language hooks emitted labels outside the registered statement-reachability domain"
)]
fn all_statement_kind_hooks_emit_registered_labels() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let schema =
        std::fs::read_to_string(root.join("crates/bifrost-rql-api/src/structural/rows.rs"))
            .unwrap();
    let schema = syn::parse_file(&schema).unwrap();
    let domain = schema
        .items
        .iter()
        .find_map(|item| {
            let syn::Item::Mod(module) = item else {
                return None;
            };
            if module.ident != "value_domain" {
                return None;
            }
            module.content.as_ref()?.1.iter().find_map(|item| {
                let syn::Item::Const(item) = item else {
                    return None;
                };
                (item.ident == "STATEMENT_KIND").then_some(&*item.expr)
            })
        })
        .expect("STATEMENT_KIND domain");
    let Expr::Reference(domain) = domain else {
        panic!("expected domain slice")
    };
    let Expr::Array(domain) = &*domain.expr else {
        panic!("expected domain array")
    };
    let mut allowed = BTreeSet::new();
    for value in &domain.elems {
        values(value, &mut allowed);
    }
    assert_eq!(allowed.len(), domain.elems.len(), "duplicate domain label");

    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = 0;
    let mut missing = BTreeMap::new();
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        if !source.contains("statement_kind") {
            continue;
        }
        let syntax =
            syn::parse_file(&source).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let mut inventory = Inventory::default();
        inventory.visit_file(&syntax);
        for hook in &inventory.hooks {
            let functions = inventory
                .functions
                .get(hook)
                .unwrap_or_else(|| panic!("{}: missing local hook {hook}", path.display()));
            assert_eq!(
                functions.len(),
                1,
                "{}: ambiguous hook {hook}",
                path.display()
            );
            let mut labels = BTreeSet::new();
            block_value(&functions[0].block, &mut labels);
            Returns(&mut labels).visit_block(&functions[0].block);
            assert!(
                !labels.is_empty(),
                "{}: no labels in {hook}",
                path.display()
            );
            let absent: Vec<_> = labels.difference(&allowed).cloned().collect();
            if !absent.is_empty() {
                missing.insert(format!("{}::{hook}", path.display()), absent);
            }
            found += 1;
        }
    }
    assert!(
        found >= 11,
        "language hooks disappeared from the audit: {found}"
    );
    assert!(
        missing.is_empty(),
        "statement_kind labels missing from the public domain: {missing:#?}"
    );
}
