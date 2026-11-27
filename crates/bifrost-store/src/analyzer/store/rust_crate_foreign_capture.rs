//! Reader-specific foreign projections. Reader execution and verification use
//! the same SQL; only the demanded logical keys differ.
//!
//! Raw lookup ambient inputs are bound keys and the demanded unit's current
//! `cr_foreign` selection. Pending/GapNames normalize inventory coordinates in
//! Rust per consumer after capture. Main content tables supply blob/property/
//! code-unit facts. Demand SQL separately uses consumer producer relations.
use std::collections::{BTreeMap, BTreeSet};

use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, BudgetedValue, RefusalCause, Retained, RetainedBytes,
    RetentionBudget,
};
use rusqlite::Connection;
use serde_json::{Value, json};

use super::super::{Result, StoreError, crate_key_from_row};
use super::SummaryDigest;
use super::topology_statement;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) enum Reader {
    CrateName,
    Containers,
    ReexportSteps,
    GlobSteps,
    CanonicalDeclarations,
    #[cfg(any(test, feature = "test-support"))]
    DependencyExports,
    MacroUse,
    SurfaceLookup,
    BindingForeign,
    SurfaceBindings,
    SurfaceGlobs,
    SurfaceInventories,
    BindingMacro,
    BindingRoot,
    Unproven,
    SurfaceAliases,
    SurfaceLookupAliases,
    BindingOpen,
    AuthorityBlockers,
    ExplicitNames,
    AuthorityAlternatives,
    ForeignConflict,
    Uncertain,
    Ambiguity,
    Pending,
    GapNames,
    ImplDeclarationGroups,
}

/// A complete interface certificate is stronger than a coordinate-free
/// capture: duplicate multiplicity and exact inventory presence also matter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum InterfaceCoverage {
    Complete,
    Independent,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) enum LookupKey {
    ExportPresence {
        unit_key: [u8; 32],
        module_path: String,
        name: String,
    },

    Unit {
        unit_key: [u8; 32],
    },
    Module {
        unit_key: [u8; 32],
        module_path: String,
    },
    Name {
        unit_key: [u8; 32],
        module_path: String,
        namespace: String,
        name: String,
    },
    BindingSubject {
        unit_key: [u8; 32],
        subject: String,
        namespace: String,
    },
    Rankless {
        unit_key: [u8; 32],
        module_path: String,
        namespace: String,
        name: String,
    },
    DiagnosticMacro {
        unit_key: [u8; 32],
        module_path: String,
        namespace: String,
        name: String,
    },
    ConflictDeclaration {
        unit_key: [u8; 32],
        module_path: String,
        namespace: String,
        name: String,
    },
}

impl LookupKey {
    pub(in crate::analyzer::store) fn unit_key(&self) -> [u8; 32] {
        match self {
            Self::ExportPresence { unit_key, .. }
            | Self::Unit { unit_key }
            | Self::Module { unit_key, .. }
            | Self::Name { unit_key, .. }
            | Self::BindingSubject { unit_key, .. }
            | Self::Rankless { unit_key, .. }
            | Self::DiagnosticMacro { unit_key, .. }
            | Self::ConflictDeclaration { unit_key, .. } => *unit_key,
        }
    }

    pub(in crate::analyzer::store) fn retained_bytes(&self) -> usize {
        RetainedBytes::retained_bytes(self)
    }

    pub(in crate::analyzer::store) fn parts(&self) -> (&str, &str, &str, &str) {
        match self {
            Self::ExportPresence {
                module_path, name, ..
            } => ("export_presence", module_path, "type", name),
            Self::Unit { .. } => ("unit", "", "", ""),
            Self::Module { module_path, .. } => ("module", module_path, "", ""),
            Self::Name {
                module_path,
                namespace,
                name,
                ..
            } => ("name", module_path, namespace, name),
            Self::BindingSubject {
                subject, namespace, ..
            } => ("subject", subject, namespace, ""),
            Self::Rankless {
                module_path,
                namespace,
                name,
                ..
            } => ("rankless", module_path, namespace, name),
            Self::DiagnosticMacro {
                module_path,
                namespace,
                name,
                ..
            } => ("diagnostic_macro", module_path, namespace, name),
            Self::ConflictDeclaration {
                module_path,
                namespace,
                name,
                ..
            } => ("conflict_declaration", module_path, namespace, name),
        }
    }

    pub(super) fn transport(&self) -> Value {
        let (kind, path, namespace, name) = self.parts();
        json!([
            lower_hex_string(&self.unit_key()),
            kind,
            path,
            namespace,
            name
        ])
    }

    fn hash(&self, hash: &mut CanonicalHasher) {
        hash.value(&self.unit_key());
        let (kind, path, namespace, name) = self.parts();
        for field in [kind, path, namespace, name] {
            hash.value(field.as_bytes());
        }
    }

    pub(in crate::analyzer::store) fn kind(&self) -> KeyKind {
        match self {
            Self::ExportPresence { .. } => KeyKind::ExportPresence,
            Self::Unit { .. } => KeyKind::Unit,
            Self::Module { .. } => KeyKind::Module,
            Self::Name { .. } => KeyKind::Name,
            Self::BindingSubject { .. } => KeyKind::Subject,
            Self::Rankless { .. } => KeyKind::Rankless,
            Self::DiagnosticMacro { .. } => KeyKind::DiagnosticMacro,
            Self::ConflictDeclaration { .. } => KeyKind::ConflictDeclaration,
        }
    }
    /// Every current variant carries text scalars, in declaration order.
    /// The decoder constructs every field explicitly, so a new variant/field
    /// cannot silently disappear from persisted evidence.
    pub(in crate::analyzer::store) fn fields(&self) -> impl Iterator<Item = &str> {
        let fields: [Option<&str>; 3] = match self {
            Self::ExportPresence {
                unit_key: _,
                module_path,
                name,
            } => [Some(module_path), Some(name), None],
            Self::Unit { unit_key: _ } => [None, None, None],
            Self::Module {
                unit_key: _,
                module_path,
            } => [Some(module_path), None, None],
            Self::BindingSubject {
                unit_key: _,
                subject,
                namespace,
            } => [Some(subject), Some(namespace), None],
            Self::Name {
                unit_key: _,
                module_path,
                namespace,
                name,
            }
            | Self::Rankless {
                unit_key: _,
                module_path,
                namespace,
                name,
            }
            | Self::DiagnosticMacro {
                unit_key: _,
                module_path,
                namespace,
                name,
            }
            | Self::ConflictDeclaration {
                unit_key: _,
                module_path,
                namespace,
                name,
            } => [Some(module_path), Some(namespace), Some(name)],
        };
        fields.into_iter().flatten()
    }
    pub(in crate::analyzer::store) fn from_fields(
        unit_key: [u8; 32],
        kind: KeyKind,
        fields: Vec<String>,
    ) -> std::result::Result<Self, String> {
        if fields.len() != kind.field_count() {
            return Err(format!(
                "{} key needs {} fields, got {fields:?}",
                kind.as_str(),
                kind.field_count()
            ));
        }
        let mut fields = fields.into_iter();
        let mut text = || fields.next().expect("field count was checked");
        Ok(match kind {
            KeyKind::ExportPresence => Self::ExportPresence {
                unit_key,
                module_path: text(),
                name: text(),
            },
            KeyKind::Unit => Self::Unit { unit_key },
            KeyKind::Module => Self::Module {
                unit_key,
                module_path: text(),
            },
            KeyKind::Name => Self::Name {
                unit_key,
                module_path: text(),
                namespace: text(),
                name: text(),
            },
            KeyKind::Subject => Self::BindingSubject {
                unit_key,
                subject: text(),
                namespace: text(),
            },
            KeyKind::Rankless => Self::Rankless {
                unit_key,
                module_path: text(),
                namespace: text(),
                name: text(),
            },
            KeyKind::DiagnosticMacro => Self::DiagnosticMacro {
                unit_key,
                module_path: text(),
                namespace: text(),
                name: text(),
            },
            KeyKind::ConflictDeclaration => Self::ConflictDeclaration {
                unit_key,
                module_path: text(),
                namespace: text(),
                name: text(),
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum KeyKind {
    ExportPresence,
    Unit,
    Module,
    Name,
    Subject,
    Rankless,
    DiagnosticMacro,
    ConflictDeclaration,
}
impl KeyKind {
    pub(in crate::analyzer::store) const ALL: [Self; 8] = [
        Self::ExportPresence,
        Self::Unit,
        Self::Module,
        Self::Name,
        Self::Subject,
        Self::Rankless,
        Self::DiagnosticMacro,
        Self::ConflictDeclaration,
    ];
    pub(in crate::analyzer::store) const fn as_str(self) -> &'static str {
        match self {
            Self::ExportPresence => "export_presence",
            Self::Unit => "unit",
            Self::Module => "module",
            Self::Name => "name",
            Self::Subject => "subject",
            Self::Rankless => "rankless",
            Self::DiagnosticMacro => "diagnostic_macro",
            Self::ConflictDeclaration => "conflict_declaration",
        }
    }
    pub(in crate::analyzer::store) fn from_label(label: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == label)
    }
    pub(in crate::analyzer::store) const fn field_count(self) -> usize {
        match self {
            Self::Unit => 0,
            Self::Module => 1,
            Self::ExportPresence | Self::Subject => 2,
            Self::Name | Self::Rankless | Self::DiagnosticMacro | Self::ConflictDeclaration => 3,
        }
    }
}

/// A declared read bucket, obtained from the same bound key as raw capture.
/// Traversal captures record each reached module separately; a glob reads its
/// whole module, including names absent at capture time. New readers and key
/// shapes default to uncovered until their SQL has been audited here.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct Footprint {
    pub(in crate::analyzer::store) families: &'static [&'static str],
    pub(in crate::analyzer::store) module: Option<String>,
    pub(in crate::analyzer::store) name: Option<String>,
}
impl RetainedBytes for Footprint {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.module.as_ref().map_or(0, |s| {
                brokk_bifrost_core::allocation_size::allocation_size(s.capacity())
            })
            + self.name.as_ref().map_or(0, |s| {
                brokk_bifrost_core::allocation_size::allocation_size(s.capacity())
            })
    }
}
impl Reader {
    pub(in crate::analyzer::store) fn footprint(self, key: &LookupKey) -> Option<Footprint> {
        use LookupKey::*;
        let families: &'static [&'static str] = match self {
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => &["exports"],
            Self::CrateName => &["crate_name"],
            Self::Containers => &["containers"],
            Self::BindingRoot => &["reexports"],
            Self::GlobSteps | Self::SurfaceGlobs => &["globs"],
            Self::CanonicalDeclarations
            | Self::MacroUse
            | Self::SurfaceLookup
            | Self::BindingForeign
            | Self::SurfaceBindings
            | Self::ImplDeclarationGroups => &["exports"],
            Self::BindingMacro => &["macros"],
            Self::BindingOpen if matches!(key, Name { .. }) => &["gaps", "bindings", "containers"],
            Self::BindingOpen
            | Self::SurfaceInventories
            | Self::Uncertain
            | Self::Pending
            | Self::GapNames => &["gaps"],
            Self::AuthorityBlockers => &["blockers"],
            Self::Unproven | Self::ExplicitNames => &["bindings"],
            Self::ReexportSteps | Self::SurfaceAliases | Self::SurfaceLookupAliases => {
                &["exports", "reexports"]
            }
            Self::Ambiguity if matches!(key, Rankless { .. }) => &["bindings"],
            Self::Ambiguity if matches!(key, DiagnosticMacro { .. }) => &["macros"],
            Self::Ambiguity => &["gaps"],
            Self::ForeignConflict if matches!(key, ConflictDeclaration { .. }) => &["exports"],
            Self::ForeignConflict => &["gaps"],
            // Semantic identity/FQN joins remain uncovered, including macro names.
            // Their workspace-dependent catalog is not an immutable topology row.
            // Missing evidence
            // never denotes an empty footprint and never authorizes pruning.
            _ => return None,
        };
        let (module, name) = match key {
            Unit { .. } => (None, None),
            Module { module_path, .. } => (Some(module_path.clone()), None),
            Name {
                module_path, name, ..
            }
            | ConflictDeclaration {
                module_path, name, ..
            }
            | Rankless {
                module_path, name, ..
            }
            | DiagnosticMacro {
                module_path, name, ..
            }
            | ExportPresence {
                module_path, name, ..
            } => (Some(module_path.clone()), Some(name.clone())),
            BindingSubject { subject, .. } => (Some(subject.clone()), None),
        };
        Some(Footprint {
            families,
            module,
            name,
        })
    }
}

/// Symmetric row diff for one immutable identity transition, independent of
/// consumers. Added rows are included, so a previously absent name intersects.
/// None means unavailable old evidence and must never authorize pruning.
#[derive(serde::Serialize)]
pub(in crate::analyzer::store) struct SummaryChanges {
    buckets: Vec<(String, String, String)>,
}
impl RetainedBytes for SummaryChanges {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + allocation_size(
                self.buckets.capacity() * std::mem::size_of::<(String, String, String)>(),
            )
            + self
                .buckets
                .iter()
                .map(|(family, module, name)| {
                    allocation_size(family.capacity())
                        + allocation_size(module.capacity())
                        + allocation_size(name.capacity())
                })
                .sum::<usize>()
    }
}

/// Exact snapshot-local provider diffs are optional pruning work. A refused
/// admission disables new diff captures for this pass; complete key verification
/// remains the answer path and never treats missing diffs as empty changes.
pub(in crate::analyzer::store) struct SummaryChangeMemo {
    rows: BudgetRegion<(SummaryDigest, SummaryDigest), Option<SummaryChanges>>,
    owner: RetentionBudget,
    refusal: std::cell::Cell<Option<RefusalCause>>,
}
impl SummaryChangeMemo {
    pub(in crate::analyzer::store) fn new(owner: &RetentionBudget) -> Self {
        Self {
            rows: owner.region("store.rust-summary-changes-request", None),
            owner: owner.clone(),
            refusal: std::cell::Cell::new(None),
        }
    }

    pub(in crate::analyzer::store) fn acquire(
        &self,
        conn: &Connection,
        old: SummaryDigest,
        new: SummaryDigest,
    ) -> Result<Option<Retained<Option<SummaryChanges>>>> {
        let key = (old, new);
        if let Some(value) = self.rows.get(&key) {
            return Ok(Some(value));
        }
        if self.refusal.get().is_some() {
            return Ok(None);
        }
        match self.rows.insert(key, summary_changes(conn, old, new)?) {
            BudgetedValue::Retained(value) => Ok(Some(value)),
            BudgetedValue::RequestOwned { cause, .. } => {
                self.refusal.set(Some(cause));
                Ok(None)
            }
        }
    }
}
impl Drop for SummaryChangeMemo {
    fn drop(&mut self) {
        self.rows.invalidate_all();
    }
}
impl SummaryChanges {
    #[cfg(test)]
    pub(in crate::analyzer::store) fn intersects(&self, footprint: Option<&Footprint>) -> bool {
        footprint.is_none_or(|f| {
            self.intersects_parts(f.families, f.module.as_deref(), f.name.as_deref())
        })
    }

    fn intersects_parts(
        &self,
        families: &[&str],
        at_module: Option<&str>,
        at_name: Option<&str>,
    ) -> bool {
        self.buckets.iter().any(|(family, module, name)| {
            families.contains(&family.as_str())
                && at_module.is_none_or(|at| at == module)
                && at_name.is_none_or(|at| name.is_empty() || at == name)
        })
    }
}

pub(in crate::analyzer::store) fn summary_changes(
    conn: &Connection,
    old: SummaryDigest,
    new: SummaryDigest,
) -> Result<Option<SummaryChanges>> {
    let _timing = crate::profiling::scope("rust_crates.summary_diff_json");
    // Availability and row comparison must share one SQLite snapshot. A
    // collector may retire an old summary publication between independent SELECTs, and
    // its INTEGER PRIMARY KEY can then be reused for different content.
    let mut statement = conn.prepare_cached(&SUMMARY_CHANGES_SQL)?;
    let mut rows = statement.query(rusqlite::params![
        old,
        new,
        super::super::derivation_identity()
    ])?;
    let mut buckets = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let family: Option<String> = row.get(0)?;
        let Some(family) = family else {
            return Ok(None);
        };
        buckets.insert((family, row.get(1)?, row.get(2)?));
    }

    Ok(Some(SummaryChanges {
        buckets: buckets.into_iter().collect(),
    }))
}

/// Compare the canonical capture for every selector that can find a row in
/// either immutable publication. Selectors outside this domain miss on both
/// sides (rankless counts are zero on both sides). A NULL namespace represents
/// the unmatched namespace class of subject reads; it cannot match a named
/// namespace, but still selects namespace-independent evidence.
///
/// Domains contain selectors only, never a second projection of captured
/// values. The existing lookup SQL remains the sole capture authority.
fn family_domain(reader: Reader) -> String {
    const EXPORTS: &str = "SELECT module_path path,namespace,name FROM rust_resolution_unit_summary_exports WHERE summary_id IN (SELECT summary_id FROM selections)";
    const GENERATED: &str = "SELECT module_path path,namespace,name FROM rust_resolution_unit_summary_generated_names WHERE summary_id IN (SELECT summary_id FROM selections)";
    const ALTERNATIVES: &str = "SELECT o.module_path path,a.namespace,a.name FROM rust_resolution_unit_summary_binding_alternatives a JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id,owner_handle) WHERE a.summary_id IN (SELECT summary_id FROM selections) AND o.kind='module'";
    const BINDING_NAMES: &str = "SELECT o.module_path path,n.namespace,n.name FROM rust_resolution_unit_summary_binding_names n JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id,owner_handle) WHERE o.summary_id IN (SELECT summary_id FROM selections) AND o.kind='module'";
    const REEXPORTS: &str = "SELECT module_path path,'type' namespace,bound_name name FROM rust_resolution_unit_summary_reexport_routes WHERE summary_id IN (SELECT summary_id FROM selections)";
    const SUBJECTS: &str = "SELECT g.subject path,json_extract(e.value,'$.namespace') namespace,'' name FROM rust_resolution_unit_summary_gaps g LEFT JOIN json_each(g.detail,'$.evidence') e ON true WHERE g.summary_id IN (SELECT summary_id FROM selections) UNION SELECT subject,NULL,'' FROM rust_resolution_unit_summary_gaps WHERE summary_id IN (SELECT summary_id FROM selections)";
    let key = |kind: &str, source: &str| {
        format!("SELECT '{kind}' kind,path,namespace,name FROM ({source})")
    };
    let module = |source: &str| {
        key(
            "module",
            &format!("SELECT path,'' namespace,'' name FROM ({source})"),
        )
    };
    match reader {
        Reader::CrateName
        | Reader::Containers
        | Reader::ReexportSteps
        | Reader::GlobSteps
        | Reader::MacroUse => "SELECT 'unit' kind,'' path,'' namespace,'' name".into(),
        Reader::CanonicalDeclarations | Reader::SurfaceLookup => key("name", EXPORTS),
        #[cfg(any(test, feature = "test-support"))]
        Reader::DependencyExports => module(EXPORTS),
        Reader::BindingForeign => format!("{} UNION {}", module(EXPORTS), key("name", EXPORTS)),
        Reader::SurfaceBindings => module(EXPORTS),
        Reader::SurfaceGlobs => module(
            "SELECT module_path path FROM rust_resolution_unit_summary_glob_reexport_routes WHERE summary_id IN (SELECT summary_id FROM selections)",
        ),
        Reader::SurfaceInventories => module(
            "SELECT subject path FROM rust_resolution_unit_summary_gaps WHERE summary_id IN (SELECT summary_id FROM selections)",
        ),
        Reader::BindingMacro => format!("{} UNION {}", module(GENERATED), key("name", GENERATED)),
        Reader::BindingRoot => module(
            "SELECT module_path path FROM rust_resolution_unit_summary_reexport_routes WHERE summary_id IN (SELECT summary_id FROM selections)",
        ),
        Reader::Unproven => key("rankless", ALTERNATIVES),
        Reader::SurfaceAliases | Reader::SurfaceLookupAliases => {
            let routes = if reader == Reader::SurfaceAliases {
                module(REEXPORTS)
            } else {
                key("name", REEXPORTS)
            };
            format!(
                "{routes} UNION {}",
                key(
                    "export_presence",
                    &format!(
                        "SELECT path,'type' namespace,name FROM ({EXPORTS}) WHERE namespace='type'"
                    )
                )
            )
        }
        Reader::BindingOpen | Reader::Pending => module(
            "SELECT subject path FROM rust_resolution_unit_summary_gaps WHERE summary_id IN (SELECT summary_id FROM selections)",
        ),
        Reader::AuthorityBlockers => module(
            "SELECT module_path path FROM rust_resolution_unit_summary_binding_owners WHERE summary_id IN (SELECT summary_id FROM selections) AND kind='module'",
        ),
        Reader::ExplicitNames => key("name", BINDING_NAMES),
        Reader::AuthorityAlternatives => key("name", GENERATED),
        Reader::ForeignConflict => format!(
            "{} UNION {}",
            key("subject", SUBJECTS),
            key("conflict_declaration", EXPORTS)
        ),
        Reader::Uncertain | Reader::GapNames => key("subject", SUBJECTS),
        Reader::Ambiguity => format!(
            "{} UNION {} UNION {}",
            key("subject", SUBJECTS),
            key("rankless", ALTERNATIVES),
            key("diagnostic_macro", GENERATED)
        ),
        Reader::ImplDeclarationGroups => key(
            "name",
            &format!("SELECT * FROM ({EXPORTS}) WHERE namespace='type'"),
        ),
    }
}

fn family_key_kinds(reader: Reader, unit: [u8; 32]) -> Vec<(KeyKind, Option<Footprint>)> {
    [
        KeyKind::Unit,
        KeyKind::Module,
        KeyKind::Name,
        KeyKind::ExportPresence,
        KeyKind::Subject,
        KeyKind::Rankless,
        KeyKind::DiagnosticMacro,
        KeyKind::ConflictDeclaration,
    ]
    .into_iter()
    .filter_map(|kind| {
        let mut fields = vec![String::new(); kind.field_count()];
        if reader == Reader::ImplDeclarationGroups && kind == KeyKind::Name {
            fields[1] = "type".into();
        }
        let key = LookupKey::from_fields(unit, kind, fields).expect("complete key fields");
        reader
            .valid_key_schema(&key)
            .then(|| (kind, reader.footprint(&key)))
    })
    .collect()
}

/// Wrap a non-chase reader's `lookup_sql()` with a `cr_capture_keys` CTE parsed
/// from a JSON array expression, shadowing `temp.cr_capture_keys` for single-SQL
/// callers (`family_diff_sql`, summary equality probes, and differential oracles).
pub(in crate::analyzer::store) fn wrap_lookup_sql_with_json_keys(
    reader: Reader,
    keys_expr: &str,
    surface_expr: Option<&str>,
) -> String {
    assert_ne!(
        reader,
        Reader::ImplDeclarationGroups,
        "chase reader uses its own 3-element key JSON"
    );
    let body = reader.lookup_sql().trim().trim_end_matches(';');
    let body = if reader.surface_parameter() {
        let surface_expr = surface_expr.expect("surface reader requires a surface expression");
        body.replace("?1", surface_expr)
    } else {
        body.to_owned()
    };
    format!(
        "WITH cr_capture_keys AS MATERIALIZED (\
         SELECT CAST(input.key AS INTEGER) AS ordinal,\
         unhex(json_extract(input.value,'$[0]')) AS crate_key,\
         json_extract(input.value,'$[1]') AS kind,\
         json_extract(input.value,'$[2]') AS path,\
         json_extract(input.value,'$[3]') AS namespace,\
         json_extract(input.value,'$[4]') AS name \
         FROM json_each({keys_expr}) input) \
         SELECT * FROM ({body})"
    )
}

impl Reader {
    fn family_diff_sql(self) -> &'static str {
        static SQL: std::sync::LazyLock<BTreeMap<Reader, String>> = std::sync::LazyLock::new(
            || {
                Reader::ALL.iter().map(|&reader| {
            let filter=family_key_kinds(reader,[0;32]).into_iter().map(|(kind,footprint)| {
                let predicate=footprint.map_or_else(||"1".into(),|f| {
                    let families=f.families.iter().map(|name|format!("'{name}'")).collect::<Vec<_>>().join(",");
                    // Each selector seeks its buckets on the (family, module,
                    // name) key; an empty bucket name changes the whole module.
                    // A footprint with a name always has a module.
                    format!("EXISTS(SELECT 1 FROM temp.rust_family_change_buckets changed WHERE changed.family IN ({families}) {} {})",
                        if f.module.is_some() {"AND changed.module=domain.path"} else {""},
                        if f.name.is_some() {"AND changed.name IN ('',domain.name)"} else {""})
                });
                format!("(domain.kind='{}' AND ({predicate}))",kind.as_str())
            }).collect::<Vec<_>>().join(" OR ");
            let transport=if reader==Reader::ImplDeclarationGroups {
                "json_array(hex(?3),path,name)"
            } else {"json_array(hex(?3),kind,path,namespace,name)"};
            let lookup=if reader==Reader::ImplDeclarationGroups {
                let lookup=reader.lookup_sql().trim().trim_end_matches(';').replace("?1","(SELECT keys FROM input)");
                format!("WITH groups(unit,path,name,hit,occurrences) AS ({lookup}) SELECT row_number() OVER(ORDER BY unit,path,name)-1,hit,NULL,json_array(occurrences) FROM groups")
            } else {
                wrap_lookup_sql_with_json_keys(reader,"(SELECT keys FROM input)",Some("?2"))
            };
            let snapshot=|side|format!("WITH cr_foreign AS (SELECT unit crate_key FROM selections WHERE side={side}),cr_foreign_summary AS (SELECT unit crate_key,summary_id FROM selections WHERE side={side}) SELECT * FROM ({lookup})");
            let sql=format!("WITH selections(side,unit,summary_id) AS MATERIALIZED (VALUES (0,?3,?4),(1,?3,?5)),
              domain AS MATERIALIZED (SELECT DISTINCT * FROM ({})),
              input AS MATERIALIZED (SELECT json_group_array(json(value)) keys FROM (SELECT {transport} value FROM domain WHERE {filter} ORDER BY kind,path,namespace,name)),
              old_capture(ordinal,hit,execution,canonical) AS MATERIALIZED ({}),
              new_capture(ordinal,hit,execution,canonical) AS MATERIALIZED ({}),
              old_counted AS (SELECT ordinal,canonical,count(*) FROM old_capture WHERE hit GROUP BY ordinal,canonical),
              new_counted AS (SELECT ordinal,canonical,count(*) FROM new_capture WHERE hit GROUP BY ordinal,canonical),
              changes AS (SELECT * FROM (SELECT * FROM old_counted EXCEPT SELECT * FROM new_counted) UNION ALL SELECT * FROM (SELECT * FROM new_counted EXCEPT SELECT * FROM old_counted))
              SELECT 1 FROM changes LIMIT 1",family_domain(reader),snapshot(0),snapshot(1));
            (reader,sql)
        }).collect()
            },
        );
        &SQL[&self]
    }
}

// The interface digest does not bind the complete inventory obligations.
static SUMMARY_OBLIGATIONS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    let rows = |summary: &str| {
        format!(
            "SELECT 'gap' kind,gap_kind a,subject b,detail c,NULL d,NULL e
             FROM main.rust_resolution_unit_summary_gaps WHERE summary_id={summary}
               AND gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
             UNION ALL
             SELECT 'name',o.module_path,c.namespace,c.name,c.complete,c.explicit_target_occurrences
             FROM main.rust_resolution_unit_summary_binding_owners o
             LEFT JOIN main.rust_summary_inventory_name_coverage c
               ON c.summary_id=o.summary_id AND c.owner_handle=o.owner_handle
             WHERE o.summary_id={summary} AND o.kind='module'
             UNION ALL
             SELECT 'container',module_path,NULL,NULL,NULL,NULL
             FROM main.rust_resolution_unit_summary_container_attributes container
             WHERE container.summary_id={summary}"
        )
    };
    format!(
        "WITH old_rows AS MATERIALIZED ({}), new_rows AS MATERIALIZED ({})
         SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM main.rust_summary_inventory_seals WHERE summary_id=?1)
                       OR NOT EXISTS(SELECT 1 FROM main.rust_summary_inventory_seals WHERE summary_id=?2)
                     THEN 1
                     ELSE EXISTS(SELECT 1 FROM (SELECT * FROM old_rows EXCEPT SELECT * FROM new_rows)
                       UNION ALL SELECT 1 FROM (SELECT * FROM new_rows EXCEPT SELECT * FROM old_rows))
                END",
        rows("?1"),
        rows("?2")
    )
});

fn summary_obligations_differ(
    conn: &Connection,
    old_summary: i64,
    new_summary: i64,
) -> Result<bool> {
    Ok(conn
        .prepare_cached(&SUMMARY_OBLIGATIONS_SQL)?
        .query_row(rusqlite::params![old_summary, new_summary], |row| {
            row.get(0)
        })?)
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    /// VM steps of the family comparison statements this thread ran, for the
    /// warm-path cost tests. The family shortcut calls the comparison on its
    /// own thread, so a per-thread sum never mixes parallel tests.
    pub(in crate::analyzer::store) static FAMILY_DIFF_STEPS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Exact raw-canonical equality implies equality after deterministic inventory
/// normalization for EVERY consumer. Nonempty captures, unknown selections,
/// unavailable old publications and refused diff admission retain full keys.
/// No persisted reader key or digest authorizes this certificate.
/// A cancelled bucket staging certifies nothing; the caller observes the
/// cancellation before its next provider.
pub(in crate::analyzer::store) fn provider_captures_unchanged(
    conn: &Connection,
    snapshot: &crate::analyzer::store::WorkspaceSnapshotId,
    unit: [u8; 32],
    old: SummaryDigest,
    new: i64,
    changes: &SummaryChangeMemo,
    cancellation: &crate::CancellationToken,
) -> Result<bool> {
    use rusqlite::OptionalExtension;
    static SELECTION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
        "WITH selected_topology(crate_key,topology_id) AS MATERIALIZED (
           SELECT unhex(value->>0),value->>1 FROM json_each(?5)
         )
         SELECT candidate.summary_id,current.summary_id,current.summary_digest,
          COALESCE(candidate.interface_digest=current.interface_digest,0)
         FROM main.resolution_unit_summaries candidate CROSS JOIN (
           SELECT candidate.summary_id,candidate.summary_digest,candidate.interface_digest
           FROM ({}) selected
           JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=selected.summary_id
           WHERE {} AND (SELECT count(*) FROM main.resolution_unit_summary_reads recorded
                WHERE recorded.summary_id=candidate.summary_id AND recorded.kind='context_publication')=1
         ) current
         WHERE candidate.summary_digest=?6 AND candidate.unit_key=?7
           AND (SELECT count(*) FROM main.resolution_unit_summary_reads recorded
                WHERE recorded.summary_id=candidate.summary_id AND recorded.kind='context_publication')=1
           AND candidate.derivation_identity=?4 AND candidate.lang='rust'
           AND candidate.unit_kind='rust_crate' AND {}",
        super::selected_publication_rows_sql!("selected_topology"),
        crate::analyzer::store::unit_summaries::summary_intact!(),
        crate::analyzer::store::unit_summaries::summary_intact!())
    });
    let selected = serde_json::json!([[lower_hex_string(&unit), new]]).to_string();
    let _selected_charge = brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
        &changes.owner,
        brokk_bifrost_core::allocation_size::allocation_size(selected.capacity()),
    );
    let selection = conn
        .prepare_cached(&SELECTION)?
        .query_row(
            rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                super::super::derivation_identity(),
                selected,
                old,
                unit.as_slice()
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, SummaryDigest>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((old_summary, new_summary, new_digest, same_interface)) = selection else {
        return Ok(false);
    };
    // Refuse uncertified or changed obligations before acquiring optional diff data.
    if summary_obligations_differ(conn, old_summary, new_summary)? {
        return Ok(false);
    }
    let Some(retained) = changes.acquire(conn, old, new_digest)? else {
        return Ok(false);
    };
    let Some(diff) = Option::as_ref(&retained) else {
        return Ok(false);
    };
    let comparisons = Reader::ALL
        .iter()
        .filter(|&&reader| {
            !(same_interface && reader.interface_coverage() == InterfaceCoverage::Complete)
                && family_key_kinds(reader, unit).iter().any(|(_, footprint)| {
                    footprint
                        .as_ref()
                        .is_none_or(|f| diff.intersects_parts(f.families, None, None))
                })
        })
        .map(|reader| format!("SELECT 1 FROM ({})", reader.family_diff_sql()))
        .collect::<Vec<_>>();
    if !comparisons.is_empty() {
        let sql = format!(
            "SELECT 1 FROM ({}) LIMIT 1",
            comparisons.join(" UNION ALL ")
        );
        // Each staged bucket row holds its three texts; 56 bytes cover its
        // B-tree cell and record header.
        let staged_bytes = diff
            .buckets
            .iter()
            .map(|(family, module, name)| family.len() + module.len() + name.len() + 56)
            .sum::<usize>();
        let _charge = brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
            &changes.owner,
            staged_bytes
                + brokk_bifrost_core::allocation_size::allocation_size(sql.capacity())
                + brokk_bifrost_core::allocation_size::allocation_size(
                    comparisons.capacity() * std::mem::size_of::<String>(),
                )
                + comparisons
                    .iter()
                    .map(|sql| brokk_bifrost_core::allocation_size::allocation_size(sql.capacity()))
                    .sum::<usize>(),
        );
        let clear = || -> Result<()> {
            conn.prepare_cached("DELETE FROM temp.rust_family_change_buckets")?
                .execute([])?;
            Ok(())
        };
        clear()?;
        for chunk in diff.buckets.chunks(64) {
            let rows: Vec<_> = chunk
                .iter()
                .map(|(family, module, name)| (family.as_str(), module.as_str(), name.as_str()))
                .collect();
            if !crate::analyzer::store::row_batch::insert_typed_rows(
                conn,
                "INSERT INTO temp.rust_family_change_buckets(family,module,name) VALUES",
                "(?,?,?)",
                &rows,
                cancellation,
            )? {
                clear()?;
                return Ok(false);
            }
        }
        let mut statement = conn.prepare_cached(&sql)?;
        #[cfg(any(test, feature = "test-support"))]
        statement.reset_status(rusqlite::StatementStatus::VmStep);
        let changed = statement.exists(rusqlite::params![
            rusqlite::types::Null,
            super::shared_capture_surface().as_str(),
            unit.as_slice(),
            old_summary,
            new_summary,
        ]);
        #[cfg(any(test, feature = "test-support"))]
        FAMILY_DIFF_STEPS.with(|steps| {
            steps.set(steps.get() + statement.get_status(rusqlite::StatementStatus::VmStep) as u64)
        });
        drop(statement);
        clear()?;
        if changed? {
            return Ok(false);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    assert_family_certificates_match_consumers(
        conn,
        Reader::ALL,
        unit,
        old,
        old_summary,
        new_summary,
    )?;
    Ok(true)
}

#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::too_many_arguments)]
fn assert_family_certificates_match_consumers(
    conn: &Connection,
    unchanged: &[Reader],
    unit: [u8; 32],
    old: SummaryDigest,
    old_summary: i64,
    new_summary: i64,
) -> Result<()> {
    let records=conn.prepare_cached("/* debug-only */ SELECT f.consumer_unit,r.reader,r.expected_digest,json(r.keys) FROM rust_content_frontiers f JOIN rust_frontier_providers p USING(frontier_id) JOIN rust_frontier_readers r USING(provider_id) WHERE p.provider_unit=?1 AND p.captured_publication_digest=?2")?
        .query_map(rusqlite::params![unit.as_slice(),old.as_slice()],|row|Ok((row.get::<_,[u8;32]>(0)?,row.get::<_,String>(1)?,row.get::<_,[u8;32]>(2)?,row.get::<_,String>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    for (consumer, name, expected, keys) in records {
        let Some(&reader) = unchanged.iter().find(|reader| reader.as_str() == name) else {
            continue;
        };
        let proof =
            crate::analyzer::store::rust_frontier_evidence::decode_keys(unit, reader, &keys)?;
        assert_eq!(
            proof.digest, expected,
            "persisted key root before family oracle"
        );
        let lookup = if reader == Reader::ImplDeclarationGroups {
            reader.lookup_sql().trim().trim_end_matches(';').to_owned()
        } else {
            wrap_lookup_sql_with_json_keys(reader, "?1", Some("?2"))
        };
        let mut digests = Vec::new();
        for summary in [old_summary, new_summary] {
            let sql = format!(
                "/* debug-only */ WITH cr_foreign AS (SELECT x'{}' crate_key),cr_foreign_summary AS (SELECT x'{}' crate_key,{summary} summary_id) SELECT * FROM ({lookup})",
                lower_hex_string(&unit),
                lower_hex_string(&unit)
            );
            let mut statement = topology_statement(conn, &sql)?;
            let (capture, _) = if reader == Reader::ImplDeclarationGroups {
                capture_chase_statement(
                    reader,
                    &proof.keys,
                    &mut statement,
                    &crate::CancellationToken::default(),
                )?
            } else {
                capture_raw_json_statement(reader, &proof.keys, &mut statement)?
            };
            let witness = normalize(
                reader,
                capture,
                reader.uses_consumer_identity().then_some(consumer),
            )?;
            assert_eq!(witness.len(), 1);
            digests.push(witness[0].digest);
        }
        assert_eq!(
            digests[0], expected,
            "old family capture no longer matches {reader:?} for {consumer:?}"
        );
        assert_eq!(
            digests[0], digests[1],
            "family certificate differs from consumer-relative normalization: {reader:?} {consumer:?}"
        );
    }
    Ok(())
}

impl RetainedBytes for LookupKey {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        let capacity = match self {
            Self::ExportPresence {
                module_path, name, ..
            } => allocation_size(module_path.capacity()) + allocation_size(name.capacity()),
            Self::Unit { .. } => 0,
            Self::Module { module_path, .. } => allocation_size(module_path.capacity()),
            Self::BindingSubject {
                subject, namespace, ..
            } => allocation_size(subject.capacity()) + allocation_size(namespace.capacity()),
            Self::Name {
                module_path,
                namespace,
                name,
                ..
            }
            | Self::Rankless {
                module_path,
                namespace,
                name,
                ..
            }
            | Self::DiagnosticMacro {
                module_path,
                namespace,
                name,
                ..
            }
            | Self::ConflictDeclaration {
                module_path,
                namespace,
                name,
                ..
            } => {
                allocation_size(module_path.capacity())
                    + allocation_size(namespace.capacity())
                    + allocation_size(name.capacity())
            }
        };
        std::mem::size_of::<Self>() + capacity
    }
}

impl RetainedBytes for Reader {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// No allocated-ID scalar variant exists. Integer uses are separated by
/// semantic role and validated against each reader's explicit column schema.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) enum CanonicalValue {
    Null,
    Inventory(Vec<(String, CanonicalValue)>),
    Boolean(bool),
    SemanticInteger(i64),
    SiteCoordinate(i64),
    Text(String),
    Bytes(String),
}

#[derive(Clone, Copy)]
enum CanonicalColumn {
    Text,
    StructuredInventory,
    Boolean,
    SemanticInteger,
    SiteCoordinate,
    Bytes,
}

impl CanonicalColumn {
    fn decode(self, value: &Value) -> CanonicalValue {
        if value.is_null() {
            return CanonicalValue::Null;
        }
        match self {
            Self::StructuredInventory => {
                let object = value.as_object().expect("structured macro inventory");
                let mut fields: Vec<_> = object
                    .iter()
                    .map(|(name, value)| {
                        let column = match name.as_str() {
                            "member_blob" => Self::SiteCoordinate,
                            "invocation_occurrence" => Self::SiteCoordinate,
                            "replay_covered" | "decided" => Self::Boolean,
                            "subject_level" | "unit_key" | "module_path" | "kind" | "namespace"
                            | "origin" | "name" | "macro" | "reason" | "boundary" => Self::Text,
                            _ => panic!("unclassified macro inventory column {name:?}"),
                        };
                        (name.clone(), column.decode(value))
                    })
                    .collect();
                fields.sort_by(|a, b| a.0.cmp(&b.0));
                CanonicalValue::Inventory(fields)
            }
            Self::Text => CanonicalValue::Text(value.as_str().expect("text projection").into()),
            Self::Boolean => CanonicalValue::Boolean(match (value.as_bool(), value.as_i64()) {
                (Some(value), _) => value,
                (_, Some(0)) => false,
                (_, Some(1)) => true,
                _ => panic!("boolean projection: {value:?}"),
            }),
            Self::SemanticInteger => CanonicalValue::SemanticInteger(
                value.as_i64().expect("semantic integer projection"),
            ),
            Self::SiteCoordinate => {
                CanonicalValue::SiteCoordinate(value.as_i64().expect("local coordinate projection"))
            }
            Self::Bytes => {
                CanonicalValue::Bytes(value.as_str().expect("hex byte projection").into())
            }
        }
    }
}

impl CanonicalValue {
    fn hash(&self, hash: &mut CanonicalHasher) {
        match self {
            Self::Null => hash.value(b"null"),
            Self::Inventory(fields) => {
                hash.value(b"macro-inventory");
                hash.sequence("fields", fields, |hash, (name, value)| {
                    hash.value(name.as_bytes());
                    value.hash(hash);
                });
            }
            Self::Boolean(value) => {
                hash.value(b"boolean");
                hash.value(&[u8::from(*value)]);
            }
            Self::SemanticInteger(value) => {
                hash.value(b"semantic-integer");
                hash.value(&value.to_be_bytes());
            }
            Self::SiteCoordinate(value) => {
                hash.value(b"site-coordinate");
                hash.value(&value.to_be_bytes());
            }
            Self::Text(value) => {
                hash.value(b"text");
                hash.value(value.as_bytes());
            }
            Self::Bytes(value) => {
                hash.value(b"bytes-hex");
                hash.value(value.as_bytes());
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct CapturedRow {
    pub(in crate::analyzer::store) canonical: Vec<CanonicalValue>,
    /// Execution transport only. Never included in a retained witness digest.
    pub(in crate::analyzer::store) execution: Vec<Value>,
}

#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct KeyCapture {
    pub(in crate::analyzer::store) key: LookupKey,
    /// Empty means the logical key was demanded and found nothing.
    pub(in crate::analyzer::store) rows: Vec<CapturedRow>,
}

#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct Witness {
    pub(in crate::analyzer::store) reader: Reader,
    pub(in crate::analyzer::store) unit_key: [u8; 32],
    pub(in crate::analyzer::store) captures: Vec<KeyCapture>,
    pub(in crate::analyzer::store) digest: [u8; 32],
}

impl Reader {
    pub(in crate::analyzer::store) const fn family_index(self) -> usize {
        macro_rules! index {
            ($variant:ident) => {
                const {
                    let index = Self::$variant as usize;
                    assert!(matches!(Self::ALL[index], Self::$variant));
                    index
                }
            };
        }
        match self {
            Self::CrateName => index!(CrateName),
            Self::Containers => index!(Containers),
            Self::ReexportSteps => index!(ReexportSteps),
            Self::GlobSteps => index!(GlobSteps),
            Self::CanonicalDeclarations => index!(CanonicalDeclarations),
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => index!(DependencyExports),
            Self::MacroUse => index!(MacroUse),
            Self::SurfaceLookup => index!(SurfaceLookup),
            Self::BindingForeign => index!(BindingForeign),
            Self::SurfaceBindings => index!(SurfaceBindings),
            Self::SurfaceGlobs => index!(SurfaceGlobs),
            Self::SurfaceInventories => index!(SurfaceInventories),
            Self::BindingMacro => index!(BindingMacro),
            Self::BindingRoot => index!(BindingRoot),
            Self::Unproven => index!(Unproven),
            Self::SurfaceAliases => index!(SurfaceAliases),
            Self::SurfaceLookupAliases => index!(SurfaceLookupAliases),
            Self::BindingOpen => index!(BindingOpen),
            Self::AuthorityBlockers => index!(AuthorityBlockers),
            Self::ExplicitNames => index!(ExplicitNames),
            Self::AuthorityAlternatives => index!(AuthorityAlternatives),
            Self::ForeignConflict => index!(ForeignConflict),
            Self::Uncertain => index!(Uncertain),
            Self::Ambiguity => index!(Ambiguity),
            Self::Pending => index!(Pending),
            Self::GapNames => index!(GapNames),
            Self::ImplDeclarationGroups => index!(ImplDeclarationGroups),
        }
    }

    /// Audited against the structural interface projection. Keep an unaudited
    /// family independent, including semantically named rows whose duplicate
    /// multiplicity or absent/null distinction is only capture-certified.
    /// An exhaustive match forces every new family to choose a class.
    pub(in crate::analyzer::store) const fn interface_coverage(self) -> InterfaceCoverage {
        match self {
            Self::Ambiguity
            | Self::BindingOpen
            | Self::SurfaceInventories
            | Self::SurfaceBindings => InterfaceCoverage::Complete,
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => InterfaceCoverage::Independent,
            Self::CrateName
            | Self::Containers
            | Self::ReexportSteps
            | Self::GlobSteps
            | Self::CanonicalDeclarations
            | Self::MacroUse
            | Self::SurfaceLookup
            | Self::BindingForeign
            | Self::SurfaceGlobs
            | Self::BindingMacro
            | Self::BindingRoot
            | Self::Unproven
            | Self::SurfaceAliases
            | Self::SurfaceLookupAliases
            | Self::AuthorityBlockers
            | Self::ExplicitNames
            | Self::AuthorityAlternatives
            | Self::ForeignConflict
            | Self::Uncertain
            | Self::Pending
            | Self::GapNames
            | Self::ImplDeclarationGroups => InterfaceCoverage::Independent,
        }
    }

    /// Readers whose lookup reads the dependency's summary rows through
    /// `cr_foreign_summary`, not its topology rows. Their lookup SQL returns a NULL
    /// execution cell for a unit with no published summary.
    pub(in crate::analyzer::store) const fn reads_selected_publication(self) -> bool {
        matches!(
            self,
            Self::BindingForeign
                | Self::BindingRoot
                | Self::BindingOpen
                | Self::ExplicitNames
                | Self::ForeignConflict
                | Self::Uncertain
                | Self::Pending
                | Self::GapNames
                | Self::BindingMacro
                | Self::Unproven
                | Self::AuthorityBlockers
                | Self::AuthorityAlternatives
                | Self::Ambiguity
        )
    }

    pub(in crate::analyzer::store) const fn uses_consumer_identity(self) -> bool {
        matches!(self, Self::Pending | Self::GapNames)
    }

    /// Audited lookup joins select cr_foreign only by the demanded key's
    /// unit. These projections never traverse a target unit's topology.
    /// Keep a new reader conservative until its lookup is audited.
    pub(in crate::analyzer::store) const fn unit_local(self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if matches!(self, Self::DependencyExports) {
            return true;
        }
        matches!(
            self,
            Self::CrateName
                | Self::Containers
                | Self::ReexportSteps
                | Self::GlobSteps
                | Self::CanonicalDeclarations
                | Self::MacroUse
                | Self::SurfaceLookup
                | Self::BindingForeign
                | Self::SurfaceBindings
                | Self::SurfaceGlobs
                | Self::SurfaceInventories
                | Self::BindingMacro
                | Self::BindingRoot
                | Self::Unproven
                | Self::SurfaceAliases
                | Self::SurfaceLookupAliases
                | Self::BindingOpen
                | Self::AuthorityBlockers
                | Self::ExplicitNames
                | Self::AuthorityAlternatives
                | Self::ForeignConflict
                | Self::Uncertain
                | Self::Ambiguity
                | Self::Pending
                | Self::GapNames
                | Self::ImplDeclarationGroups
        )
    }

    pub(in crate::analyzer::store) const ALL: &[Self] = &[
        Self::CrateName,
        Self::Containers,
        Self::ReexportSteps,
        Self::GlobSteps,
        Self::CanonicalDeclarations,
        #[cfg(any(test, feature = "test-support"))]
        Self::DependencyExports,
        Self::MacroUse,
        Self::SurfaceLookup,
        Self::BindingForeign,
        Self::SurfaceBindings,
        Self::SurfaceGlobs,
        Self::SurfaceInventories,
        Self::BindingMacro,
        Self::BindingRoot,
        Self::Unproven,
        Self::SurfaceAliases,
        Self::SurfaceLookupAliases,
        Self::BindingOpen,
        Self::AuthorityBlockers,
        Self::ExplicitNames,
        Self::AuthorityAlternatives,
        Self::ForeignConflict,
        Self::Uncertain,
        Self::Ambiguity,
        Self::Pending,
        Self::GapNames,
        Self::ImplDeclarationGroups,
    ];

    pub(in crate::analyzer::store) const fn as_str(self) -> &'static str {
        match self {
            Self::CrateName => "rust_crate_insert_foreign",
            Self::Containers => "rust_crate_containers_all",
            Self::ReexportSteps => "rust_crate_foreign_reexport_steps",
            Self::GlobSteps => "rust_crate_foreign_glob_steps",
            Self::CanonicalDeclarations => "rust_crate_canonical_dependency_declarations",
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => "rust_crate_dependency_exports",
            Self::MacroUse => "rust_crate_macro_use_imports",
            Self::SurfaceLookup => "rust_crate_public_surface_lookup",
            Self::BindingForeign => "rust_binding_foreign",
            Self::SurfaceBindings => "rust_crate_public_surface_bindings",
            Self::SurfaceGlobs => "rust_crate_public_surface_globs",
            Self::SurfaceInventories => "rust_crate_public_surface_inventories",
            Self::BindingMacro => "rust_binding_foreign_macro",
            Self::BindingRoot => "rust_binding_foreign_root",
            Self::Unproven => "rust_binding_unproven",
            Self::SurfaceAliases => "rust_crate_public_surface_aliases",
            Self::SurfaceLookupAliases => "rust_crate_public_surface_lookup_aliases",
            Self::BindingOpen => "rust_binding_foreign_open",
            Self::AuthorityBlockers => "rust_binding_authority_blockers",
            Self::ExplicitNames => "rust_binding_authority_explicit_names",
            Self::AuthorityAlternatives => "rust_binding_authority_alternatives",
            Self::ForeignConflict => "rust_binding_foreign_conflict",
            Self::Uncertain => "rust_binding_uncertain",
            Self::Ambiguity => "rust_binding_ambiguity",
            Self::Pending => "rust_binding_pending",
            Self::GapNames => "rust_binding_gap_names",
            Self::ImplDeclarationGroups => "rust_crate_impl_declaration_groups",
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) const fn capture_name(self) -> &'static str {
        match self {
            Self::CrateName => "rust_crate_insert_foreign_capture",
            Self::Containers => "rust_crate_containers_all_capture",
            Self::ReexportSteps => "rust_crate_foreign_reexport_steps_capture",
            Self::GlobSteps => "rust_crate_foreign_glob_steps_capture",
            Self::CanonicalDeclarations => "rust_crate_canonical_dependency_declarations_capture",
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => "rust_crate_dependency_exports_capture",
            Self::MacroUse => "rust_crate_macro_use_imports_capture",
            Self::SurfaceLookup => "rust_crate_public_surface_lookup_capture",
            Self::BindingForeign => "rust_binding_foreign_capture",
            Self::SurfaceBindings => "rust_crate_public_surface_bindings_capture",
            Self::SurfaceGlobs => "rust_crate_public_surface_globs_capture",
            Self::SurfaceInventories => "rust_crate_public_surface_inventories_capture",
            Self::BindingMacro => "rust_binding_foreign_macro_capture",
            Self::BindingRoot => "rust_binding_foreign_root_capture",
            Self::Unproven => "rust_binding_unproven_capture",
            Self::SurfaceAliases => "rust_crate_public_surface_aliases_capture",
            Self::SurfaceLookupAliases => "rust_crate_public_surface_lookup_aliases_capture",
            Self::BindingOpen => "rust_binding_foreign_open_capture",
            Self::AuthorityBlockers => "rust_binding_authority_blockers_capture",
            Self::ExplicitNames => "rust_binding_authority_explicit_names_capture",
            Self::AuthorityAlternatives => "rust_binding_authority_alternatives_capture",
            Self::ForeignConflict => "rust_binding_foreign_conflict_capture",
            Self::Uncertain => "rust_binding_uncertain_capture",
            Self::Ambiguity => "rust_binding_ambiguity_capture",
            Self::Pending => "rust_binding_pending_capture",
            Self::GapNames => "rust_binding_gap_names_capture",
            Self::ImplDeclarationGroups => "rust_crate_impl_declaration_groups_capture",
        }
    }

    /// Whether the reader reads the surface of an export row: its SQL takes the surface as
    /// `?2` after the keys. Every reader of the summary exports table does (a derivation-time
    /// guard lists the ones that do not yet), so this follows the summary-row readers.
    pub(in crate::analyzer::store) const fn surface_parameter(self) -> bool {
        match self {
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => true,
            Self::BindingForeign
            | Self::ForeignConflict
            | Self::SurfaceLookup
            | Self::MacroUse
            | Self::CanonicalDeclarations
            | Self::SurfaceBindings
            | Self::ImplDeclarationGroups
            | Self::SurfaceAliases
            | Self::SurfaceLookupAliases
            | Self::ReexportSteps => true,
            _ => false,
        }
    }

    pub(in crate::analyzer::store) fn lookup_sql(self) -> &'static str {
        match self {
            Self::CrateName => include_str!("rust_crate_capture_crate_name.sql"),
            Self::Containers => include_str!("rust_crate_capture_containers.sql"),
            Self::ReexportSteps => include_str!("rust_crate_capture_reexport_steps.sql"),
            Self::GlobSteps => include_str!("rust_crate_capture_glob_steps.sql"),
            Self::CanonicalDeclarations => {
                include_str!("rust_crate_capture_canonical_declarations.sql")
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => include_str!("rust_crate_capture_dependency_exports.sql"),
            Self::MacroUse => include_str!("rust_crate_capture_macro_use.sql"),
            Self::SurfaceLookup => include_str!("rust_crate_capture_surface_lookup.sql"),
            Self::BindingForeign => include_str!("rust_crate_capture_binding_foreign.sql"),
            Self::SurfaceBindings => include_str!("rust_crate_capture_surface_bindings.sql"),
            Self::SurfaceGlobs => include_str!("rust_crate_capture_surface_globs.sql"),
            Self::SurfaceInventories => include_str!("rust_crate_capture_surface_inventories.sql"),
            Self::BindingMacro => include_str!("rust_crate_capture_binding_macro.sql"),
            Self::BindingRoot => include_str!("rust_crate_capture_binding_root.sql"),
            Self::Unproven => {
                static UNPROVEN_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
                    include_str!("rust_crate_capture_rankless.sql").replace(
                        "{rankless}",
                        include_str!("rust_crate_capture_rankless_body.sql"),
                    )
                });
                &UNPROVEN_SQL
            }
            Self::SurfaceAliases => include_str!("rust_crate_capture_surface_aliases.sql"),
            Self::SurfaceLookupAliases => {
                include_str!("rust_crate_capture_surface_lookup_aliases.sql")
            }
            Self::BindingOpen => include_str!("rust_crate_capture_binding_open.sql"),
            Self::AuthorityBlockers => include_str!("rust_crate_capture_authority_blockers.sql"),
            Self::ExplicitNames => include_str!("rust_crate_capture_explicit_names.sql"),
            Self::AuthorityAlternatives => {
                include_str!("rust_crate_capture_authority_alternatives.sql")
            }
            Self::ForeignConflict => include_str!("rust_crate_capture_conflict.sql"),
            Self::Uncertain => include_str!("rust_crate_capture_uncertain.sql"),
            Self::Ambiguity => {
                static AMBIGUITY_SQL: std::sync::LazyLock<String> =
                    std::sync::LazyLock::new(|| {
                        include_str!("rust_crate_capture_ambiguity.sql").replace(
                            "{rankless}",
                            include_str!("rust_crate_capture_rankless_body.sql"),
                        )
                    });
                &AMBIGUITY_SQL
            }
            Self::Pending => include_str!("rust_crate_capture_pending.sql"),
            Self::GapNames => include_str!("rust_crate_capture_gap_names.sql"),
            Self::ImplDeclarationGroups => super::impl_chase::GROUP_ROWS_SQL,
        }
    }
    /// Context-heavy fragments require the writer's shared capture_witnesses CTE.
    pub(in crate::analyzer::store) fn demand_sql(self) -> &'static str {
        match self {
            Self::CrateName => include_str!("rust_crate_capture_crate_name_demand.sql"),
            Self::Containers => include_str!("rust_crate_capture_containers_demand.sql"),
            Self::ReexportSteps => include_str!("rust_crate_capture_reexport_steps_demand.sql"),
            Self::GlobSteps => include_str!("rust_crate_capture_glob_steps_demand.sql"),
            Self::CanonicalDeclarations => {
                include_str!("rust_crate_capture_canonical_declarations_demand.sql")
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => {
                include_str!("rust_crate_capture_dependency_exports_demand.sql")
            }
            Self::MacroUse => include_str!("rust_crate_capture_macro_use_demand.sql"),
            Self::SurfaceLookup => include_str!("rust_crate_capture_surface_lookup_demand.sql"),
            Self::BindingForeign => include_str!("rust_crate_capture_binding_foreign_demand.sql"),
            Self::SurfaceBindings => include_str!("rust_crate_capture_surface_bindings_demand.sql"),
            Self::SurfaceGlobs => include_str!("rust_crate_capture_surface_globs_demand.sql"),
            Self::SurfaceInventories => {
                include_str!("rust_crate_capture_surface_inventories_demand.sql")
            }
            Self::BindingMacro => include_str!("rust_crate_capture_binding_macro_demand.sql"),
            Self::BindingRoot => include_str!("rust_crate_capture_binding_root_demand.sql"),
            Self::Unproven => include_str!("rust_crate_capture_rankless_demand.sql"),
            Self::SurfaceAliases => include_str!("rust_crate_capture_surface_aliases_demand.sql"),
            Self::SurfaceLookupAliases => {
                include_str!("rust_crate_capture_surface_lookup_aliases_demand.sql")
            }
            Self::BindingOpen => include_str!("rust_crate_capture_binding_open_demand.sql"),
            Self::AuthorityBlockers => {
                include_str!("rust_crate_capture_authority_blockers_demand.sql")
            }
            Self::ExplicitNames => include_str!("rust_crate_capture_explicit_names_demand.sql"),
            Self::AuthorityAlternatives => {
                include_str!("rust_crate_capture_authority_alternatives_demand.sql")
            }
            Self::ForeignConflict => include_str!("rust_crate_capture_conflict_demand.sql"),
            Self::Uncertain => include_str!("rust_crate_capture_uncertain_demand.sql"),
            Self::Ambiguity => include_str!("rust_crate_capture_ambiguity_demand.sql"),
            Self::Pending => include_str!("rust_crate_capture_pending_demand.sql"),
            Self::GapNames => include_str!("rust_crate_capture_gap_names_demand.sql"),
            Self::ImplDeclarationGroups => {
                panic!(
                    "staged chase derives exact keys from its reached states; use chase_demand_units"
                )
            }
        }
    }
    fn canonical_columns(self, key: &LookupKey) -> &'static [CanonicalColumn] {
        use CanonicalColumn::*;
        match (self, key) {
            (
                Self::SurfaceAliases | Self::SurfaceLookupAliases,
                LookupKey::ExportPresence { .. },
            ) => &[],
            (Self::ForeignConflict, LookupKey::ConflictDeclaration { .. }) => {
                &[Text, SemanticInteger]
            }
            (Self::Ambiguity, LookupKey::Rankless { .. }) => &[SemanticInteger],
            (Self::CrateName, _) => &[Text],
            (Self::Containers, _) => &[Text],
            (Self::ReexportSteps, _) => &[Text, Text, Bytes, Text, Text, Boolean],
            (Self::GlobSteps, _) => &[Text, Bytes, Text],
            (Self::CanonicalDeclarations, _) => &[
                Text,
                Text,
                Text,
                Text,
                Text,
                Text,
                Bytes,
                Text,
                Text,
                Text,
                Text,
                SemanticInteger,
            ],
            #[cfg(any(test, feature = "test-support"))]
            (Self::DependencyExports, _) => &[
                Text,
                Text,
                Text,
                Text,
                Text,
                Text,
                Bytes,
                Text,
                Text,
                Text,
                Text,
                SemanticInteger,
            ],
            (Self::MacroUse, _) => &[Text, Bytes, Text, Text],
            (Self::SurfaceLookup, _) => &[Text],
            (Self::BindingForeign, _) => &[
                Text,
                Text,
                Bytes,
                Text,
                Text,
                Text,
                Text,
                Text,
                Text,
                SemanticInteger,
            ],
            (Self::SurfaceBindings, _) => &[Text, Text, Text, Boolean],
            (Self::SurfaceGlobs, _) => &[Bytes, Text],
            (Self::SurfaceInventories, _) => &[],
            (Self::BindingMacro, _) => &[Text, Text, Text, Text, SemanticInteger],
            (Self::BindingRoot, _) => &[Text, Bytes, Text, Text, Text],
            (Self::Unproven, _) => &[SemanticInteger],
            (Self::SurfaceAliases, _) => &[Text, Text, Text],
            (Self::SurfaceLookupAliases, _) => &[Text, Text, Text],
            (Self::BindingOpen, _) => &[Text, Text],
            (Self::AuthorityBlockers, _) => &[
                Text,
                Text,
                Text,
                Text,
                Bytes,
                Text,
                Text,
                Text,
                Text,
                Text,
                SemanticInteger,
            ],
            (Self::ExplicitNames, _) => &[],
            (Self::AuthorityAlternatives, _) => &[Text, Text, Text, SemanticInteger],
            (Self::ForeignConflict, _) => &[Text, Bytes, Text, Text, Text, Text, Text],
            (Self::Uncertain, _) => &[Bytes, Text, Text],
            (Self::Ambiguity, _) => &[],
            (Self::Pending, _) => &[StructuredInventory],
            (Self::GapNames, _) => &[Text, Text, StructuredInventory],
            (Self::ImplDeclarationGroups, _) => &[SemanticInteger],
        }
    }
    fn execution_columns(self) -> &'static [(&'static str, ExecutionKind)] {
        use ExecutionKind::*;
        match self {
            Self::CrateName => &[("summary_id", Integer), ("crate_name", Text)],
            Self::Containers => &[("summary_id", Integer), ("container_path", Text)],
            Self::ReexportSteps => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("bound_name", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
                ("type_route", Integer),
            ],
            Self::GlobSteps => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("visibility", Text),
            ],
            Self::CanonicalDeclarations => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("origin", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
                ("target_unit_key", Bytes),
                ("target_module_path", Text),
                ("target_kind", Text),
                ("target_name", Text),
                ("target_origin", Text),
                ("occurrences", Integer),
            ],
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("origin", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
                ("target_unit_key", Bytes),
                ("target_module_path", Text),
                ("target_kind", Text),
                ("target_name", Text),
                ("target_origin", Text),
                ("occurrences", Integer),
            ],
            Self::MacroUse => &[
                ("summary_id", Integer),
                ("name", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
            ],
            Self::SurfaceLookup => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("origin", Text),
            ],
            Self::BindingForeign => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("origin", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
                ("declaration_blob_id", Integer),
                ("declaration_site", Integer),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
                ("declaration_kind", Text),
                ("occurrences", Integer),
            ],
            Self::SurfaceBindings => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("origin", Text),
                ("is_container", Integer),
            ],
            Self::SurfaceGlobs => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("visibility", Text),
            ],
            Self::SurfaceInventories => &[("present", Integer)],
            Self::BindingMacro => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
                ("occurrences", Integer),
            ],
            Self::BindingRoot => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("bound_name", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
            ],
            Self::Unproven => &[("declaration_count", Integer)],
            Self::SurfaceAliases => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("bound_name", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
            ],
            Self::SurfaceLookupAliases => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("bound_name", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
            ],
            Self::BindingOpen => &[("subject_level", Text), ("namespace", Text)],
            Self::AuthorityBlockers => &[
                ("summary_id", Integer),
                ("topology_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("reason", Text),
                ("boundary", Text),
                ("evidence_crate_key", Bytes),
                ("evidence_module_path", Text),
                ("evidence_rel_path", Text),
                ("evidence_kind", Text),
                ("evidence_key", Integer),
                ("evidence_reason", Text),
                ("evidence_name", Text),
                ("evidence_namespace", Text),
                ("evidence_occurrences", Integer),
            ],
            Self::ExplicitNames => &[("present", Integer)],
            Self::AuthorityAlternatives => &[
                ("summary_id", Integer),
                ("module_path", Text),
                ("namespace", Text),
                ("name", Text),
                ("blob_id", Integer),
                ("declaration_id", Integer),
                ("exact_fqn", Text),
                ("occurrences", Integer),
            ],
            Self::ForeignConflict => &[
                ("summary_id", Integer),
                ("subject", Text),
                ("namespace", Text),
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
                ("origin", Text),
                ("visibility", Text),
                ("restricted_module_path", Text),
            ],
            Self::Uncertain => &[
                ("target_crate_key", Bytes),
                ("target_module_path", Text),
                ("target_name", Text),
            ],
            Self::Ambiguity => &[("present", Integer)],
            Self::Pending => &[("inventory", Text)],
            Self::GapNames => &[("reason", Text), ("boundary", Text), ("inventory", Text)],
            Self::ImplDeclarationGroups => &[("occurrences", Integer)],
        }
    }
    fn execution_columns_for(self, key: &LookupKey) -> &'static [(&'static str, ExecutionKind)] {
        use ExecutionKind::*;
        match (self, key) {
            (Self::ForeignConflict, LookupKey::ConflictDeclaration { .. }) => &[
                ("declaration_blob_id", Integer),
                ("declaration_site", Integer),
            ],
            (
                Self::SurfaceAliases | Self::SurfaceLookupAliases,
                LookupKey::ExportPresence { .. },
            ) => &[("present", Integer)],
            (Self::Ambiguity, LookupKey::Rankless { .. }) => &[("declaration_count", Integer)],
            _ => self.execution_columns(),
        }
    }

    /// Include this non-materialized CTE in the relational writer; its rows are
    /// staged into `temp.cr_captured_foreign` before the writer executes.
    /// Miss rows (`_hit=0`) remain in `ForeignCaptureMemo` proofs/witnesses and
    /// are never inserted into the writer TEMP table.
    pub(in crate::analyzer::store) fn captured_rows_cte(self) -> String {
        let mut columns = vec![
            "crate_key".to_string(),
            "lookup_kind".into(),
            "lookup_path".into(),
            "lookup_namespace".into(),
            "lookup_name".into(),
        ];
        for (name, _, _, _, slot) in self.temp_primary_slots() {
            columns.push(format!("{slot} AS {name}"));
        }
        format!(
            "captured_foreign AS (SELECT {} FROM cr_captured_foreign WHERE reader={})",
            columns.join(","),
            self.family_index()
        )
    }

    /// Include this non-materialized CTE for secondary captured rows staged
    /// into `temp.cr_captured_secondary` before the writer executes. Pure
    /// column aliases flatten even on the RHS of a `LEFT JOIN`.
    pub(in crate::analyzer::store) fn captured_secondary_cte(self) -> String {
        let mut columns = vec![
            "crate_key".to_string(),
            "lookup_kind".into(),
            "lookup_path".into(),
            "lookup_namespace".into(),
            "lookup_name".into(),
        ];
        for (name, _, _, _, slot) in self.temp_secondary_slots() {
            columns.push(format!("{slot} AS {name}"));
        }
        format!(
            "captured_secondary AS (SELECT {} FROM cr_captured_secondary)",
            columns.join(",")
        )
    }

    /// Legacy JSON-CTE form kept for the cfg(test) differential oracle and
    /// summary-equality probes.
    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) fn captured_rows_json_cte(self) -> String {
        let text = |path: &str| format!("CAST(json_extract(value,'{path}') AS TEXT)");
        let mut columns = vec![
            "unhex(json_extract(value,'$[0][0]')) AS crate_key".to_string(),
            format!("{} AS lookup_kind", text("$[0][1]")),
            format!("{} AS lookup_path", text("$[0][2]")),
            format!("{} AS lookup_namespace", text("$[0][3]")),
            format!("{} AS lookup_name", text("$[0][4]")),
        ];
        for (name, kind, index, condition) in self.execution_positions() {
            let condition = condition.map(KeyCondition::sql);
            columns.push(format!(
                "{} AS {name}",
                kind.project(&format!("$[2][{index}]"), condition.as_deref())
            ));
        }
        format!(
            "captured_foreign AS MATERIALIZED (SELECT {} FROM jsonb_each(jsonb(:foreign_rows)) WHERE {}=1)",
            columns.join(","),
            ExecutionKind::Integer.project("$[1]", None)
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) fn captured_secondary_json_cte(self) -> String {
        self.captured_rows_json_cte()
            .replace("captured_foreign", "captured_secondary")
            .replace(":foreign_rows", ":secondary_rows")
    }

    fn temp_primary_slots(
        self,
    ) -> Vec<(
        &'static str,
        ExecutionKind,
        usize,
        Option<KeyCondition>,
        &'static str,
    )> {
        const TEXT_SLOTS: [&str; 11] = [
            "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10",
        ];
        const INT_SLOTS: [&str; 4] = ["i0", "i1", "i2", "i3"];
        const BLOB_SLOTS: [&str; 1] = ["b0"];
        let (mut text_n, mut int_n, mut blob_n) = (0usize, 0usize, 0usize);
        self.execution_positions()
            .into_iter()
            .map(|(name, kind, index, condition)| {
                let slot = match kind {
                    ExecutionKind::Text => {
                        let slot = TEXT_SLOTS[text_n];
                        text_n += 1;
                        slot
                    }
                    ExecutionKind::Integer => {
                        let slot = INT_SLOTS[int_n];
                        int_n += 1;
                        slot
                    }
                    ExecutionKind::Bytes => {
                        let slot = BLOB_SLOTS[blob_n];
                        blob_n += 1;
                        slot
                    }
                };
                (name, kind, index, condition, slot)
            })
            .collect()
    }

    fn temp_secondary_slots(
        self,
    ) -> Vec<(
        &'static str,
        ExecutionKind,
        usize,
        Option<KeyCondition>,
        &'static str,
    )> {
        let integer = ExecutionKind::Integer;
        match self {
            Self::SurfaceAliases | Self::SurfaceLookupAliases => vec![(
                "present",
                integer,
                0,
                Some(KeyCondition::Eq("export_presence")),
                "i0",
            )],
            Self::ForeignConflict => vec![
                (
                    "declaration_blob_id",
                    integer,
                    0,
                    Some(KeyCondition::Eq("conflict_declaration")),
                    "i0",
                ),
                (
                    "declaration_site",
                    integer,
                    1,
                    Some(KeyCondition::Eq("conflict_declaration")),
                    "i1",
                ),
            ],
            Self::Ambiguity => vec![(
                "present",
                integer,
                0,
                Some(KeyCondition::Eq("diagnostic_macro")),
                "i0",
            )],
            _ => Vec::new(),
        }
    }

    /// Stage this reader's captured hit rows into `temp.cr_captured_foreign`.
    /// Callers must run `check_execution_types` first and clear any previous
    /// rows for `self` before calling this. Returns what was staged.
    pub(in crate::analyzer::store) fn populate_temp_primary(
        self,
        conn: &Connection,
        witnesses: &[Witness],
        owner: &RetentionBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<StagedPartition> {
        let _timing = crate::profiling::scope("rust_crates.capture_temp_populate");
        static PREFIXES: std::sync::LazyLock<Vec<(String, String, usize)>> =
            std::sync::LazyLock::new(|| {
                Reader::ALL
                    .iter()
                    .map(|&reader| {
                        let slots = reader.temp_primary_slots();
                        let mut cols = vec![
                            "reader",
                            "crate_key",
                            "lookup_kind",
                            "lookup_path",
                            "lookup_namespace",
                            "lookup_name",
                        ];
                        cols.extend(slots.iter().map(|(_, _, _, _, slot)| *slot));
                        let arity = cols.len();
                        let prefix = format!(
                            "INSERT INTO temp.cr_captured_foreign({}) VALUES",
                            cols.join(",")
                        );
                        let row_sql = format!("({})", vec!["?"; arity].join(","));
                        (prefix, row_sql, arity)
                    })
                    .collect()
            });
        let (prefix, row_sql, arity) = &PREFIXES[self.family_index()];
        let slots = self.temp_primary_slots();
        let reader = self.family_index() as i64;
        match populate_temp_rows(
            conn,
            prefix,
            row_sql,
            *arity,
            Some(reader),
            &slots,
            // cr_captured_foreign_exec indexes (reader, crate_key, t0, t1, t2).
            &["t0", "t1", "t2"],
            witnesses,
            owner,
            cancellation,
        )? {
            Staging::Complete(staged) => Ok(staged),
            Staging::Cancelled(partial) => {
                conn.prepare_cached("DELETE FROM temp.cr_captured_foreign WHERE reader=?1")?
                    .execute([reader])?;
                drop(partial);
                Err(StoreError::cancelled("foreign capture staging cancelled"))
            }
        }
    }

    /// Stage secondary captured hit rows into `temp.cr_captured_secondary`.
    /// Callers must run `check_execution_types` first and clear any previous
    /// secondary rows before calling this. Returns what was staged.
    pub(in crate::analyzer::store) fn populate_temp_secondary(
        self,
        conn: &Connection,
        witnesses: &[Witness],
        owner: &RetentionBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<StagedPartition> {
        let _timing = crate::profiling::scope("rust_crates.capture_temp_populate");
        let slots = self.temp_secondary_slots();
        let mut cols = vec![
            "crate_key",
            "lookup_kind",
            "lookup_path",
            "lookup_namespace",
            "lookup_name",
        ];
        cols.extend(slots.iter().map(|(_, _, _, _, slot)| *slot));
        let arity = cols.len();
        let prefix = format!(
            "INSERT INTO temp.cr_captured_secondary({}) VALUES",
            cols.join(",")
        );
        let row_sql = format!("({})", vec!["?"; arity].join(","));
        match populate_temp_rows(
            conn,
            &prefix,
            &row_sql,
            arity,
            None,
            &slots,
            // cr_captured_secondary has only its lookup index.
            &[],
            witnesses,
            owner,
            cancellation,
        )? {
            Staging::Complete(staged) => Ok(staged),
            Staging::Cancelled(partial) => {
                conn.prepare_cached("DELETE FROM temp.cr_captured_secondary")?
                    .execute([])?;
                drop(partial);
                Err(StoreError::cancelled("foreign capture staging cancelled"))
            }
        }
    }

    /// Every execution position the CTE projects, as (column, kind, index in
    /// the execution array, condition on the lookup key). The secondary key
    /// shapes read the same positions under the opposite condition as the
    /// primary columns.
    fn execution_positions(
        self,
    ) -> Vec<(&'static str, ExecutionKind, usize, Option<KeyCondition>)> {
        let primary_condition = match self {
            Self::SurfaceAliases | Self::SurfaceLookupAliases => {
                Some(KeyCondition::Ne("export_presence"))
            }
            Self::ForeignConflict => Some(KeyCondition::Eq("subject")),
            Self::AuthorityAlternatives => Some(KeyCondition::Eq("name")),
            Self::Ambiguity => Some(KeyCondition::Ne("rankless")),
            _ => None,
        };
        let mut positions: Vec<_> = self
            .execution_columns()
            .iter()
            .enumerate()
            .map(|(index, (name, kind))| (*name, *kind, index, primary_condition))
            .collect();
        let export_presence = Some(KeyCondition::Eq("export_presence"));
        let conflict_declaration = Some(KeyCondition::Eq("conflict_declaration"));
        let rankless = Some(KeyCondition::Eq("rankless"));
        let integer = ExecutionKind::Integer;
        match self {
            Self::SurfaceAliases | Self::SurfaceLookupAliases => {
                positions.push(("present", integer, 0, export_presence));
            }
            Self::ForeignConflict => {
                positions.push(("declaration_blob_id", integer, 0, conflict_declaration));
                positions.push(("declaration_site", integer, 1, conflict_declaration));
            }
            Self::Ambiguity => {
                positions.push(("declaration_count", integer, 0, rankless));
            }
            _ => {}
        }
        positions
    }

    /// The Integer positions whose JSON type is checked.
    fn guarded_integer_positions(self) -> Vec<(usize, Option<KeyCondition>)> {
        self.execution_positions()
            .into_iter()
            .filter(|(_, kind, _, _)| matches!(kind, ExecutionKind::Integer))
            .map(|(_, _, index, condition)| (index, condition))
            .collect()
    }

    /// Reject captured rows that carry a guarded column of the wrong JSON
    /// type. The guarded projection turns such a value into NULL, which a
    /// writer could read as an absent row, so the payload must fail instead.
    /// Checked in Rust over the witnesses `execution_json` encodes, so no SQL
    /// statement is spent on it. A missing or null value is not a mismatch,
    /// matching the SQL `json_type(...) NOT IN (...)` predicate this replaced.
    /// The hit flag `execution_json` writes is a bool by construction.
    pub(in crate::analyzer::store) fn check_execution_types(
        self,
        witnesses: &[Witness],
    ) -> Result<()> {
        let positions = self.guarded_integer_positions();
        if positions.is_empty() {
            return Ok(());
        }
        for capture in witnesses.iter().flat_map(|witness| &witness.captures) {
            if capture.rows.is_empty() {
                continue;
            }
            // The typed kind is what `transport()` writes at `$[0][1]`; the
            // JSON transport is built only to report a corrupt row.
            let kind = Some(capture.key.parts().0);
            debug_assert_eq!(capture.key.transport().get(1).and_then(Value::as_str), kind);
            for row in &capture.rows {
                if execution_mismatch(&positions, kind, &row.execution) {
                    return Err(self.wrong_typed(&json!([
                        capture.key.transport(),
                        true,
                        row.execution
                    ])));
                }
            }
        }
        Ok(())
    }

    fn wrong_typed(self, row: &Value) -> StoreError {
        StoreError::corrupt(format!(
            "{} captured row has a wrong-typed guarded column: {row}",
            self.as_str()
        ))
    }

    /// The same check over already-encoded `[key, hit, execution]` rows,
    /// including the hit flag, for tests that craft payloads.
    #[cfg(test)]
    pub(in crate::analyzer::store) fn validate_rows(self, rows: &[Value]) -> Result<()> {
        let positions = self.guarded_integer_positions();
        for row in rows {
            let flag_ok = matches!(row.get(1), Some(Value::Bool(_)))
                || matches!(row.get(1), Some(Value::Number(n)) if !n.is_f64());
            // A present non-text kind equals no condition text.
            let kind = match row.get(0).and_then(|key| key.get(1)) {
                None | Some(Value::Null) => None,
                Some(kind) => Some(kind.as_str().unwrap_or("\u{0}non-text")),
            };
            let wrong = !flag_ok
                || row
                    .get(2)
                    .and_then(Value::as_array)
                    .is_some_and(|execution| execution_mismatch(&positions, kind, execution));
            if wrong {
                return Err(self.wrong_typed(row));
            }
        }
        Ok(())
    }
}

/// True when a guarded position, whose condition holds for the lookup key
/// kind `kind` (`None` when missing or null), carries a present value of a
/// JSON type other than integer, bool or null.
fn execution_mismatch(
    positions: &[(usize, Option<KeyCondition>)],
    kind: Option<&str>,
    execution: &[Value],
) -> bool {
    positions.iter().any(|(index, condition)| {
        condition.is_none_or(|condition| condition.holds(kind))
            && execution
                .get(*index)
                .is_some_and(|value| !json_integer_like(value))
    })
}

/// `json_type(...) IN ('integer','true','false','null')`.
fn json_integer_like(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) => true,
        // SQLite types every integer literal 'integer', even past i64.
        Value::Number(number) => !number.is_f64(),
        _ => false,
    }
}

/// A condition on the lookup key's kind (`$[0][1]`) that gates an execution
/// position. `json_extract` yields NULL for a missing or JSON-null kind, which
/// makes both comparisons false.
#[derive(Clone, Copy)]
enum KeyCondition {
    Eq(&'static str),
    Ne(&'static str),
}

impl KeyCondition {
    #[cfg(any(test, feature = "test-support"))]
    fn sql(self) -> String {
        let (op, kind) = match self {
            Self::Eq(kind) => ("=", kind),
            Self::Ne(kind) => ("<>", kind),
        };
        format!("json_extract(value,'$[0][1]'){op}'{kind}'")
    }

    /// `kind` is the lookup key kind (`$[0][1]`); `None` is missing or null.
    fn holds(self, kind: Option<&str>) -> bool {
        let Some(text) = kind else { return false };
        match self {
            Self::Eq(want) => want == text,
            Self::Ne(want) => want != text,
        }
    }
}

/// Storage class of a captured execution column. Each column lands in a typed
/// column of `temp.cr_captured_foreign` or `temp.cr_captured_secondary` so
/// joins against typed relational columns use matching affinity and explicit
/// indexes.
#[derive(Clone, Copy)]
enum ExecutionKind {
    Text,
    Integer,
    Bytes,
}

#[cfg(any(test, feature = "test-support"))]
fn integer_projection(expression: &str, path: &str) -> String {
    format!(
        "CAST(CASE WHEN json_type(value,'{path}') IN ('integer','true','false') THEN {expression} END AS INTEGER)"
    )
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_unhex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

impl ExecutionKind {
    /// The projection of one execution position, NULL unless `condition` holds.
    #[cfg(any(test, feature = "test-support"))]
    fn project(self, path: &str, condition: Option<&str>) -> String {
        let value = format!("json_extract(value,'{path}')");
        let gated = |expression: String| match condition {
            Some(condition) => format!("CASE WHEN {condition} THEN {expression} END"),
            None => expression,
        };
        match self {
            Self::Text => format!("CAST({} AS TEXT)", gated(value)),
            Self::Integer => match condition {
                Some(condition) => format!(
                    "CAST(CASE WHEN {condition} AND json_type(value,'{path}') IN ('integer','true','false') THEN {value} END AS INTEGER)"
                ),
                None => integer_projection(&value, path),
            },
            Self::Bytes => format!("unhex({})", gated(value)),
        }
    }

    /// Encode one execution cell with the exact NULL and type semantics of
    /// [`Self::project`]. Callers run `Reader::check_execution_types` first.
    fn to_sql_value(self, value: Option<&Value>) -> rusqlite::types::Value {
        use rusqlite::types::Value as SqlValue;
        let Some(value) = value else {
            return SqlValue::Null;
        };
        if value.is_null() {
            return SqlValue::Null;
        }
        match self {
            Self::Text => match value {
                Value::String(s) => SqlValue::Text(s.clone()),
                Value::Bool(b) => SqlValue::Text(if *b { "1" } else { "0" }.into()),
                Value::Number(n) => SqlValue::Text(n.to_string()),
                other => SqlValue::Text(other.to_string()),
            },
            Self::Integer => match value {
                Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
                Value::Number(n) if !n.is_f64() => {
                    if let Some(i) = n.as_i64() {
                        SqlValue::Integer(i)
                    } else {
                        SqlValue::Integer(i64::MAX)
                    }
                }
                _ => SqlValue::Null,
            },
            Self::Bytes => match value {
                Value::String(hex) => match decode_unhex(hex) {
                    Some(bytes) => SqlValue::Blob(bytes),
                    None => SqlValue::Null,
                },
                _ => SqlValue::Null,
            },
        }
    }
}

/// One staged TEMP partition: its rows, the memory they occupy, and the
/// required charges for that memory, taken chunk by chunk before each insert
/// and held for as long as the partition is staged.
pub(in crate::analyzer::store) struct StagedPartition {
    pub(in crate::analyzer::store) rows: usize,
    pub(in crate::analyzer::store) bytes: usize,
    _charges: Vec<AllocationCharge>,
}
impl std::fmt::Debug for StagedPartition {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StagedPartition")
            .field("rows", &self.rows)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// Bytes a TEMP B-tree spends per row beyond its values (cell header,
/// record header and rowid), and per index entry beyond its key.
const STAGED_ROW_OVERHEAD: usize = 32;
const STAGED_INDEX_ENTRY_OVERHEAD: usize = 24;

/// How one staging ended. A cancelled staging keeps the charges of the rows
/// it inserted, so its caller deletes those rows before the charges end.
enum Staging {
    Complete(StagedPartition),
    Cancelled(StagedPartition),
}

/// Stage the hit rows of `witnesses`, charging each chunk to `owner` before
/// its insert. A row's memory is its bound values, the lookup index's copy of
/// the key columns, the execution index's copy of the reader, the crate key
/// and `exec_index_columns` (a partial index on the first of them being
/// non-null; empty when the table has no execution index), and the per-row
/// and per-entry overheads. Returns `Staging::Cancelled`, having staged a prefix of
/// the rows, when `cancellation` fires. The caller removes the prefix, then
/// drops its charges.
#[allow(clippy::too_many_arguments)]
fn populate_temp_rows(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    arity: usize,
    reader_id: Option<i64>,
    slots: &[(
        &'static str,
        ExecutionKind,
        usize,
        Option<KeyCondition>,
        &'static str,
    )],
    exec_index_columns: &[&str],
    witnesses: &[Witness],
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<Staging> {
    use rusqlite::ToSql;
    use rusqlite::types::Value as SqlValue;
    const CHUNK_ROWS: usize = 64;
    let value_bytes = |value: &SqlValue| match value {
        SqlValue::Null => 1,
        SqlValue::Integer(_) | SqlValue::Real(_) => 8,
        SqlValue::Text(text) => text.len(),
        SqlValue::Blob(blob) => blob.len(),
    };
    // Positions of the execution index's columns within one row's values; a
    // column this reader does not bind is NULL in every row.
    let leading = usize::from(reader_id.is_some()) + 5;
    let exec_positions: Vec<Option<usize>> = exec_index_columns
        .iter()
        .map(|column| {
            slots
                .iter()
                .position(|slot| slot.4 == *column)
                .map(|slot| leading + slot)
        })
        .collect();
    let mut chunk_values: Vec<SqlValue> = Vec::with_capacity(CHUNK_ROWS * arity);
    let mut chunk_bytes = 0usize;
    let mut partition = StagedPartition {
        rows: 0,
        bytes: 0,
        _charges: Vec::new(),
    };
    // Charges and stages one chunk; false when cancelled before its statement.
    let flush = |values: &mut Vec<SqlValue>,
                 bytes: &mut usize,
                 partition: &mut StagedPartition|
     -> Result<bool> {
        if values.is_empty() {
            return Ok(true);
        }
        partition
            ._charges
            .push(AllocationCharge::acquire_required(owner, *bytes));
        partition.bytes += *bytes;
        *bytes = 0;
        let refs: Vec<&dyn ToSql> = values.iter().map(|v| v as &dyn ToSql).collect();
        let completed = crate::analyzer::store::row_batch::insert_rows(
            conn,
            insert_prefix,
            row_sql,
            arity,
            &refs,
            cancellation,
        )?;
        values.clear();
        Ok(completed)
    };
    for witness in witnesses {
        for capture in &witness.captures {
            if capture.rows.is_empty() {
                continue;
            }
            let unit_key = capture.key.unit_key();
            let (kind, path, namespace, name) = capture.key.parts();
            let key_bytes = reader_id.map_or(0, |_| 8)
                + unit_key.len()
                + kind.len()
                + path.len()
                + namespace.len()
                + name.len();
            for row in &capture.rows {
                let row_start = chunk_values.len();
                if let Some(reader_id) = reader_id {
                    chunk_values.push(SqlValue::Integer(reader_id));
                }
                chunk_values.push(SqlValue::Blob(unit_key.to_vec()));
                chunk_values.push(SqlValue::Text(kind.to_owned()));
                chunk_values.push(SqlValue::Text(path.to_owned()));
                chunk_values.push(SqlValue::Text(namespace.to_owned()));
                chunk_values.push(SqlValue::Text(name.to_owned()));
                for &(_, exec_kind, index, condition, _) in slots {
                    if condition.is_none_or(|cond| cond.holds(Some(kind))) {
                        chunk_values.push(exec_kind.to_sql_value(row.execution.get(index)));
                    } else {
                        chunk_values.push(SqlValue::Null);
                    }
                }
                let row_values = &chunk_values[row_start..];
                let exec_entry = exec_positions
                    .first()
                    .copied()
                    .flatten()
                    .is_some_and(|first| !matches!(row_values[first], SqlValue::Null));
                let exec_bytes = if exec_entry {
                    8 + unit_key.len()
                        + exec_positions
                            .iter()
                            .flatten()
                            .map(|&position| value_bytes(&row_values[position]))
                            .sum::<usize>()
                } else {
                    0
                };
                let entries = 1 + usize::from(exec_entry);
                chunk_bytes += row_values.iter().map(value_bytes).sum::<usize>()
                    + key_bytes
                    + exec_bytes
                    + STAGED_ROW_OVERHEAD
                    + entries * STAGED_INDEX_ENTRY_OVERHEAD;
                partition.rows += 1;
                if chunk_values.len() == CHUNK_ROWS * arity
                    && !flush(&mut chunk_values, &mut chunk_bytes, &mut partition)?
                {
                    return Ok(Staging::Cancelled(partition));
                }
            }
        }
    }
    let completed = flush(&mut chunk_values, &mut chunk_bytes, &mut partition)?;
    // Cancellation during the last insert has no next statement to observe it,
    // so check once more; the callers then clear the partial partition.
    Ok(if completed && !cancellation.is_cancelled() {
        Staging::Complete(partition)
    } else {
        Staging::Cancelled(partition)
    })
}

pub(in crate::analyzer::store) fn demand_keys(
    conn: &Connection,
    reader: Reader,
) -> Result<BTreeSet<LookupKey>> {
    demand_keys_sql(conn, reader.demand_sql(), [])
}

// Complete-set equality checks must not inflate product SQL row counters.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn demand_keys_oracle(conn: &Connection, reader: Reader) -> Result<BTreeSet<LookupKey>> {
    demand_keys_sql(
        conn,
        &format!("/* debug-only */{}", reader.demand_sql()),
        [],
    )
}

pub(in crate::analyzer::store) fn demand_keys_sql(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<BTreeSet<LookupKey>> {
    let mut statement = topology_statement(conn, sql)?;
    let mut rows = statement.query(params)?;
    let mut keys = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let unit_key = crate_key_from_row(row.get(0)?)?;
        let kind: String = row.get(1)?;
        let key = match kind.as_str() {
            "unit" => LookupKey::Unit { unit_key },
            "export_presence" => LookupKey::ExportPresence {
                unit_key,
                module_path: row.get(2)?,
                name: row.get(4)?,
            },
            "module" => LookupKey::Module {
                unit_key,
                module_path: row.get(2)?,
            },
            "name" => LookupKey::Name {
                unit_key,
                module_path: row.get(2)?,
                namespace: row.get(3)?,
                name: row.get(4)?,
            },
            "subject" => LookupKey::BindingSubject {
                unit_key,
                subject: row.get(2)?,
                namespace: row.get(3)?,
            },
            "rankless" => LookupKey::Rankless {
                unit_key,
                module_path: row.get(2)?,
                namespace: row.get(3)?,
                name: row.get(4)?,
            },
            "diagnostic_macro" => LookupKey::DiagnosticMacro {
                unit_key,
                module_path: row.get(2)?,
                namespace: row.get(3)?,
                name: row.get(4)?,
            },
            "conflict_declaration" => LookupKey::ConflictDeclaration {
                unit_key,
                module_path: row.get(2)?,
                namespace: row.get(3)?,
                name: row.get(4)?,
            },
            _ => panic!("unknown capture key schema {kind:?}"),
        };
        keys.insert(key);
    }
    Ok(keys)
}

pub(in crate::analyzer::store) fn capture(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<Vec<Witness>> {
    Ok(capture_counted(conn, reader, keys, owner, cancellation)?.0)
}

pub(in crate::analyzer::store) fn capture_counted(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<(Vec<Witness>, usize)> {
    let (raw, rows) = capture_raw(conn, reader, keys, owner, cancellation)?;
    let consumer = if reader.uses_consumer_identity() && !keys.is_empty() {
        Some(
            conn.prepare_cached("SELECT crate_key FROM cr_identity")?
                .query_row([], |row| row.get::<_, Vec<u8>>(0))?
                .try_into()
                .expect("consumer crate key"),
        )
    } else {
        None
    };
    Ok((normalize(reader, raw, consumer)?, rows))
}

/// Stage deduplicated capture lookup keys into `temp.cr_capture_keys` with typed
/// columns so every capture lookup query avoids `json_each` + `unhex` materialization.
/// The staged rows are charged on `owner` before they are inserted; the caller
/// holds the returned charge until it deletes them.
pub(in crate::analyzer::store) fn populate_capture_keys(
    conn: &Connection,
    captures: &[KeyCapture],
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<brokk_bifrost_core::retention_budget::AllocationCharge> {
    let _timing = crate::profiling::scope("rust_crates.capture_keys_populate");
    conn.prepare_cached("DELETE FROM temp.cr_capture_keys")?
        .execute([])?;
    // Each row holds the ordinal, the 32-byte unit key and the four key
    // texts; its kind index entry repeats the kind and the ordinal. 56 bytes
    // cover the B-tree cell and record header of the row and of the entry.
    let staged_bytes = captures
        .iter()
        .map(|capture| {
            let (kind, path, namespace, name) = capture.key.parts();
            8 + 32 + kind.len() + path.len() + namespace.len() + name.len() + kind.len() + 8 + 56
        })
        .sum();
    let charge = brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
        owner,
        staged_bytes,
    );
    if captures.is_empty() {
        return Ok(charge);
    }
    const INSERT_PREFIX: &str =
        "INSERT INTO temp.cr_capture_keys(ordinal,crate_key,kind,path,namespace,name) VALUES";
    const ROW_SQL: &str = "(?,?,?,?,?,?)";
    const ARITY: usize = 6;
    const CHUNK_ROWS: usize = 64;
    for (chunk_idx, chunk) in captures.chunks(CHUNK_ROWS).enumerate() {
        let base_ordinal = chunk_idx * CHUNK_ROWS;
        let ordinals: Vec<i64> = (0..chunk.len())
            .map(|offset| (base_ordinal + offset) as i64)
            .collect();
        let parts: Vec<([u8; 32], &str, &str, &str, &str)> = chunk
            .iter()
            .map(|capture| {
                let (kind, path, namespace, name) = capture.key.parts();
                (capture.key.unit_key(), kind, path, namespace, name)
            })
            .collect();
        let mut refs: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() * ARITY);
        for (ordinal, (unit_key, kind, path, namespace, name)) in ordinals.iter().zip(&parts) {
            refs.push(ordinal);
            refs.push(unit_key);
            refs.push(kind);
            refs.push(path);
            refs.push(namespace);
            refs.push(name);
        }
        let completed = crate::analyzer::store::row_batch::insert_rows(
            conn,
            INSERT_PREFIX,
            ROW_SQL,
            ARITY,
            &refs,
            cancellation,
        )?;
        if !completed {
            conn.prepare_cached("DELETE FROM temp.cr_capture_keys")?
                .execute([])?;
            return Err(StoreError::cancelled("capture key staging cancelled"));
        }
    }
    Ok(charge)
}

/// Rows before consumer-relative inventory omission. Only demanded keys are read.
pub(in crate::analyzer::store) fn capture_raw(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<(Vec<KeyCapture>, usize)> {
    if keys.is_empty() {
        return Ok((Vec::new(), 0));
    }
    for key in keys {
        reader.assert_key_schema(key);
    }
    if matches!(reader, Reader::ImplDeclarationGroups) {
        return capture_chase(conn, reader, keys, cancellation);
    }
    let keys: BTreeSet<_> = keys.iter().cloned().collect();
    let mut captures: Vec<_> = keys
        .into_iter()
        .map(|key| KeyCapture {
            key,
            rows: Vec::new(),
        })
        .collect();
    let staged = populate_capture_keys(conn, &captures, owner, cancellation)?;
    let decoded = (|| {
        // Cancellation during the last key insert has no next chunk to observe it.
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("foreign capture cancelled"));
        }
        let mut statement = super::capture_statement(conn, reader)?;
        let mut rows = if reader.surface_parameter() {
            statement.query([super::shared_capture_surface().as_str()])?
        } else {
            statement.query([])?
        };
        decode_capture_rows(reader, &mut captures, &mut rows, cancellation)
    })();
    // The staged keys live only as long as their charge, on every exit.
    conn.prepare_cached("DELETE FROM temp.cr_capture_keys")?
        .execute([])?;
    drop(staged);
    Ok((captures, decoded?))
}

#[cfg(any(test, feature = "test-support"))]
fn capture_raw_json_statement(
    reader: Reader,
    keys: &[LookupKey],
    statement: &mut super::TopologyStatement<'_>,
) -> Result<(Vec<KeyCapture>, usize)> {
    let keys: BTreeSet<_> = keys.iter().cloned().collect();
    let mut captures: Vec<_> = keys
        .into_iter()
        .map(|key| KeyCapture {
            key,
            rows: Vec::new(),
        })
        .collect();
    let key_json = Value::Array(
        captures
            .iter()
            .map(|capture| capture.key.transport())
            .collect(),
    )
    .to_string();
    let mut rows = if reader.surface_parameter() {
        statement.query(rusqlite::params![
            key_json,
            super::shared_capture_surface().as_str()
        ])?
    } else {
        statement.query([key_json])?
    };
    let decoded_rows = decode_capture_rows(
        reader,
        &mut captures,
        &mut rows,
        &crate::CancellationToken::default(),
    )?;
    Ok((captures, decoded_rows))
}

fn decode_capture_rows(
    reader: Reader,
    captures: &mut [KeyCapture],
    rows: &mut super::TopologyRows<'_>,
    cancellation: &crate::CancellationToken,
) -> Result<usize> {
    let mut decoded_rows = 0;
    while let Some(row) = rows.next()? {
        // One key can return any number of rows (a public glob).
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("foreign capture cancelled"));
        }
        decoded_rows += 1;
        let ordinal: usize = row.get(0)?;
        let capture = captures
            .get_mut(ordinal)
            .expect("lookup returns requested key ordinal");
        if !row.get::<_, bool>(1)? {
            // A read that found nothing is an absence only when the dependency's selected
            // publication exists. The resolver contract (cr_foreign_summary) says no row
            // means unpublished, which is unavailable, never an empty answer.
            let published =
                !reader.reads_selected_publication() || row.get::<_, Option<String>>(2)?.is_some();
            debug_assert!(
                published,
                "{} read an unpublished selected dependency: {:?}",
                reader.as_str(),
                capture.key
            );
            if !published {
                return Err(StoreError::new(format!(
                    "{} read an unpublished selected dependency: {:?}",
                    reader.as_str(),
                    capture.key
                )));
            }
        }
        if row.get::<_, bool>(1)? {
            let execution: Value = serde_json::from_str(&row.get::<_, String>(2)?)
                .map_err(|error| StoreError::new(format!("capture execution JSON: {error}")))?;
            let canonical: Value = serde_json::from_str(&row.get::<_, String>(3)?)
                .map_err(|error| StoreError::new(format!("capture canonical JSON: {error}")))?;
            let canonical = canonical.as_array().expect("canonical row array");
            let schema = reader.canonical_columns(&capture.key);
            assert_eq!(
                schema.len(),
                canonical.len(),
                "{} canonical schema",
                reader.as_str()
            );
            let execution = execution.as_array().expect("execution row array");
            assert_eq!(
                execution.len(),
                reader.execution_columns_for(&capture.key).len(),
                "{} execution schema",
                reader.as_str()
            );
            capture.rows.push(CapturedRow {
                canonical: schema
                    .iter()
                    .zip(canonical)
                    .map(|(column, value)| column.decode(value))
                    .collect(),
                execution: execution.clone(),
            });
        }
    }
    Ok(decoded_rows)
}

/// Keep the original JSON field order in execution inventories, matching
/// SQLite json_remove without parsing or scanning source syntax.
#[derive(Default)]
struct InventoryFields(Vec<(String, Value)>);
impl<'de> serde::Deserialize<'de> for InventoryFields {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = InventoryFields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a structured inventory object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(InventoryFields(fields))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
impl serde::Serialize for InventoryFields {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, value) in &self.0 {
            map.serialize_entry(name, value)?;
        }
        map.end()
    }
}

pub(in crate::analyzer::store) fn normalize(
    reader: Reader,
    mut captures: Vec<KeyCapture>,
    consumer: Option<[u8; 32]>,
) -> Result<Vec<Witness>> {
    if reader.uses_consumer_identity() && !captures.is_empty() {
        let identity = lower_hex_string(&consumer.expect("inventory normalization consumer"))
            .to_ascii_uppercase();
        for capture in &mut captures {
            for row in &mut capture.rows {
                let index = if reader == Reader::Pending { 0 } else { 2 };
                let CanonicalValue::Inventory(fields) = &mut row.canonical[index] else {
                    continue;
                };
                let unit = fields
                    .iter()
                    .find_map(|(name, value)| match (name.as_str(), value) {
                        ("unit_key", CanonicalValue::Text(unit)) => Some(unit.as_str()),
                        _ => None,
                    });
                let is_macro = fields.iter().any(|(name, value)| {
                    name == "kind" && *value == CanonicalValue::Text("macro_invocation".into())
                });
                let omit = if reader == Reader::Pending {
                    unit != Some(identity.as_str())
                } else {
                    is_macro && unit.is_some_and(|unit| unit != identity)
                };
                if omit {
                    fields.retain(|(name, _)| {
                        !matches!(name.as_str(), "member_blob" | "invocation_occurrence")
                    });
                    let raw = row.execution[index]
                        .as_str()
                        .expect("inventory execution JSON");
                    let mut inventory: InventoryFields = serde_json::from_str(raw)
                        .map_err(|error| StoreError::new(format!("raw inventory JSON: {error}")))?;
                    inventory.0.retain(|(name, _)| {
                        !matches!(name.as_str(), "member_blob" | "invocation_occurrence")
                    });
                    row.execution[index] = Value::String(
                        serde_json::to_string(&inventory).expect("inventory serialization"),
                    );
                }
            }
        }
    }
    Ok(witnesses(reader, captures))
}

fn validate_capture(reader: Reader, capture: &KeyCapture) {
    reader.assert_key_schema(&capture.key);
    let schema = reader.canonical_columns(&capture.key);
    for row in &capture.rows {
        assert_eq!(
            row.execution.len(),
            reader.execution_columns_for(&capture.key).len(),
            "{} execution schema",
            reader.as_str()
        );
        assert_eq!(
            schema.len(),
            row.canonical.len(),
            "{} canonical schema",
            reader.as_str()
        );
        for (column, value) in schema.iter().zip(&row.canonical) {
            let valid = matches!(
                (column, value),
                (_, CanonicalValue::Null)
                    | (CanonicalColumn::Text, CanonicalValue::Text(_))
                    | (CanonicalColumn::Boolean, CanonicalValue::Boolean(_))
                    | (
                        CanonicalColumn::SemanticInteger,
                        CanonicalValue::SemanticInteger(_)
                    )
                    | (
                        CanonicalColumn::SiteCoordinate,
                        CanonicalValue::SiteCoordinate(_)
                    )
                    | (CanonicalColumn::Bytes, CanonicalValue::Bytes(_))
                    | (
                        CanonicalColumn::StructuredInventory,
                        CanonicalValue::Inventory(_)
                    )
            );
            assert!(
                valid,
                "{} canonical column role mismatch: {value:?}",
                reader.as_str()
            );
        }
    }
}

/// Compact proof that outlives optional request-private row cache entries.
#[derive(Clone, Debug)]
pub(in crate::analyzer::store) struct WitnessEvidence {
    pub(in crate::analyzer::store) reader: Reader,
    pub(in crate::analyzer::store) unit_key: [u8; 32],
    pub(in crate::analyzer::store) keys: Vec<LookupKey>,
    pub(in crate::analyzer::store) key_digests: Vec<[u8; 32]>,
    pub(in crate::analyzer::store) digest: [u8; 32],
}

// Local coordinates never escape the owning consumer evidence handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EvidenceStringId(u32);
#[derive(Clone, Copy, Debug)]
struct EvidenceFootprintId(u32);
#[derive(Clone, Copy, Debug)]
enum EvidenceKey {
    ExportPresence(EvidenceStringId, EvidenceStringId),
    Unit,
    Module(EvidenceStringId),
    Name(EvidenceStringId, EvidenceStringId, EvidenceStringId),
    BindingSubject(EvidenceStringId, EvidenceStringId),
    Rankless(EvidenceStringId, EvidenceStringId, EvidenceStringId),
    DiagnosticMacro(EvidenceStringId, EvidenceStringId, EvidenceStringId),
    ConflictDeclaration(EvidenceStringId, EvidenceStringId, EvidenceStringId),
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EvidenceFootprint {
    families: &'static [&'static str],
    module: Option<EvidenceStringId>,
    name: Option<EvidenceStringId>,
}
#[derive(Debug)]
struct EvidenceMember {
    unit: [u8; 32],
    reader: Reader,
    digest: [u8; 32],
    keys: std::ops::Range<usize>,
    digests: std::ops::Range<usize>,
}

/// One immutable allocation owner per consumer. Keys and footprints share
/// strings, and units occur once per member rather than once per key. Build
/// indices die before admission; no uncharged interner survives eviction.
#[derive(Debug, Default)]
pub(in crate::analyzer::store) struct ForeignEvidenceArena {
    strings: Vec<u8>,
    ranges: Vec<std::ops::Range<usize>>,
    keys: Vec<EvidenceKey>,
    key_digests: Vec<[u8; 32]>,
    key_footprints: Vec<Option<EvidenceFootprintId>>,
    footprints: Vec<EvidenceFootprint>,
    members: Vec<EvidenceMember>,
}

impl ForeignEvidenceArena {
    pub(in crate::analyzer::store) fn build(
        witnesses: &[WitnessEvidence],
    ) -> std::result::Result<(Self, [u8; 32]), brokk_bifrost_core::retention_budget::RefusalCause>
    {
        use brokk_bifrost_core::retention_budget::RefusalCause;
        let mut arena = Self::default();
        let mut strings = BTreeMap::<String, EvidenceStringId>::new();
        let mut footprints = BTreeMap::<EvidenceFootprint, EvidenceFootprintId>::new();
        let mut ordered: Vec<_> = witnesses.iter().collect();
        ordered.sort_unstable_by_key(|w| (w.unit_key, w.reader));
        assert!(
            ordered
                .windows(2)
                .all(|w| (w[0].unit_key, w[0].reader) != (w[1].unit_key, w[1].reader))
        );
        let mut hash = CanonicalHasher::new(b"bifrost-rust-consumer-evidence:v1");
        hash.sequence("members", &ordered, |hash, witness| {
            hash.value(&witness.unit_key);
            hash.value(witness.reader.as_str().as_bytes());
            hash.value(&witness.digest);
            hash.sequence("keys", &witness.keys, |hash, key| key.hash(hash));
            hash.sequence("digests", &witness.key_digests, |hash, digest| {
                hash.value(digest)
            });
        });
        for witness in ordered {
            let start = arena.keys.len();
            for key in &witness.keys {
                assert_eq!(key.unit_key(), witness.unit_key);
                let mut intern = |s: &str| -> std::result::Result<EvidenceStringId, RefusalCause> {
                    if let Some(id) = strings.get(s) {
                        return Ok(*id);
                    }
                    let id = EvidenceStringId(
                        u32::try_from(arena.ranges.len())
                            .map_err(|_| RefusalCause::WeightOverflow)?,
                    );
                    let start = arena.strings.len();
                    arena.strings.extend_from_slice(s.as_bytes());
                    arena.ranges.push(start..arena.strings.len());
                    strings.insert(s.to_owned(), id);
                    Ok(id)
                };
                let packed = match key {
                    LookupKey::Unit { .. } => EvidenceKey::Unit,
                    LookupKey::Module { module_path, .. } => {
                        EvidenceKey::Module(intern(module_path)?)
                    }
                    LookupKey::ExportPresence {
                        module_path, name, ..
                    } => EvidenceKey::ExportPresence(intern(module_path)?, intern(name)?),
                    LookupKey::Name {
                        module_path,
                        namespace,
                        name,
                        ..
                    } => EvidenceKey::Name(intern(module_path)?, intern(namespace)?, intern(name)?),
                    LookupKey::BindingSubject {
                        subject, namespace, ..
                    } => EvidenceKey::BindingSubject(intern(subject)?, intern(namespace)?),
                    LookupKey::Rankless {
                        module_path,
                        namespace,
                        name,
                        ..
                    } => EvidenceKey::Rankless(
                        intern(module_path)?,
                        intern(namespace)?,
                        intern(name)?,
                    ),
                    LookupKey::DiagnosticMacro {
                        module_path,
                        namespace,
                        name,
                        ..
                    } => EvidenceKey::DiagnosticMacro(
                        intern(module_path)?,
                        intern(namespace)?,
                        intern(name)?,
                    ),
                    LookupKey::ConflictDeclaration {
                        module_path,
                        namespace,
                        name,
                        ..
                    } => EvidenceKey::ConflictDeclaration(
                        intern(module_path)?,
                        intern(namespace)?,
                        intern(name)?,
                    ),
                };
                let footprint = witness
                    .reader
                    .footprint(key)
                    .map(|f| {
                        Ok::<_, RefusalCause>(EvidenceFootprint {
                            families: f.families,
                            module: f.module.as_deref().map(&mut intern).transpose()?,
                            name: f.name.as_deref().map(&mut intern).transpose()?,
                        })
                    })
                    .transpose()?;
                let footprint = footprint
                    .map(|f| {
                        if let Some(id) = footprints.get(&f) {
                            return Ok(*id);
                        }
                        let id = EvidenceFootprintId(
                            u32::try_from(arena.footprints.len())
                                .map_err(|_| RefusalCause::WeightOverflow)?,
                        );
                        arena.footprints.push(f.clone());
                        footprints.insert(f, id);
                        Ok::<_, RefusalCause>(id)
                    })
                    .transpose()?;
                arena.keys.push(packed);
                arena.key_footprints.push(footprint);
            }
            let digests = arena.key_digests.len();
            arena.key_digests.extend_from_slice(&witness.key_digests);
            arena.members.push(EvidenceMember {
                unit: witness.unit_key,
                reader: witness.reader,
                digest: witness.digest,
                keys: start..arena.keys.len(),
                digests: digests..arena.key_digests.len(),
            });
        }
        // Footprints are derived solely by the exhaustive Reader/LookupKey
        // mapping above. Bind coverage as well as keys to the immutable header.
        hash.sequence("coverage", &arena.key_footprints, |hash, id| {
            if let Some(id) = id {
                let footprint = &arena.footprints[id.0 as usize];
                hash.value(b"covered");
                hash.sequence("families", footprint.families, |hash, f| {
                    hash.value(f.as_bytes())
                });
                for field in [footprint.module, footprint.name] {
                    match field {
                        None => hash.value(b"all"),
                        Some(id) => {
                            hash.value(b"value");
                            hash.value(arena.string(id).as_bytes());
                        }
                    }
                }
            } else {
                hash.value(b"uncovered");
            }
        });
        Ok((arena, hash.finish()))
    }

    #[cfg(all(feature = "test-support", target_os = "linux"))]
    pub(in crate::analyzer::store) fn visit_allocations_for_test(
        &self,
        mut visit: impl FnMut(*const u8, usize),
    ) {
        visit(self.strings.as_ptr(), self.strings.capacity());
        visit(
            self.ranges.as_ptr().cast(),
            self.ranges.capacity() * std::mem::size_of::<std::ops::Range<usize>>(),
        );
        visit(
            self.keys.as_ptr().cast(),
            self.keys.capacity() * std::mem::size_of::<EvidenceKey>(),
        );
        visit(
            self.key_digests.as_ptr().cast(),
            self.key_digests.capacity() * 32,
        );
        visit(
            self.key_footprints.as_ptr().cast(),
            self.key_footprints.capacity() * std::mem::size_of::<Option<EvidenceFootprintId>>(),
        );
        visit(
            self.footprints.as_ptr().cast(),
            self.footprints.capacity() * std::mem::size_of::<EvidenceFootprint>(),
        );
        visit(
            self.members.as_ptr().cast(),
            self.members.capacity() * std::mem::size_of::<EvidenceMember>(),
        );
    }

    fn string(&self, id: EvidenceStringId) -> &str {
        std::str::from_utf8(&self.strings[self.ranges[id.0 as usize].clone()])
            .expect("interned UTF-8")
    }
    pub(in crate::analyzer::store) fn matches_members(
        &self,
        readers: &[([u8; 32], Reader, [u8; 32])],
    ) -> bool {
        readers.len() == self.members.len()
            && self
                .members
                .iter()
                .zip(readers)
                .all(|(member, &(unit, reader, digest))| {
                    (member.unit, member.reader, member.digest) == (unit, reader, digest)
                })
    }

    fn member(&self, unit: [u8; 32], reader: Reader, digest: &[u8; 32]) -> Option<&EvidenceMember> {
        let at = self
            .members
            .binary_search_by_key(&(unit, reader), |m| (m.unit, m.reader))
            .ok()?;
        let member = &self.members[at];
        (&member.digest == digest).then_some(member)
    }
    fn intersects(&self, changes: &SummaryChanges, id: Option<EvidenceFootprintId>) -> bool {
        let Some(id) = id else {
            return true;
        };
        let f = &self.footprints[id.0 as usize];
        changes.intersects_parts(
            f.families,
            f.module.map(|id| self.string(id)),
            f.name.map(|id| self.string(id)),
        )
    }
    pub(in crate::analyzer::store) fn disjoint(
        &self,
        unit: [u8; 32],
        reader: Reader,
        digest: &[u8; 32],
        changes: &SummaryChanges,
    ) -> bool {
        self.member(unit, reader, digest).is_some_and(|m| {
            m.keys
                .clone()
                .all(|at| !self.intersects(changes, self.key_footprints[at]))
        })
    }
    fn key(&self, at: usize, unit_key: [u8; 32]) -> LookupKey {
        let text = |id| self.string(id).to_owned();
        match self.keys[at] {
            EvidenceKey::Unit => LookupKey::Unit { unit_key },
            EvidenceKey::Module(m) => LookupKey::Module {
                unit_key,
                module_path: text(m),
            },
            EvidenceKey::ExportPresence(m, n) => LookupKey::ExportPresence {
                unit_key,
                module_path: text(m),
                name: text(n),
            },
            EvidenceKey::Name(m, s, n) => LookupKey::Name {
                unit_key,
                module_path: text(m),
                namespace: text(s),
                name: text(n),
            },
            EvidenceKey::BindingSubject(m, s) => LookupKey::BindingSubject {
                unit_key,
                subject: text(m),
                namespace: text(s),
            },
            EvidenceKey::Rankless(m, s, n) => LookupKey::Rankless {
                unit_key,
                module_path: text(m),
                namespace: text(s),
                name: text(n),
            },
            EvidenceKey::DiagnosticMacro(m, s, n) => LookupKey::DiagnosticMacro {
                unit_key,
                module_path: text(m),
                namespace: text(s),
                name: text(n),
            },
            EvidenceKey::ConflictDeclaration(m, s, n) => LookupKey::ConflictDeclaration {
                unit_key,
                module_path: text(m),
                namespace: text(s),
                name: text(n),
            },
        }
    }
    /// Only keys selected for SQL verification become owned strings again.
    pub(in crate::analyzer::store) fn witness(
        &self,
        unit: [u8; 32],
        reader: Reader,
        digest: &[u8; 32],
        changes: Option<&SummaryChanges>,
    ) -> Option<super::super::super::cache_budget::RustForeignWitness> {
        let member = self.member(unit, reader, digest)?;
        let digests = &self.key_digests[member.digests.clone()];
        if let Some(changes) = changes.filter(|_| member.keys.len() == digests.len()) {
            let keys = member
                .keys
                .clone()
                .zip(digests)
                .filter(|(at, _)| self.intersects(changes, self.key_footprints[*at]))
                .map(|(at, digest)| (self.key(at, unit), *digest))
                .collect::<Vec<_>>();
            if keys.is_empty() {
                return None;
            }
            let evidence = evidence(reader, keys).pop().expect("one member unit");
            return Some(super::super::super::cache_budget::RustForeignWitness {
                keys: evidence.keys,
                key_digests: evidence.key_digests,
                digest: evidence.digest,
            });
        }
        Some(super::super::super::cache_budget::RustForeignWitness {
            keys: member.keys.clone().map(|at| self.key(at, unit)).collect(),
            key_digests: digests.to_vec(),
            digest: member.digest,
        })
    }
}
impl RetainedBytes for ForeignEvidenceArena {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + allocation_size(self.strings.capacity())
            + allocation_size(
                self.ranges.capacity() * std::mem::size_of::<std::ops::Range<usize>>(),
            )
            + allocation_size(self.keys.capacity() * std::mem::size_of::<EvidenceKey>())
            + allocation_size(self.key_digests.capacity() * 32)
            + allocation_size(
                self.key_footprints.capacity() * std::mem::size_of::<Option<EvidenceFootprintId>>(),
            )
            + allocation_size(self.footprints.capacity() * std::mem::size_of::<EvidenceFootprint>())
            + allocation_size(self.members.capacity() * std::mem::size_of::<EvidenceMember>())
    }
}

pub(in crate::analyzer::store) fn key_digest(reader: Reader, capture: &KeyCapture) -> [u8; 32] {
    validate_capture(reader, capture);
    let mut hash = CanonicalHasher::new(b"bifrost-rust-topology-reader-key-capture:v1");
    hash.field("reader", reader.as_str().as_bytes());
    capture.key.hash(&mut hash);
    let mut rows: Vec<_> = capture.rows.iter().map(|row| &row.canonical).collect();
    rows.sort();
    hash.sequence("rows", &rows, |hash, row| {
        hash.sequence("columns", row, |hash, value| value.hash(hash))
    });
    hash.finish()
}

pub(in crate::analyzer::store) fn evidence(
    reader: Reader,
    keys: Vec<(LookupKey, [u8; 32])>,
) -> Vec<WitnessEvidence> {
    let mut units: BTreeMap<[u8; 32], Vec<(LookupKey, [u8; 32])>> = BTreeMap::new();
    for (key, digest) in keys {
        reader.assert_key_schema(&key);
        units.entry(key.unit_key()).or_default().push((key, digest));
    }
    units
        .into_iter()
        .map(|(unit_key, mut keys)| {
            keys.sort_by(|a, b| a.0.cmp(&b.0));
            assert!(
                keys.windows(2).all(|pair| pair[0].0 != pair[1].0),
                "one compact proof per logical key"
            );
            let mut hash = CanonicalHasher::new(b"bifrost-rust-topology-reader-capture:v1");
            hash.field("reader", reader.as_str().as_bytes());
            hash.field("unit", &unit_key);
            hash.sequence("keys", &keys, |hash, (key, digest)| {
                key.hash(hash);
                hash.field("digest", digest);
            });
            WitnessEvidence {
                reader,
                unit_key,
                digest: hash.finish(),
                key_digests: keys.iter().map(|(_, digest)| *digest).collect(),
                keys: keys.into_iter().map(|(key, _)| key).collect(),
            }
        })
        .collect()
}

pub(in crate::analyzer::store) fn witnesses(
    reader: Reader,
    captures: Vec<KeyCapture>,
) -> Vec<Witness> {
    let proof = evidence(
        reader,
        captures
            .iter()
            .map(|capture| (capture.key.clone(), key_digest(reader, capture)))
            .collect(),
    );
    let mut units: BTreeMap<[u8; 32], Vec<KeyCapture>> = BTreeMap::new();
    for capture in captures {
        units
            .entry(capture.key.unit_key())
            .or_default()
            .push(capture);
    }
    proof
        .into_iter()
        .map(|proof| {
            let mut captures = units
                .remove(&proof.unit_key)
                .expect("compact evidence owns captured rows");
            captures.sort_by(|a, b| a.key.cmp(&b.key));
            Witness {
                reader,
                unit_key: proof.unit_key,
                digest: proof.digest,
                captures,
            }
        })
        .collect()
}

/// Re-reading under owner pressure is permitted only when the selected immutable
/// input still proves the identical canonical projection. Never accept a drift.
pub(in crate::analyzer::store) fn verify_reread(
    reader: Reader,
    capture: &KeyCapture,
    expected: [u8; 32],
) -> Result<()> {
    let actual = key_digest(reader, capture);
    if actual != expected {
        return Err(StoreError::corrupt(format!(
            "foreign capture changed during pressure reread: reader={reader:?} key={:?} expected={expected:?} actual={actual:?}",
            capture.key
        )));
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn execution_json(witnesses: &[Witness]) -> String {
    let _timing = crate::profiling::scope("rust_crates.capture_replay_json_encode");
    let rows: Vec<Value> = witnesses
        .iter()
        .flat_map(|witness| {
            witness.captures.iter().flat_map(|capture| {
                let key = capture.key.transport();
                if capture.rows.is_empty() {
                    vec![json!([key, false, []])]
                } else {
                    capture
                        .rows
                        .iter()
                        .map(|row| json!([key, true, row.execution]))
                        .collect()
                }
            })
        })
        .collect();
    Value::Array(rows).to_string()
}

/// Secondary lookups use actual captured primary rows, including the target
/// unit they name. Context-heavy diagnostic witnesses are supplied by the
/// existing writer through secondary_demand_sql instead of guessed here.
pub(in crate::analyzer::store) fn secondary_keys(
    reader: Reader,
    primary: &[Witness],
) -> Vec<LookupKey> {
    let mut keys = BTreeSet::new();
    for witness in primary {
        assert_eq!(witness.reader, reader);
        for capture in &witness.captures {
            for row in &capture.rows {
                match (reader, &capture.key) {
                    (
                        Reader::SurfaceAliases | Reader::SurfaceLookupAliases,
                        LookupKey::Module { .. } | LookupKey::Name { .. },
                    ) => {
                        keys.insert(LookupKey::ExportPresence {
                            unit_key: witness.unit_key,
                            module_path: row.execution[1].as_str().expect("route module").into(),
                            name: row.execution[2].as_str().expect("route bound name").into(),
                        });
                    }
                    (Reader::ForeignConflict, LookupKey::BindingSubject { .. }) => {
                        keys.insert(LookupKey::ConflictDeclaration {
                            unit_key: decode_unit(
                                row.execution[3].as_str().expect("target crate key"),
                            ),
                            module_path: row.execution[4].as_str().expect("target module").into(),
                            namespace: row.execution[2].as_str().expect("target namespace").into(),
                            name: row.execution[5].as_str().expect("target name").into(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }
    keys.into_iter().collect()
}

impl Reader {
    /// Prepend the existing writer's shared capture_witnesses CTE. Its exact
    /// rendered witness set, rather than all possible targets, controls demand.
    pub(in crate::analyzer::store) fn secondary_demand_sql(self) -> Option<&'static str> {
        match self {
            Self::Ambiguity => Some(
                "SELECT DISTINCT target_crate_key,'diagnostic_macro',target_module_path,namespace,target_name FROM capture_witnesses WHERE target_crate_key<>(SELECT crate_key FROM cr_identity)",
            ),
            Self::AuthorityAlternatives => Some(self.demand_sql()),
            _ => None,
        }
    }

    pub(in crate::analyzer::store) fn valid_key_schema(self, key: &LookupKey) -> bool {
        match self {
            Self::CrateName
            | Self::Containers
            | Self::ReexportSteps
            | Self::GlobSteps
            | Self::MacroUse => matches!(key, LookupKey::Unit { .. }),
            Self::CanonicalDeclarations | Self::SurfaceLookup | Self::ExplicitNames => {
                matches!(key, LookupKey::Name { .. })
            }
            Self::AuthorityAlternatives => matches!(key, LookupKey::Name { .. }),
            #[cfg(any(test, feature = "test-support"))]
            Self::DependencyExports => matches!(key, LookupKey::Module { .. }),
            Self::BindingOpen => matches!(key, LookupKey::Module { .. } | LookupKey::Name { .. }),
            Self::SurfaceBindings
            | Self::SurfaceGlobs
            | Self::SurfaceInventories
            | Self::AuthorityBlockers
            | Self::Pending
            | Self::BindingRoot => matches!(key, LookupKey::Module { .. }),
            Self::BindingForeign | Self::BindingMacro => {
                matches!(key, LookupKey::Module { .. } | LookupKey::Name { .. })
            }
            Self::SurfaceAliases => matches!(
                key,
                LookupKey::Module { .. } | LookupKey::ExportPresence { .. }
            ),
            Self::SurfaceLookupAliases => matches!(
                key,
                LookupKey::Name { .. } | LookupKey::ExportPresence { .. }
            ),
            Self::Unproven => matches!(key, LookupKey::Rankless { .. }),
            Self::ForeignConflict => matches!(
                key,
                LookupKey::BindingSubject { .. } | LookupKey::ConflictDeclaration { .. }
            ),
            Self::Uncertain | Self::GapNames => matches!(key, LookupKey::BindingSubject { .. }),
            Self::Ambiguity => matches!(
                key,
                LookupKey::BindingSubject { .. }
                    | LookupKey::Rankless { .. }
                    | LookupKey::DiagnosticMacro { .. }
            ),
            Self::ImplDeclarationGroups => {
                matches!(key,LookupKey::Name{namespace,..} if namespace=="type")
            }
        }
    }
    fn assert_key_schema(self, key: &LookupKey) {
        assert!(
            self.valid_key_schema(key),
            "{} key schema: {key:?}",
            self.as_str()
        );
    }
}

pub(super) fn decode_unit(value: &str) -> [u8; 32] {
    brokk_bifrost_core::analyzer::canonical_hash::parse_lower_sha256(&value.to_ascii_lowercase())
        .expect("logical crate key is a 32-byte digest")
}

fn capture_chase(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    cancellation: &crate::CancellationToken,
) -> Result<(Vec<KeyCapture>, usize)> {
    let mut statement = super::capture_statement(conn, reader)?;
    capture_chase_statement(reader, keys, &mut statement, cancellation)
}

fn capture_chase_statement(
    reader: Reader,
    keys: &[LookupKey],
    statement: &mut super::TopologyStatement<'_>,
    cancellation: &crate::CancellationToken,
) -> Result<(Vec<KeyCapture>, usize)> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("foreign capture cancelled"));
    }
    let mut captured: BTreeMap<LookupKey, Vec<CapturedRow>> =
        keys.iter().cloned().map(|key| (key, Vec::new())).collect();
    let inputs: Vec<Value> = captured
        .keys()
        .map(|key| match key {
            LookupKey::Name {
                unit_key,
                module_path,
                name,
                ..
            } => json!([lower_hex_string(unit_key), module_path, name]),
            _ => panic!("invalid chase capture key {key:?}"),
        })
        .collect();
    let keys_json = Value::Array(inputs).to_string();
    let mut rows = if reader.surface_parameter() {
        statement.query(rusqlite::params![
            keys_json,
            super::shared_capture_surface().as_str()
        ])?
    } else {
        statement.query([keys_json])?
    };
    let mut decoded_rows = 0;
    while let Some(row) = rows.next()? {
        // A wide frontier returns one row per group: stop between rows.
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("foreign capture cancelled"));
        }
        decoded_rows += 1;
        let unit_key = decode_unit(&row.get::<_, String>(0)?);
        let module_path = row.get::<_, String>(1)?;
        match reader {
            Reader::ImplDeclarationGroups => {
                let key = LookupKey::Name {
                    unit_key,
                    module_path,
                    namespace: "type".into(),
                    name: row.get(2)?,
                };
                let target = captured.get_mut(&key).expect("requested chase group");
                if row.get::<_, bool>(3)? {
                    let count: i64 = row.get(4)?;
                    target.push(CapturedRow {
                        canonical: vec![CanonicalValue::SemanticInteger(count)],
                        execution: vec![json!(count)],
                    });
                }
            }
            _ => unreachable!("only staged chase readers use this decoder"),
        }
    }
    Ok((
        captured
            .into_iter()
            .map(|(key, rows)| KeyCapture { key, rows })
            .collect(),
        decoded_rows,
    ))
}

/// Adapt the actual once-only chase capture; do not query its foreign rows a
/// second time. Round count is instrumentation and never enters witness keys.
pub(super) fn from_chase(capture: &super::impl_chase::ChaseCapture) -> Vec<Witness> {
    let groups = capture
        .groups
        .iter()
        .map(|capture| KeyCapture {
            key: LookupKey::Name {
                unit_key: decode_unit(&capture.key.0),
                module_path: capture.key.1.clone(),
                namespace: "type".into(),
                name: capture.key.2.clone(),
            },
            rows: capture
                .rows
                .iter()
                .map(|row| CapturedRow {
                    canonical: vec![CanonicalValue::SemanticInteger(row.occurrences)],
                    execution: vec![json!(row.occurrences)],
                })
                .collect(),
        })
        .collect();
    witnesses(Reader::ImplDeclarationGroups, groups)
}

/// The units of the chase frontier demands, independently of whether the
/// selected foreign topology has already been admitted into this attempt's
/// cr_foreign relation.
pub(super) fn chase_demand_units(
    capture: &super::impl_chase::ChaseCapture,
) -> impl Iterator<Item = [u8; 32]> + '_ {
    capture.group_demands.iter().map(|key| decode_unit(&key.0))
}

impl RetainedBytes for CanonicalValue {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Text(value) | Self::Bytes(value) => value.capacity(),
                Self::Inventory(fields) => fields.retained_bytes() - std::mem::size_of_val(fields),
                Self::Null
                | Self::Boolean(_)
                | Self::SemanticInteger(_)
                | Self::SiteCoordinate(_) => 0,
            }
    }
}
impl RetainedBytes for CapturedRow {
    fn retained_bytes(&self) -> usize {
        // Execution columns are scalar transport; inventory JSON remains text.
        // No serde map/tree allocation is hidden behind this charge.
        std::mem::size_of::<Self>() + self.canonical.retained_bytes()
            - std::mem::size_of_val(&self.canonical)
            + self.execution.capacity() * std::mem::size_of::<Value>()
            + self
                .execution
                .iter()
                .map(|value| match value {
                    Value::String(value) => value.capacity(),
                    Value::Null | Value::Bool(_) | Value::Number(_) => 0,
                    Value::Array(_) | Value::Object(_) => {
                        panic!("execution schema contains scalar transport only: {value:?}")
                    }
                })
                .sum::<usize>()
    }
}
impl RetainedBytes for KeyCapture {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.key.retained_bytes() - std::mem::size_of_val(&self.key)
            + self.rows.retained_bytes()
            - std::mem::size_of_val(&self.rows)
    }
}
impl RetainedBytes for WitnessEvidence {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.keys.retained_bytes() - std::mem::size_of_val(&self.keys)
            + brokk_bifrost_core::allocation_size::allocation_size(self.key_digests.capacity() * 32)
    }
}

// Every covered family's row difference includes dense coordinates. Allocation
// owner IDs are replaced by the module owner; alternative multiplicity is
// immaterial to covered rankless reads only when all rows are identical. The
// counted payload below retains multiplicity as well as added/removed rows.
// Include carried symbolic metadata too: a reexport can keep every target and
// local coordinate while its declaration class or occurrence count changes
// (#11187). Publication and capture must not observe a change pruned here.
// Gaps have a strict BLOB detail and a primary key on (topology,kind,subject).
// Compare that row directly: encoding multi-megabyte evidence as hex JSON adds
// no information and doubles the comparison bytes. Other families retain their
// counted payloads because their selectable rows may have duplicate tuples.
static SUMMARY_CHANGES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    include_str!("rust_crate_summary_changes.sql").replace(
        "{summary_intact}",
        crate::analyzer::store::unit_summaries::summary_intact!(),
    )
});

#[cfg(any(test, feature = "test-support"))]
pub(super) fn legacy_capture(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    sql: &str,
) -> Result<Vec<KeyCapture>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut captures: Vec<_> = keys
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|key| KeyCapture {
            key,
            rows: Vec::new(),
        })
        .collect();
    let key_json = Value::Array(captures.iter().map(|c| c.key.transport()).collect()).to_string();
    let mut statement = topology_statement(conn, sql)?;
    let mut rows = if reader.surface_parameter() {
        statement.query(rusqlite::params![
            key_json,
            super::shared_capture_surface().as_str()
        ])?
    } else {
        statement.query([key_json])?
    };
    decode_capture_rows(
        reader,
        &mut captures,
        &mut rows,
        &crate::CancellationToken::default(),
    )?;
    Ok(captures)
}

#[cfg(test)]
mod evidence_arena_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: deleting Rust-only children under a sealed header turned completeness obligations into misses"
    )]
    fn binding_openness_preserves_obligations_after_summary_child_deletion() {
        use crate::analyzer::store::AnalyzerStore;
        use crate::analyzer::store::planner_statistics::pinned_plans::{
            explain_pin, pinned_queries,
        };
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        // Only producer children participate in this schema/reader boundary test.
        // Disconnected parent relations are not needed by the captured predicates.
        conn.execute_batch("PRAGMA foreign_keys=OFF;
            INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                producer_epoch,derivation_identity,complete,publication_state,output_digest)
            VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'complete',zeroblob(32));
            INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind)
            VALUES(1,'crate','module');
            INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed)
            VALUES(1,0,'crate','module',1);
            INSERT INTO rust_resolution_unit_summary_binding_names VALUES(1,0,'type','Item',1);
            INSERT INTO rust_summary_inventory_name_coverage VALUES(1,0,'type','Item',1,1);
            INSERT INTO rust_summary_inventory_seals VALUES(1);
            INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,
                namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,provider_form)
            VALUES(1,0,0,'type','Item',zeroblob(32),'crate','Item','declaration','anchor','public','none');
            CREATE TEMP TABLE cr_foreign(crate_key BLOB PRIMARY KEY,topology_id INTEGER,crate_name TEXT);
            CREATE TEMP TABLE cr_foreign_summary(crate_key BLOB PRIMARY KEY,summary_id INTEGER);
            CREATE TEMP TABLE cr_capture_keys(ordinal INTEGER PRIMARY KEY,crate_key BLOB NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL) STRICT;
            INSERT INTO cr_foreign VALUES(zeroblob(32),11,'provider');
            INSERT INTO cr_foreign_summary VALUES(zeroblob(32),1);").unwrap();
        let name = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };
        let module = LookupKey::Module {
            unit_key: [0; 32],
            module_path: "crate".into(),
        };
        let capture = |key: &LookupKey| {
            capture_raw(
                &conn,
                Reader::BindingOpen,
                std::slice::from_ref(key),
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .unwrap()
            .0
            .remove(0)
        };
        assert!(
            capture(&name).rows.is_empty(),
            "intact explicit name has no openness obligation"
        );
        assert!(capture(&module).rows.is_empty());
        conn.execute_batch(
            "SAVEPOINT unsealed; DELETE FROM rust_summary_inventory_seals WHERE summary_id=1",
        )
        .unwrap();
        for key in [&module, &name] {
            let rows = capture(key).rows;
            assert_eq!(
                rows.len(),
                1,
                "an unsealed publication must leave the module open"
            );
            assert_eq!(rows[0].execution, [Value::Null, Value::Null]);
        }
        conn.execute_batch("ROLLBACK TO unsealed; RELEASE unsealed")
            .unwrap();
        conn.execute_batch("CREATE TEMP TABLE cr_identity(crate_key BLOB);
            CREATE TEMP TABLE cr_binding_owners(owner INTEGER PRIMARY KEY,crate_key BLOB,module_path TEXT,blob_id INTEGER,binder_scope INTEGER);
            CREATE TEMP TABLE cr_binding_nodes(node INTEGER PRIMARY KEY,owner INTEGER,namespace TEXT,name TEXT,UNIQUE(owner,namespace,name));
            INSERT INTO cr_binding_owners VALUES(1,zeroblob(32),'crate',0,0);
            INSERT INTO cr_binding_nodes VALUES(1,1,'type','Item'),(2,1,'macro','NotATypeOrValue');
            INSERT INTO rust_summary_inventory_name_coverage VALUES(1,0,'type','Hidden',1,1);").unwrap();
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [[9u8; 32].as_slice()])
            .unwrap();
        assert_eq!(
            demand_keys(&conn, Reader::BindingOpen).unwrap(),
            BTreeSet::from([module.clone(), name.clone()]),
            "only consumer-queried type/value names expand the evidence set"
        );
        assert!(
            capture(&name).rows.is_empty(),
            "an unrelated provider child cannot open this name"
        );
        let unqueried = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Unqueried".into(),
        };
        for table in [
            "rust_resolution_unit_summary_binding_names",
            "rust_resolution_unit_summary_binding_alternatives",
        ] {
            conn.execute_batch("SAVEPOINT omission").unwrap();
            conn.execute(&format!("DELETE FROM {table} WHERE summary_id=1"), [])
                .unwrap();
            let captured = capture(&name);
            assert_eq!(captured.rows.len(), 1, "{table}: {captured:?}");
            assert!(
                capture(&unqueried).rows.is_empty(),
                "{table}: an unrelated queried name cannot inherit the obligation"
            );
            assert_eq!(
                captured.rows[0].execution,
                json!(["binding", "type"]).as_array().unwrap().clone(),
                "{table}"
            );
            assert_eq!(
                conn.query_row(
                    "SELECT publication_state FROM resolution_unit_summaries WHERE summary_id=1",
                    [],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
                "complete"
            );
            conn.execute_batch("ROLLBACK TO omission; RELEASE omission")
                .unwrap();
        }
        conn.execute_batch(
            "SAVEPOINT missing_owner;
            DELETE FROM rust_resolution_unit_summary_binding_owners WHERE summary_id=1;
            DELETE FROM rust_summary_inventory_name_coverage WHERE summary_id=1",
        )
        .unwrap();
        assert_eq!(
            capture(&name).rows[0].execution,
            [json!("binding"), json!("type")]
        );
        assert!(
            capture(&LookupKey::Name {
                unit_key: [0; 32],
                module_path: "crate::absent".into(),
                namespace: "type".into(),
                name: "Item".into(),
            })
            .rows
            .is_empty()
        );
        conn.execute_batch("ROLLBACK TO missing_owner; RELEASE missing_owner")
            .unwrap();
        // One topology row can represent repeated alternatives; publication
        // expands target_occurrences into distinct summary-local handles.
        conn.execute_batch("SAVEPOINT partial_alternatives;
            UPDATE rust_summary_inventory_name_coverage SET explicit_target_occurrences=3
            WHERE summary_id=1 AND owner_handle=0 AND namespace='type' AND name='Item';
            INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,
                namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,provider_form)
            VALUES(1,1,0,'type','Item',zeroblob(32),'crate','Other','declaration','anchor','public','none'),
                  (1,2,0,'type','Item',zeroblob(32),'crate','Other','declaration','anchor','public','none');").unwrap();
        assert!(
            capture(&name).rows.is_empty(),
            "intact multiplicity-expanded alternatives are complete"
        );
        conn.execute("DELETE FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=1 AND alternative_handle=2",[]).unwrap();
        assert_eq!(
            capture(&name).rows.len(),
            1,
            "a surviving alternative cannot hide partial loss"
        );
        conn.execute_batch("ROLLBACK TO partial_alternatives; RELEASE partial_alternatives")
            .unwrap();
        for sql in [
            "UPDATE rust_summary_inventory_name_coverage SET complete=0 WHERE summary_id=1 AND name='Item'",
            "DELETE FROM rust_summary_inventory_name_coverage WHERE summary_id=1 AND name='Item'",
        ] {
            conn.execute_batch("SAVEPOINT no_obligation; DELETE FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=1").unwrap();
            conn.execute(sql, []).unwrap();
            assert!(capture(&name).rows.is_empty());
            conn.execute_batch("ROLLBACK TO no_obligation; RELEASE no_obligation")
                .unwrap();
        }
        conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'open_export_inventory','crate',jsonb('{\"subject_level\":\"module\"}'))", []).unwrap();
        assert_eq!(
            capture(&module).rows[0].execution,
            [json!("module"), Value::Null]
        );

        let pin = pinned_queries()
            .into_iter()
            .find(|pin| pin.name == Reader::BindingOpen.capture_name())
            .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &pin);
            eprintln!("BindingOpen scoped completeness {state:?}: {plan:?}");
            for seek in [
                "SEARCH publication USING",
                "SEARCH seal USING INTEGER PRIMARY KEY",
                "SEARCH owner USING COVERING INDEX rust_summary_module_owner (summary_id=? AND module_path=?)",
                "rust_summary_module_owner (summary_id=? AND module_path=?)",
                "SEARCH c USING PRIMARY KEY (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
                "SEARCH n USING PRIMARY KEY (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
                "rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
            ] {
                assert!(
                    plan.iter().any(|line| line.contains(seek)),
                    "{state:?}: missing {seek}: {plan:?}"
                );
            }
            assert!(
                plan.iter().any(|line| line.starts_with("SEARCH g USING ")
                    && ["summary_id=?", "gap_kind=?", "subject=?"]
                        .iter()
                        .all(|key| line.contains(key))),
                "{state:?}: gaps must seek the publication, kind and subject: {plan:?}"
            );
            assert!(
                plan.iter().any(|line| line.starts_with("SEARCH container ")
                    && line.contains("(summary_id=? AND module_path=?)")),
                "{state:?}: absent owners must check the exact container key: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| {
                    line.contains("AUTOMATIC")
                        || ["o", "n", "a", "g", "c", "seal", "owner", "container"]
                            .iter()
                            .any(|alias| {
                                line == &format!("SCAN {alias}")
                                    || line.starts_with(&format!("SCAN {alias} "))
                            })
                }),
                "{state:?}: {plan:?}"
            );
        }
    }

    #[test]
    fn compact_evidence_preserves_typed_keys_coverage_and_selected_digests() {
        let unit = [7; 32];
        let keys = vec![
            LookupKey::Unit { unit_key: unit },
            LookupKey::Module {
                unit_key: unit,
                module_path: "module".into(),
            },
            LookupKey::ExportPresence {
                unit_key: unit,
                module_path: "module".into(),
                name: "used".into(),
            },
            LookupKey::Name {
                unit_key: unit,
                module_path: "module".into(),
                namespace: "type".into(),
                name: "used".into(),
            },
            LookupKey::BindingSubject {
                unit_key: unit,
                subject: "module".into(),
                namespace: "type".into(),
            },
            LookupKey::Rankless {
                unit_key: unit,
                module_path: "module".into(),
                namespace: "type".into(),
                name: "used".into(),
            },
            LookupKey::DiagnosticMacro {
                unit_key: unit,
                module_path: "module".into(),
                namespace: "macro".into(),
                name: "used".into(),
            },
            LookupKey::ConflictDeclaration {
                unit_key: unit,
                module_path: "module".into(),
                namespace: "type".into(),
                name: "used".into(),
            },
        ];
        let readers = [
            Reader::CrateName,
            Reader::SurfaceBindings,
            Reader::SurfaceAliases,
            Reader::SurfaceLookup,
            Reader::GapNames,
            Reader::Unproven,
            Reader::Ambiguity,
            Reader::ForeignConflict,
        ];
        let original: Vec<_> = keys
            .into_iter()
            .zip(readers)
            .enumerate()
            .flat_map(|(i, (key, reader))| evidence(reader, vec![(key, [i as u8; 32])]))
            .collect();
        let (arena, digest) = ForeignEvidenceArena::build(&original).unwrap();
        for proof in &original {
            let restored = arena
                .witness(unit, proof.reader, &proof.digest, None)
                .unwrap();
            assert_eq!(restored.keys, proof.keys);
            assert_eq!(restored.key_digests, proof.key_digests);
            assert_eq!(restored.digest, proof.digest);
        }
        assert_eq!(
            arena.ranges.len(),
            4,
            "repeated module/name strings share backing across keys and footprints"
        );
        assert_eq!(ForeignEvidenceArena::build(&original).unwrap().1, digest);
        let mut reversed = original.clone();
        reversed.reverse();
        assert_eq!(ForeignEvidenceArena::build(&reversed).unwrap().1, digest);
        let proof = original
            .iter()
            .find(|p| p.reader == Reader::Unproven)
            .unwrap();
        let changes = SummaryChanges {
            buckets: vec![("bindings".into(), "module".into(), "used".into())],
        };
        let selected = arena
            .witness(unit, proof.reader, &proof.digest, Some(&changes))
            .unwrap();
        let expected = evidence(
            proof.reader,
            proof
                .keys
                .iter()
                .zip(&proof.key_digests)
                .filter(|(key, _)| changes.intersects(proof.reader.footprint(key).as_ref()))
                .map(|(key, digest)| (key.clone(), *digest))
                .collect(),
        );
        assert_eq!(selected.keys, expected[0].keys);
        assert_eq!(selected.key_digests, expected[0].key_digests);
        assert_eq!(selected.digest, expected[0].digest);
        assert!(!arena.disjoint(unit, proof.reader, &proof.digest, &changes));
        assert!(arena.witness(unit, proof.reader, &[99; 32], None).is_none());
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13317: cold reload decoded every footprint before pruning unchanged reader groups"
    )]
    fn persisted_footprint_sql_matches_rust_predicate() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE rust_frontier_footprints_v2(reader_id INTEGER,family TEXT,module_any INTEGER,module_path TEXT,name_any INTEGER,name TEXT,PRIMARY KEY(reader_id,family,module_any,module_path,name_any,name)) WITHOUT ROWID",
        ).unwrap();
        let footprints = [
            Footprint {
                families: &["exports", "bindings"],
                module: Some("module".into()),
                name: Some("old".into()),
            },
            Footprint {
                families: &["exports"],
                module: None,
                name: Some("old".into()),
            },
            Footprint {
                families: &["bindings"],
                module: Some("module".into()),
                name: None,
            },
            Footprint {
                families: &["crate_name"],
                module: None,
                name: None,
            },
            Footprint {
                families: &["exports"],
                module: Some("".into()),
                name: Some("".into()),
            },
        ];
        let cases = [
            ("body", vec![]),
            (
                "rename",
                vec![
                    ("exports", "module", "old"),
                    ("exports", "module", "renamed"),
                ],
            ),
            ("real conflict", vec![("bindings", "module", "old")]),
            ("other module", vec![("exports", "elsewhere", "old")]),
            ("whole name set", vec![("exports", "module", "")]),
            ("root", vec![("exports", "", "")]),
            ("crate name", vec![("crate_name", "", "")]),
        ];
        for (id, footprint) in footprints.iter().enumerate() {
            for family in footprint.families {
                conn.execute(
                    "INSERT INTO rust_frontier_footprints_v2 VALUES(?1,?2,?3,?4,?5,?6)",
                    rusqlite::params![
                        id as i64,
                        family,
                        footprint.module.is_none(),
                        footprint.module.as_deref().unwrap_or(""),
                        footprint.name.is_none(),
                        footprint.name.as_deref().unwrap_or("")
                    ],
                )
                .unwrap();
            }
            for (case, rows) in &cases {
                let changes = SummaryChanges {
                    buckets: rows
                        .iter()
                        .map(|(f, m, n)| (f.to_string(), m.to_string(), n.to_string()))
                        .collect(),
                };
                let expected = changes.intersects(Some(footprint));
                let actual = conn
                    .prepare_cached(
                        crate::analyzer::store::rust_frontier_evidence::CONFLICTING_FOOTPRINT_SQL,
                    )
                    .unwrap()
                    .exists(rusqlite::params![
                        id as i64,
                        serde_json::to_string(&changes).unwrap()
                    ])
                    .unwrap();
                assert_eq!(actual, expected, "{case}: {footprint:?}");
            }
        }
    }
}

#[cfg(test)]
mod normalized_body_projection_oracle {
    use super::*;
    use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
    #[test]
    #[ignore = "requires retained corpus databases and BIFROST_FOREIGN_FAMILY_PROBE manifest"]
    fn normalized_foreign_visible_body_probe() {
        let manifest: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                std::env::var("BIFROST_FOREIGN_FAMILY_PROBE").expect("probe manifest"),
            )
            .unwrap(),
        )
        .unwrap();
        for case in manifest.as_array().unwrap() {
            let label = case["corpus"].as_str().unwrap();
            let old = case["old"].as_i64().unwrap();
            let new = case["new"].as_i64().unwrap();
            let conn = Connection::open_with_flags(
                case["database"].as_str().unwrap(),
                OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
            conn.execute_batch("CREATE TEMP TABLE cr_foreign(crate_key BLOB PRIMARY KEY,topology_id INTEGER,crate_name TEXT); CREATE TEMP TABLE cr_foreign_summary(crate_key BLOB PRIMARY KEY,summary_id INTEGER); CREATE TEMP TABLE cr_capture_keys(ordinal INTEGER PRIMARY KEY,crate_key BLOB NOT NULL,kind TEXT NOT NULL,path TEXT NOT NULL,namespace TEXT NOT NULL,name TEXT NOT NULL) STRICT; CREATE INDEX cr_capture_keys_kind ON cr_capture_keys(kind,ordinal); CREATE TEMP TABLE cr_identity(crate_key BLOB PRIMARY KEY);").unwrap();
            let provider: [u8; 32] = conn
                .query_row(
                    "SELECT crate_key FROM rust_crate_topologies WHERE topology_id=?1",
                    [old],
                    |row| row.get(0),
                )
                .unwrap();
            // The provider identity is the summary digest of the publication
            // made from each topology. The snapshot is the instant the new
            // topology's publication became live.
            let old_digest: SummaryDigest = conn
                .query_row(
                    "SELECT s.summary_digest FROM resolution_unit_summaries s WHERE s.summary_id=(SELECT min(summary_id) FROM rust_resolution_unit_summary_versions WHERE topology_id=?1)",
                    [old],
                    |row| row.get(0),
                )
                .unwrap();
            let snapshot = conn
                .query_row(
                    "SELECT workspace_id,generation,valid_from FROM rust_resolution_unit_summary_versions WHERE topology_id=?1 ORDER BY valid_from LIMIT 1",
                    [new],
                    |row| {
                        Ok(crate::analyzer::store::WorkspaceSnapshotId {
                            workspace_id: crate::analyzer::store::WorkspaceId(row.get(0)?),
                            lang: "rust".into(),
                            generation: crate::analyzer::store::GenerationId::from_persisted(
                                row.get(1)?,
                            ),
                            revision: row.get(2)?,
                        })
                    },
                )
                .unwrap();
            let evidence=conn.prepare("SELECT f.consumer_unit,r.reader,r.expected_digest,json(r.keys) FROM rust_content_frontiers f JOIN rust_frontier_providers p USING(frontier_id) JOIN rust_frontier_readers r USING(provider_id) WHERE p.provider_unit=?1 AND p.captured_publication_digest=?2 ORDER BY r.reader,f.consumer_unit")
                .unwrap().query_map(params![provider,old_digest],|row|Ok((row.get::<_,[u8;32]>(0)?,row.get::<_,String>(1)?,row.get::<_,[u8;32]>(2)?,row.get::<_,String>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            type CapturedConsumer = ([u8; 32], WitnessEvidence, [u8; 32]);
            let mut groups: BTreeMap<Reader, Vec<CapturedConsumer>> = BTreeMap::new();
            for (consumer, name, expected, keys) in evidence {
                let reader = *Reader::ALL.iter().find(|r| r.as_str() == name).unwrap();
                let proof = crate::analyzer::store::rust_frontier_evidence::decode_keys(
                    provider, reader, &keys,
                )
                .unwrap();
                assert_eq!(proof.digest, expected, "persisted key proof root");
                groups
                    .entry(reader)
                    .or_default()
                    .push((consumer, proof, expected));
            }
            let mut total_changed = 0;
            let mut total_unknown = 0;
            let mut total_bad_old = 0;
            let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
            let changes = SummaryChangeMemo::new(&owner);
            assert!(
                provider_captures_unchanged(
                    &conn,
                    &snapshot,
                    provider,
                    old_digest,
                    new,
                    &changes,
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
                "global provider capture comparison must be empty for {label}"
            );
            for (reader, records) in groups {
                let keys = records
                    .iter()
                    .flat_map(|(_, p, _)| p.keys.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>();
                let mut raw = Vec::new();
                for topo in [old, new] {
                    conn.execute_batch("DELETE FROM cr_foreign; DELETE FROM cr_foreign_summary; DELETE FROM cr_identity;").unwrap();
                    let summary:Option<i64>=conn.query_row("SELECT summary_id FROM rust_resolution_unit_summary_versions WHERE topology_id=?1 ORDER BY valid_from LIMIT 1",[topo],|row|row.get(0)).optional().unwrap();
                    conn.execute(
                        "INSERT INTO cr_foreign VALUES(?1,?2,'provider')",
                        params![provider, topo],
                    )
                    .unwrap();
                    if let Some(summary) = summary {
                        conn.execute(
                            "INSERT INTO cr_foreign_summary VALUES(?1,?2)",
                            params![provider, summary],
                        )
                        .unwrap();
                    }
                    // Raw capture is consumer-independent; normalization below
                    // uses EACH actual consumer identity, never a sentinel.
                    conn.execute("INSERT INTO cr_identity VALUES(?1)", [records[0].0])
                        .unwrap();
                    raw.push(capture_raw(
                        &conn,
                        reader,
                        &keys,
                        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                        &crate::CancellationToken::default(),
                    ));
                }
                let (Ok((before, brows)), Ok((after, arows))) = (&raw[0], &raw[1]) else {
                    eprintln!(
                        "FEASIBILITY {label} {} UNKNOWN old={:?} new={:?}",
                        reader.as_str(),
                        raw[0].as_ref().err(),
                        raw[1].as_ref().err()
                    );
                    total_unknown += records.len();
                    continue;
                };
                let mut changed = 0;
                let mut bad_old = 0;
                for (consumer, proof, expected) in &records {
                    let select = |rows: &Vec<KeyCapture>| {
                        rows.iter()
                            .filter(|row| proof.keys.binary_search(&row.key).is_ok())
                            .cloned()
                            .collect::<Vec<_>>()
                    };
                    let norm_consumer = reader.uses_consumer_identity().then_some(*consumer);
                    let old_witness = normalize(reader, select(before), norm_consumer).unwrap();
                    let new_witness = normalize(reader, select(after), norm_consumer).unwrap();
                    assert_eq!(old_witness.len(), 1);
                    assert_eq!(new_witness.len(), 1);
                    bad_old += usize::from(old_witness[0].digest != *expected);
                    changed += usize::from(old_witness[0].digest != new_witness[0].digest);
                }
                total_bad_old += bad_old;
                total_changed += changed;
                eprintln!(
                    "FEASIBILITY {label} {} consumers={} union_keys={} rows_old={} rows_new={} changed={} old_mismatch={}",
                    reader.as_str(),
                    records.len(),
                    keys.len(),
                    brows,
                    arows,
                    changed,
                    bad_old
                );
            }
            eprintln!(
                "FEASIBILITY {label} TOTAL changed={total_changed} unknown={total_unknown} old_mismatch={total_bad_old}"
            );
        }
    }
}

#[cfg(test)]
mod family_change_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::params;

    /// Every relation the change stream reads is filled in every column, BLOB
    /// columns included, and the stream runs over it: SQLite refuses to put a
    /// BLOB in `json_array`, so a payload column that is not hex-encoded fails
    /// here instead of on the first real publication that fills it. The tables
    /// are constraint-free copies of the production columns, so only the
    /// stream's own expressions decide the outcome.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn the_change_stream_runs_over_every_column_of_every_relation_it_reads() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let schema = store.read_conn().unwrap();
        let stream = SUMMARY_CHANGES_SQL.as_str();
        let mut tables = BTreeSet::new();
        for part in stream.split("main.").skip(1) {
            let name: String = part
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            tables.insert(name);
        }
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
        // The stream's own helper functions are registered on production
        // connections; borrow them from the store's registration.
        crate::analyzer::store::resolution_lexical::register_resolution_identity_functions(&conn)
            .unwrap();
        // Relations the shared integrity predicate names without the schema prefix.
        for name in [
            "resolution_unit_summaries",
            "resolution_unit_summary_members",
            "resolution_unit_summary_exports",
            "resolution_unit_summary_imports",
            "resolution_unit_summary_consumed_units",
            "rust_resolution_unit_summary_walk_state",
            "resolution_producer_epochs",
        ] {
            tables.insert(name.to_owned());
        }
        for table in &tables {
            let columns = schema
                .prepare(&format!(
                    "SELECT name,type FROM pragma_table_xinfo('{table}')"
                ))
                .unwrap()
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(!columns.is_empty(), "stream reads unknown relation {table}");
            conn.execute_batch(&format!(
                "CREATE TABLE {table}({})",
                columns
                    .iter()
                    .map(|(name, kind)| format!("{name} {kind}"))
                    .collect::<Vec<_>>()
                    .join(",")
            ))
            .unwrap();
            if table == "resolution_producer_epochs" || table == "resolution_unit_summaries" {
                continue;
            }
            for summary in [1, 2] {
                let values = columns
                    .iter()
                    .map(
                        |(name, kind)| match (name.as_str(), kind.to_ascii_uppercase().as_str()) {
                            ("summary_id", _) => summary.to_string(),
                            (_, "BLOB") => "zeroblob(32)".to_owned(),
                            (_, "INTEGER") => "1".to_owned(),
                            _ => "'x'".to_owned(),
                        },
                    )
                    .collect::<Vec<_>>()
                    .join(",");
                conn.execute_batch(&format!("INSERT INTO {table} VALUES({values})"))
                    .unwrap();
            }
        }
        conn.execute_batch("INSERT INTO resolution_producer_epochs VALUES('rust','test')")
            .unwrap();
        for (summary, digest) in [(1, [1u8; 32]), (2, [2u8; 32])] {
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,member_count,export_count,import_count,output_digest,publication_state,interface_digest,consumed_count)
                 VALUES(?1,'rust','rust_crate',zeroblob(32),?2,'test',?3,1,1,1,1,zeroblob(32),'complete',zeroblob(32),1)",
                params![summary, digest.as_slice(), super::super::super::derivation_identity().as_slice()],
            )
            .unwrap();
        }
        let changes = summary_changes(&conn, SummaryDigest([1; 32]), SummaryDigest([2; 32]))
            .expect("every payload column encodes as JSON")
            .expect("both publications are available and intact");
        assert!(
            serde_json::to_string(&changes).unwrap().contains("buckets"),
            "the stream produced a change packet"
        );
    }

    /// Summary relations a foreign reader reads must be in the change stream:
    /// a reader that reads a table the stream never compares would let an
    /// unchanged-looking provider prune its consumers while the rows moved.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn every_summary_relation_a_foreign_reader_reads_is_in_the_change_stream() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let tables = store
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT name FROM sqlite_master WHERE type='table' AND
                      (name LIKE '%resolution_unit_summar%' OR name IN
                       ('rust_summary_inventory_seals','rust_summary_inventory_name_coverage'))",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        let stream = SUMMARY_CHANGES_SQL.as_str();
        let mentions = |sql: &str, table: &str| {
            sql.match_indices(table).any(|(at, _)| {
                let word =
                    |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
                !word(sql[..at].chars().next_back())
                    && !word(sql[at + table.len()..].chars().next())
            })
        };
        let mut missing = BTreeMap::<&str, Vec<&str>>::new();
        let mut read = BTreeSet::new();
        for reader in Reader::ALL {
            let lookup = reader.lookup_sql();
            for table in &tables {
                if mentions(lookup, table) {
                    read.insert(table.as_str());
                    if !mentions(stream, table) {
                        missing
                            .entry(table.as_str())
                            .or_default()
                            .push(reader.as_str());
                    }
                }
            }
        }
        assert!(
            read.contains("rust_resolution_unit_summary_exports")
                && read.contains("rust_resolution_unit_summary_gaps")
                && read.contains("rust_summary_inventory_seals")
                && read.contains("rust_summary_inventory_name_coverage"),
            "the census must see the readers' summary relations: {read:?}"
        );
        assert!(missing.is_empty(), "unstreamed relations: {missing:#?}");
    }

    #[test]
    #[hardwon("#13317: interface equality omitted capture multiplicity and inventory presence")]
    fn family_certificates_preserve_multiplicity_presence_and_unknown_publications() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../bifrost-core/migrations/cache/current-schema.sql"
        )))
        .unwrap();
        // These are immutable-publication boundary fixtures. They deliberately
        // omit workspace history and declaration files, which the capture does
        // not read; all compared tables retain their production schema/checks.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let workspace = "a".repeat(64);
        conn.execute_batch(crate::analyzer::store::rust_unit_summaries::STAGE_SCHEMA_SQL)
            .unwrap();
        for id in [7i64, 9] {
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
              producer_epoch,derivation_identity,complete,output_digest,publication_state,interface_digest,consumed_count)
              VALUES(?1,'rust','rust_crate',zeroblob(32),?2,'test',?3,1,zeroblob(32),'complete',zeroblob(32),0)",
              params![id,[id as u8;32].as_slice(),super::super::super::derivation_identity().as_slice()]).unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [id],
            )
            .unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_contexts VALUES(?1,'lib','dep','2021','std',jsonb('[]'),1,0,1)",[id]).unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_reads VALUES(?1,0,'context_publication',zeroblob(32),?2)",
              params![id,[id as u8;32].as_slice()]).unwrap();
            conn.execute("INSERT INTO rust_summary_inventory_seals VALUES(?1)", [id])
                .unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed) VALUES(?1,0,'crate','module',1)", [id]).unwrap();
            conn.execute(
                "INSERT INTO rust_summary_inventory_name_coverage VALUES(?1,0,'type','Item',1,1)",
                [id],
            )
            .unwrap();
            // Revision 9 supersedes 7, so only one version of the unit is open.
            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id)
              VALUES(?1,'rust',0,zeroblob(32),?2,?3,?2)",params![workspace,id,(id==7).then_some(9)]).unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id)
              VALUES(?1,'rust',0,zeroblob(32),?2,?2,?2)",params![workspace,id]).unwrap();
        }
        conn.execute(
            "INSERT INTO resolution_producer_epochs VALUES('rust','test')",
            [],
        )
        .unwrap();
        let snapshot = crate::analyzer::store::WorkspaceSnapshotId {
            workspace_id: crate::analyzer::store::WorkspaceId(workspace.clone()),
            lang: "rust".into(),
            generation: crate::analyzer::store::GenerationId::from_persisted(0),
            revision: 100,
        };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let item = json!({"reason":"UnsupportedMacroGeneratedModule","kind":"macro_invocation","unit_key":"00".repeat(32),"namespace":"value","name":"generated","member_blob":7,"invocation_occurrence":9});
        let mut absent = item.clone();
        absent.as_object_mut().unwrap().remove("member_blob");
        let mut null = item.clone();
        null["member_blob"] = Value::Null;
        let mut coordinate = item.clone();
        coordinate["member_blob"] = json!(11);
        for (label, before, after, equal) in [
            (
                "identical body",
                vec![item.clone()],
                vec![item.clone()],
                true,
            ),
            (
                "duplicate",
                vec![item.clone()],
                vec![item.clone(), item.clone()],
                false,
            ),
            ("absent versus null", vec![absent], vec![null], false),
            (
                "own-unit coordinate",
                vec![item.clone()],
                vec![coordinate],
                false,
            ),
            ("removed inventory", vec![item.clone()], vec![], false),
        ] {
            for (id, evidence) in [(7, before), (9, after)] {
                let detail = json!({"evidence":evidence}).to_string();
                conn.execute("INSERT OR REPLACE INTO rust_resolution_unit_summary_gaps VALUES(?1,'open_export_inventory','crate',jsonb(?2))",params![id,detail]).unwrap();
            }
            let changes = SummaryChangeMemo::new(&owner);
            let certified = provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &changes,
                &crate::CancellationToken::default(),
            )
            .unwrap();
            assert_eq!(certified, equal, "{label}");
        }

        let certify = || {
            provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &SummaryChangeMemo::new(&owner),
                &crate::CancellationToken::default(),
            )
            .unwrap()
        };
        conn.execute("DELETE FROM rust_resolution_unit_summary_gaps", [])
            .unwrap();
        assert!(
            certify(),
            "equal sealed obligations certify without context topologies"
        );
        for (sql, label) in [
            (
                "DELETE FROM rust_summary_inventory_seals WHERE summary_id=7",
                "old seal",
            ),
            (
                "DELETE FROM rust_summary_inventory_seals WHERE summary_id=9",
                "new seal",
            ),
            (
                "INSERT INTO rust_resolution_unit_summary_gaps VALUES(9,'open_export_inventory','crate',jsonb('{}'))",
                "gap",
            ),
            (
                "UPDATE rust_summary_inventory_name_coverage SET explicit_target_occurrences=2 WHERE summary_id=9",
                "coverage count",
            ),
            (
                "UPDATE rust_summary_inventory_name_coverage SET complete=0 WHERE summary_id=9",
                "coverage completeness",
            ),
            (
                "DELETE FROM rust_summary_inventory_name_coverage WHERE summary_id=9",
                "missing coverage row",
            ),
        ] {
            conn.execute_batch("SAVEPOINT obligation").unwrap();
            assert_eq!(conn.execute(sql, []).unwrap(), 1);
            assert!(
                !certify(),
                "{label} must refuse an equal-interface certificate"
            );
            conn.execute_batch("ROLLBACK TO obligation; RELEASE obligation")
                .unwrap();
        }
        conn.execute_batch(
            "SAVEPOINT empty_owner; DELETE FROM rust_summary_inventory_name_coverage",
        )
        .unwrap();
        assert!(certify(), "equal empty owners certify");
        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_binding_owners WHERE summary_id=9",
            [],
        )
        .unwrap();
        assert!(!certify(), "a missing empty owner changes the obligations");
        conn.execute_batch("ROLLBACK TO empty_owner; RELEASE empty_owner")
            .unwrap();
        // Per-key replay can also prune disjoint changes without a family certificate.
        // It must see exact name obligations and refuse a diff if either seal is absent.
        let diff =
            || summary_changes(&conn, SummaryDigest([7; 32]), SummaryDigest([9; 32])).unwrap();
        conn.execute_batch("SAVEPOINT replay_coverage;
            UPDATE rust_summary_inventory_name_coverage SET explicit_target_occurrences=2 WHERE summary_id=9").unwrap();
        let key = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };
        assert!(
            diff()
                .unwrap()
                .intersects(Reader::BindingOpen.footprint(&key).as_ref())
        );
        conn.execute(
            "DELETE FROM rust_summary_inventory_seals WHERE summary_id=9",
            [],
        )
        .unwrap();
        assert!(
            diff().is_none(),
            "unsealed publications require full verification"
        );
        conn.execute_batch("ROLLBACK TO replay_coverage; RELEASE replay_coverage")
            .unwrap();
        // A container can survive even when its binding owner and all of its
        // coverage are missing. BindingOpen reads presence for either kind.
        let orphaned = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate::orphaned".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };
        for kind in ["module", "enum"] {
            conn.execute_batch("SAVEPOINT orphaned_container;
                INSERT INTO resolution_unit_summary_containers VALUES (7,'crate::orphaned','crate'), (9,'crate::orphaned','crate');").unwrap();
            assert!(
                certify(),
                "equal publications without the container certify"
            );
            let footprint = Reader::BindingOpen.footprint(&orphaned);
            assert!(!diff().unwrap().intersects(footprint.as_ref()));
            conn.execute("INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind)
                          VALUES (9,'crate::orphaned',?1)", [kind]).unwrap();
            assert!(
                diff().unwrap().intersects(footprint.as_ref()),
                "{kind} presence must invalidate exact-name replay"
            );
            assert!(
                summary_obligations_differ(&conn, 7, 9).unwrap(),
                "{kind} presence must change the independent obligation comparison"
            );
            assert!(
                !certify(),
                "{kind} presence must refuse an equal-interface certificate"
            );
            conn.execute_batch("ROLLBACK TO orphaned_container; RELEASE orphaned_container")
                .unwrap();
        }
        // Restore the last loop case (a removed inventory) for the sections below.
        for (id, evidence) in [(7, vec![item.clone()]), (9, vec![])] {
            let detail = json!({"evidence":evidence}).to_string();
            conn.execute("DELETE FROM rust_crate_gaps WHERE topology_id=?1", [id])
                .unwrap();
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1",
                [id],
            )
            .unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(?1,'open_export_inventory','crate',jsonb(?2))",params![id,detail]).unwrap();
        }

        // These compare whole provider domains, unlike point-only surface
        // queries. Constant two-row selections may get automatic indexes;
        // source domains must still seek the old/new immutable publications.
        use crate::analyzer::store::planner_statistics::pinned_plans::{
            PinnedQuery, explain_pin, pinned_queries,
        };
        use rusqlite::types::Value as SqlValue;
        let topology_pin = pinned_queries()
            .into_iter()
            .find(|pin| pin.name == "rust_foreign_summary_diff")
            .expect("registered provider summary difference");
        let mut obligation_pin = pinned_queries()
            .into_iter()
            .find(|pin| pin.name == "rust_foreign_summary_obligations")
            .expect("registered provider inventory obligation difference");
        obligation_pin.params = vec![SqlValue::Integer(7), SqlValue::Integer(9)];
        let pins = pinned_queries()
            .into_iter()
            .filter(|pin| pin.name.starts_with("rust_foreign_family_diff_"))
            .collect::<Vec<_>>();
        assert_eq!(pins.len(), Reader::ALL.len());
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = explain_pin(&conn, &obligation_pin);
            for seek in [
                "rust_summary_inventory_seals USING INTEGER PRIMARY KEY",
                "rust_resolution_unit_summary_gaps USING PRIMARY KEY (summary_id=?",
                "rust_summary_module_owner (summary_id=?)",
                "SEARCH c USING PRIMARY KEY (summary_id=? AND owner_handle=?)",
            ] {
                assert_eq!(
                    plan.iter().filter(|line| line.contains(seek)).count(),
                    2,
                    "{state:?}: expected one seek per publication for {seek}: {plan:?}"
                );
            }
            assert_eq!(
                plan.iter()
                    .filter(|line| line.starts_with("SEARCH container ")
                        && line.contains("(summary_id=?)"))
                    .count(),
                2,
                "{state:?}: container presence must seek each publication: {plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("AUTOMATIC")
                    || (line.starts_with("SCAN ")
                        && !["SCAN CONSTANT ROW", "SCAN old_rows", "SCAN new_rows"]
                            .contains(&line.as_str())
                        && !line.starts_with("SCAN (subquery"))),
                "{state:?}: {plan:?}"
            );
            let topology_pin = PinnedQuery {
                name: topology_pin.name.clone(),
                sql: topology_pin.sql.clone(),
                params: vec![
                    SqlValue::Blob(vec![7; 32]),
                    SqlValue::Blob(vec![9; 32]),
                    SqlValue::Blob(super::super::super::derivation_identity().to_vec()),
                ],
            };
            let topology_plan = explain_pin(&conn, &topology_pin);
            // Every provider source table is read by summary id seeks from the
            // two selected publications; only the query's own CTEs are scanned.
            const OWN_RELATIONS: [&str; 9] = [
                "SCAN CONSTANT ROW",
                "SCAN eligible",
                "SCAN old_identity",
                "SCAN new_identity",
                "SCAN rows",
                "SCAN old_rows",
                "SCAN new_rows",
                "SCAN removed",
                "SCAN added",
            ];
            assert!(
                topology_plan
                    .iter()
                    .any(|step| step.starts_with("SEARCH t USING PRIMARY KEY (summary_id=?)"))
                    && topology_plan
                        .iter()
                        .filter(|step| step.starts_with("SCAN "))
                        .all(|step| {
                            OWN_RELATIONS.contains(&step.as_str())
                                || step.starts_with("SCAN (subquery")
                        }),
                "{state:?}: provider source differences must seek exactly the old/new publication: {topology_plan:?}"
            );
            for original in &pins {
                let pin = PinnedQuery {
                    name: original.name.clone(),
                    sql: original.sql.clone(),
                    params: vec![
                        SqlValue::Null,
                        SqlValue::Text(super::super::shared_capture_surface().as_str().into()),
                        SqlValue::Blob(vec![0; 32]),
                        SqlValue::Integer(7),
                        SqlValue::Integer(9),
                    ],
                };
                let plan = explain_pin(&conn, &pin);
                for table in [
                    "rust_resolution_unit_summary_exports",
                    "rust_resolution_unit_summary_generated_names",
                    "rust_resolution_unit_summary_gaps",
                    "rust_resolution_unit_summary_binding_owners",
                    "rust_resolution_unit_summary_binding_names",
                    // Each selector seeks its change buckets by key.
                    "rust_family_change_buckets",
                ] {
                    assert!(
                        !plan
                            .iter()
                            .any(|step| step.starts_with(&format!("SCAN {table}"))),
                        "{state:?} {} scans a provider source: {plan:?}",
                        pin.name
                    );
                }
            }
        }
        // Hostile metadata: the original independent Pending projection lost
        // an inventory above, but its stored reader is relabelled as the known
        // CrateName family. Provider certification must ignore that census.
        conn.execute_batch("INSERT INTO rust_content_frontiers(frontier_id,workspace_id,generation,consumer_unit,topology_id,raw_input,content_key,derivation_identity,captured_identities_digest,provider_count,reader_count,key_count,footprint_count)
            VALUES(1,'fixture',0,zeroblob(32),7,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,1,1,0);").unwrap();
        conn.execute("INSERT INTO rust_frontier_providers(provider_id,frontier_id,provider_unit,captured_publication_digest,availability,read_kind) VALUES(1,1,zeroblob(32),?1,'present','closure_bindings')",[[7u8;32].as_slice()]).unwrap();
        conn.execute("INSERT INTO rust_frontier_readers(reader_id,provider_id,reader,expected_digest,key_count,footprint_complete,keys) VALUES(1,1,?1,zeroblob(32),1,0,jsonb('[]'))",[Reader::Pending.as_str()]).unwrap();
        conn.execute(
            "UPDATE rust_frontier_readers SET reader=?1 WHERE reader_id=1",
            [Reader::CrateName.as_str()],
        )
        .unwrap();
        assert!(
            !provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &SummaryChangeMemo::new(&owner),
                &crate::CancellationToken::default()
            )
            .unwrap(),
            "known-family relabelling cannot hide an independent changed projection"
        );
        conn.execute("DELETE FROM rust_frontier_readers WHERE reader_id=1", [])
            .unwrap();
        for (old, new) in [([8; 32], 9), ([7; 32], 11)] {
            assert!(
                !provider_captures_unchanged(
                    &conn,
                    &snapshot,
                    [0; 32],
                    SummaryDigest(old),
                    new,
                    &SummaryChangeMemo::new(&owner),
                    &crate::CancellationToken::default()
                )
                .unwrap()
            );
        }
        // The header update invalidates the walk recipe. Restore it so this
        // control refuses specifically because the consumed count is unknown.
        conn.execute_batch(
            "UPDATE resolution_unit_summaries SET consumed_count=NULL WHERE summary_id=7;
             INSERT INTO rust_resolution_unit_summary_walk_state VALUES(7,0,0,0);",
        )
        .unwrap();
        assert!(
            !provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &SummaryChangeMemo::new(&owner),
                &crate::CancellationToken::default()
            )
            .unwrap(),
            "unknown completeness is not an empty proof"
        );
        conn.execute_batch(
            "UPDATE resolution_unit_summaries SET consumed_count=0 WHERE summary_id=7;
             INSERT INTO rust_resolution_unit_summary_walk_state VALUES(7,0,0,0);",
        )
        .unwrap();
        let tiny = RetentionBudget::for_test_capacity(1);
        assert!(
            !provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &SummaryChangeMemo::new(&tiny),
                &crate::CancellationToken::default()
            )
            .unwrap(),
            "refused change data retains verification"
        );
        conn.execute(
            "DELETE FROM rust_resolution_unit_summary_versions WHERE topology_id=9",
            [],
        )
        .unwrap();
        assert!(
            !provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &SummaryChangeMemo::new(&owner),
                &crate::CancellationToken::default()
            )
            .unwrap(),
            "an evicted current publication is not an empty proof"
        );
        conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id) VALUES(?1,'rust',0,zeroblob(32),9,9,9)",[&workspace]).unwrap();
        conn.execute(
            "DELETE FROM resolution_unit_summaries WHERE summary_id=7",
            [],
        )
        .unwrap();
        assert!(
            !provider_captures_unchanged(
                &conn,
                &snapshot,
                [0; 32],
                SummaryDigest([7; 32]),
                9,
                &SummaryChangeMemo::new(&owner),
                &crate::CancellationToken::default()
            )
            .unwrap(),
            "missing header cannot certify an orphaned publication"
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn family_sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    static NAMES: std::sync::LazyLock<BTreeMap<Reader, String>> = std::sync::LazyLock::new(|| {
        Reader::ALL
            .iter()
            .map(|&reader| {
                (
                    reader,
                    format!("rust_foreign_family_diff_{}", reader.as_str()),
                )
            })
            .collect()
    });
    Reader::ALL
        .iter()
        .map(|&reader| (NAMES[&reader].as_str(), reader.family_diff_sql(), 5))
        .chain([
            ("rust_foreign_summary_diff", SUMMARY_CHANGES_SQL.as_str(), 3),
            (
                "rust_foreign_summary_obligations",
                SUMMARY_OBLIGATIONS_SQL.as_str(),
                2,
            ),
        ])
        .collect()
}

const _: () = {
    let mut index = 0;
    while index < Reader::ALL.len() {
        assert!(Reader::ALL[index].family_index() == index);
        index += 1;
    }
};

/// The SQL predicate `validate_payload` ran per payload before the check moved
/// into Rust (`Reader::validate_rows`), kept as a test-only oracle: both must
/// agree on every crafted payload.
#[cfg(test)]
mod payload_check_differential_tests {
    use super::*;
    use rusqlite::OptionalExtension;

    fn oracle_flags(conn: &Connection, reader: Reader, payload: &Value) -> bool {
        let mut mismatches = vec![
            "COALESCE(json_type(value,'$[1]'),'missing') NOT IN ('integer','true','false')"
                .to_string(),
        ];
        for (_, kind, index, condition) in reader.execution_positions() {
            if matches!(kind, ExecutionKind::Integer) {
                let wrong = format!(
                    "json_type(value,'$[2][{index}]') NOT IN ('integer','true','false','null')"
                );
                mismatches.push(match condition {
                    Some(condition) => format!("({} AND {wrong})", condition.sql()),
                    None => format!("({wrong})"),
                });
            }
        }
        let sql = format!(
            "SELECT json(value) FROM jsonb_each(jsonb(?1)) WHERE {} LIMIT 1",
            mismatches.join(" OR ")
        );
        conn.prepare(&sql)
            .unwrap()
            .query_row([payload.to_string()], |row| row.get::<_, String>(0))
            .optional()
            .unwrap()
            .is_some()
    }

    #[test]
    fn rust_payload_check_agrees_with_the_sql_predicate_for_every_reader() {
        let conn = Connection::open_in_memory().unwrap();
        let hex = "07".repeat(32);
        let kinds: Vec<Option<Value>> = KeyKind::ALL
            .iter()
            .map(|kind| Some(json!(kind.as_str())))
            .chain([
                Some(json!("other")),
                Some(Value::Null),
                Some(json!(5)),
                Some(json!(true)),
                Some(json!(["x"])),
                None,
            ])
            .collect();
        // None is a missing position; the rest are present values.
        let values: Vec<Option<Value>> = [
            json!(7),
            json!(0),
            json!(true),
            json!(false),
            Value::Null,
            json!(1.5),
            json!(1.0),
            json!(1e20),
            json!("7"),
            json!(""),
            json!([7]),
            json!({"a": 7}),
            json!(u64::MAX),
            json!(i64::MIN),
            json!(i64::MAX),
        ]
        .into_iter()
        .map(Some)
        .chain([None])
        .collect();
        let mut agreed = 0;
        let mut flagged = 0;
        for reader in Reader::ALL.iter().copied() {
            let positions = reader.execution_positions();
            let width = positions.iter().map(|p| p.2 + 1).max().unwrap_or(0);
            for (_, _, index, _) in &positions {
                for kind in &kinds {
                    for value in &values {
                        let key = match kind {
                            Some(kind) => json!([hex, kind, "p", "ns", "n"]),
                            None => json!([hex]),
                        };
                        let mut execution: Vec<Value> = vec![json!(7); width];
                        match value {
                            Some(value) => execution[*index] = value.clone(),
                            None => execution.truncate(*index),
                        }
                        let payload = Value::Array(vec![
                            json!([key.clone(), true, execution.clone()]),
                            json!([key, false, []]),
                        ]);
                        let sql = oracle_flags(&conn, reader, &payload);
                        let rust = reader.validate_rows(payload.as_array().unwrap()).is_err();
                        assert_eq!(sql, rust, "{reader:?} index {index} {kind:?} {value:?}");
                        agreed += 1;
                        flagged += usize::from(rust);
                    }
                }
            }
            // Non-array and absent executions, key shapes, and the hit flag.
            for execution in [
                Some(json!(5)),
                Some(Value::Null),
                Some(json!({"0": "x"})),
                None,
            ] {
                for key in [json!([hex, "name"]), json!(null), json!([hex, "subject"])] {
                    let row = match &execution {
                        Some(execution) => json!([key, true, execution]),
                        None => json!([key, true]),
                    };
                    let payload = json!([row]);
                    assert_eq!(
                        oracle_flags(&conn, reader, &payload),
                        reader.validate_rows(payload.as_array().unwrap()).is_err(),
                        "{reader:?} {payload}"
                    );
                }
            }
            for flag in [
                Some(json!(true)),
                Some(json!(false)),
                Some(json!(1)),
                Some(json!(0)),
                Some(Value::Null),
                Some(json!("1")),
                Some(json!(1.5)),
                Some(json!(u64::MAX)),
                None,
            ] {
                let row = match flag {
                    Some(flag) => json!([[hex, "name", "p", "ns", "n"], flag, []]),
                    None => json!([[hex, "name", "p", "ns", "n"]]),
                };
                let payload = json!([row]);
                assert_eq!(
                    oracle_flags(&conn, reader, &payload),
                    reader.validate_rows(payload.as_array().unwrap()).is_err(),
                    "{reader:?} {payload}"
                );
            }
        }
        assert!(agreed > 1000 && flagged > 100, "{agreed} {flagged}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: the type-only re-export capture dropped value routes from the shared steps the public surface reads (review of 5c2377c900 / d489ce3115)"
    )]
    fn reexport_steps_capture_value_routes_and_mark_type_routes() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let provider = [2_u8; 32];
        let target = [3_u8; 32];
        conn.execute(
            "INSERT INTO temp.cr_foreign_summary VALUES(?1, 20)",
            [provider.as_slice()],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));",
        )
        .unwrap();
        // A type re-export `pub use inner::Widget as Alias;` and a value
        // re-export `pub use inner::one as run;`, with their route rows.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name,declaration_kind,occurrences,surface)
             VALUES(20,'crate','type','Alias',1,'public',NULL,'reexport',?1,1,'crate::inner','Widget','struct',1,'test'),
                   (20,'crate','value','run',1,'public',NULL,'reexport',?1,1,'crate::inner','one','fn',1,'test')",
            [target.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_reexport_routes(summary_id,module_path,bound_name,target_unit_key,dependency_ordinal,target_module_path,target_name,visibility,restricted_module_path)
             VALUES(20,'crate','Alias',?1,0,'crate::inner','Widget','public',NULL),
                   (20,'crate','run',?1,0,'crate::inner','one','public',NULL)",
            [target.as_slice()],
        )
        .unwrap();
        let (captures, _) = capture_raw(
            &conn,
            Reader::ReexportSteps,
            &[LookupKey::Unit { unit_key: provider }],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let routes: BTreeMap<String, bool> = captures[0]
            .rows
            .iter()
            .map(|row| {
                let CanonicalValue::Text(bound) = &row.canonical[1] else {
                    panic!("bound name column: {:?}", row.canonical)
                };
                let CanonicalValue::Boolean(type_route) = row.canonical[5] else {
                    panic!("type_route column: {:?}", row.canonical)
                };
                (bound.clone(), type_route)
            })
            .collect();
        assert_eq!(
            routes,
            BTreeMap::from([("Alias".to_owned(), true), ("run".to_owned(), false)]),
            "value routes are captured for the public surface and marked for the impl chase"
        );
    }

    #[test]
    fn capture_lookup_temp_keys_matches_json_cte_for_every_reader() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        super::super::prepare_tables(&conn).unwrap();

        let consumer = [1_u8; 32];
        let provider = [2_u8; 32];
        let missing = [9_u8; 32];
        let target = [3_u8; 32];
        let target_hex = lower_hex_string(&target);

        conn.execute(
            "INSERT INTO temp.cr_identity VALUES(?1)",
            [consumer.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.cr_foreign VALUES(?1, 10, 'dep')",
            [provider.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.cr_foreign_summary VALUES(?1, 20)",
            [provider.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
             VALUES(20,'rust','rust_crate',?1,?1,'test',?1,1,'complete')",
            [provider.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
             VALUES(20,'lib','dep','2021','rust_2021',jsonb('[]'),1,0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind)
             VALUES(20,'crate','macro_use')",
            [],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));",
        )
        .unwrap();
        // Public type declaration, public macro declaration, and public reexport on 'test' surface.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name,declaration_kind,occurrences,surface)
             VALUES(20,'crate','type','Widget',1,'public',NULL,'declaration',NULL,NULL,NULL,NULL,'struct',1,'test'),
                   (20,'crate','macro','my_mac',1,'public',NULL,'declaration',NULL,NULL,NULL,NULL,'macro',1,'test'),
                   (20,'crate','type','Alias',1,'public',NULL,'reexport',?1,1,'crate::inner','Widget','struct',1,'test')",
            [target.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_reexport_routes(summary_id,module_path,bound_name,target_unit_key,dependency_ordinal,target_module_path,target_name,visibility,restricted_module_path)
             VALUES(20,'crate','Alias',?1,0,'crate::inner','Widget','public',NULL)",
            [target.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(summary_id,module_path,target_unit_key,dependency_ordinal,target_module_path,visibility,restricted_module_path)
             VALUES(20,'crate',?1,0,'crate::inner','public',NULL)",
            [target.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_reexport_routes(topology_id,module_path,bound_name,target_crate_key,target_module_path,target_name,visibility,restricted_module_path)
             VALUES(10,'crate','sub',?1,'crate::inner','self','public',NULL)",
            [target.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_reexport_routes(summary_id,module_path,bound_name,target_unit_key,target_module_path,target_name,visibility,restricted_module_path)
             VALUES(20,'crate','sub',?1,'crate::inner','self','public',NULL)",
            [target.as_slice()],
        )
        .unwrap();
        // Gaps covering SurfaceInventories, Ambiguity, BindingOpen, ForeignConflict, Uncertain, Pending, GapNames.
        let crate_gap_detail = json!({
            "evidence": [
                {
                    "subject_level": "binding",
                    "reason": "InconsistentPrecedence",
                    "namespace": "type",
                    "member_blob": 0,
                    "binder_scope": 0,
                    "targets": [{
                        "crate": target_hex,
                        "module": "crate::inner",
                        "name": "Widget",
                        "binding": {"origin": "declaration", "visibility": "public", "restriction": null}
                    }]
                },
                {
                    "subject_level": "binding",
                    "reason": "UnsupportedGlobConflictVisibility",
                    "namespace": "type",
                    "member_blob": 0,
                    "binder_scope": 0,
                    "targets": [{"crate": target_hex, "module": "crate::inner", "name": "Widget"}]
                },
                {
                    "subject_level": "binding",
                    "reason": "UnsupportedMacroGeneratedModule",
                    "unit_key": target_hex,
                    "member_blob": 0,
                    "invocation_occurrence": 1
                },
                {
                    "subject_level": "binding",
                    "reason": "CyclicExpansion",
                    "namespace": "type",
                    "boundary": "workspace_local",
                    "inventory": {"subject_level": "binding", "reason": "CyclicExpansion"}
                }
            ]
        })
        .to_string();
        conn.execute(
            "INSERT INTO rust_crate_gaps(topology_id,gap_kind,subject,detail)
             VALUES(10,'open_export_inventory','crate',jsonb(?1))",
            [&crate_gap_detail],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES(20,'open_export_inventory','crate',jsonb(?1))",
            [&crate_gap_detail],
        )
        .unwrap();
        // Generated names covering BindingMacro, AuthorityAlternatives, Ambiguity diagnostic_macro.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_generated_names(summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,restricted_module_path,module_item,name_occurrences)
             VALUES(20,'crate',0,1,1,'type','Gen','public',NULL,0,2)",
            [],
        )
        .unwrap();
        // Binding authority owners, alternatives, and blockers on summary 20 and topology 10.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,member_ordinal,native_scope,parent_owner_handle,closed)
             VALUES(20,0,'crate','module',0,0,NULL,1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_names(summary_id,owner_handle,namespace,name,complete)
             VALUES(20,0,'type','Widget',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,target_container_path,origin,target_form,target_member_ordinal,target_site,target_declaration_id,target_kind,target_namespace,target_origin,visibility,restricted_module_path,provider_form)
             VALUES(20,0,0,'type','Widget',?1,'crate','Widget',NULL,'declaration','local',0,1,1,'struct','type','declaration','public',NULL,'local')",
            [provider.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_declaration_id)
             VALUES(20,0,'type','','OpenBoundary','crate',?1,'crate','declaration',0,'local',0,1)",
            [provider.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_binding_owners(owner_id,topology_id,module_path,kind,rel_path,scope_identity,closed)
             VALUES(100,10,'crate','module','',zeroblob(0),1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_binding_names(owner_id,namespace,name,complete)
             VALUES(100,'type','Widget',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_binding_alternatives(alternative_id,owner_id,namespace,name,target_crate_key,target_module_path,target_name,origin,declaration_blob_id,declaration_site,visibility,provider_crate_key,provider_module_path,provider_rel_path,provider_scope_identity,owner_crate_key,target_kind,target_occurrences,target_form)
             VALUES(100,100,'type','Widget',?1,'crate','Widget','declaration',1,1,'public',?1,'crate','',zeroblob(0),?1,'struct',1,'local')",
            [provider.as_slice()],
        )
        .unwrap();

        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&conn);
            let mut checked = 0usize;
            for &reader in Reader::ALL {
                if reader == Reader::ImplDeclarationGroups {
                    continue;
                }
                let keys: Vec<LookupKey> = match reader {
                    Reader::CrateName
                    | Reader::Containers
                    | Reader::ReexportSteps
                    | Reader::GlobSteps
                    | Reader::MacroUse => vec![
                        LookupKey::Unit { unit_key: provider },
                        LookupKey::Unit { unit_key: missing },
                    ],
                    Reader::CanonicalDeclarations | Reader::SurfaceLookup => vec![
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::DependencyExports
                    | Reader::SurfaceBindings
                    | Reader::SurfaceGlobs
                    | Reader::SurfaceInventories
                    | Reader::BindingRoot
                    | Reader::BindingOpen
                    | Reader::AuthorityBlockers
                    | Reader::Pending => vec![
                        LookupKey::Module {
                            unit_key: provider,
                            module_path: "crate".into(),
                        },
                        LookupKey::Module {
                            unit_key: provider,
                            module_path: "crate::absent".into(),
                        },
                    ],
                    Reader::BindingForeign => vec![
                        LookupKey::Module {
                            unit_key: provider,
                            module_path: "crate".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::BindingMacro => vec![
                        LookupKey::Module {
                            unit_key: provider,
                            module_path: "crate".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Gen".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::Unproven => vec![
                        LookupKey::Rankless {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::Rankless {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::SurfaceAliases => vec![
                        LookupKey::Module {
                            unit_key: provider,
                            module_path: "crate".into(),
                        },
                        LookupKey::ExportPresence {
                            unit_key: provider,
                            module_path: "crate".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::ExportPresence {
                            unit_key: provider,
                            module_path: "crate".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::SurfaceLookupAliases => vec![
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Alias".into(),
                        },
                        LookupKey::ExportPresence {
                            unit_key: provider,
                            module_path: "crate".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::ExportPresence {
                            unit_key: provider,
                            module_path: "crate".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::ExplicitNames => vec![
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::AuthorityAlternatives => vec![
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Gen".into(),
                        },
                        LookupKey::Name {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::ForeignConflict => vec![
                        LookupKey::BindingSubject {
                            unit_key: provider,
                            subject: "crate".into(),
                            namespace: "type".into(),
                        },
                        LookupKey::ConflictDeclaration {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::ConflictDeclaration {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::Uncertain | Reader::GapNames => vec![
                        LookupKey::BindingSubject {
                            unit_key: provider,
                            subject: "crate".into(),
                            namespace: "type".into(),
                        },
                        LookupKey::BindingSubject {
                            unit_key: provider,
                            subject: "crate::absent".into(),
                            namespace: "type".into(),
                        },
                    ],
                    Reader::Ambiguity => vec![
                        LookupKey::Rankless {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Widget".into(),
                        },
                        LookupKey::BindingSubject {
                            unit_key: provider,
                            subject: "crate".into(),
                            namespace: "type".into(),
                        },
                        LookupKey::DiagnosticMacro {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Gen".into(),
                        },
                        LookupKey::DiagnosticMacro {
                            unit_key: provider,
                            module_path: "crate".into(),
                            namespace: "type".into(),
                            name: "Absent".into(),
                        },
                    ],
                    Reader::ImplDeclarationGroups => unreachable!(),
                };

                let (temp_captures, temp_rows) = capture_raw(
                    &conn,
                    reader,
                    &keys,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
                let temp_hits: usize = temp_captures.iter().map(|c| c.rows.len()).sum();
                assert!(
                    temp_hits > 0,
                    "differential fixture must produce at least one hit row for {reader:?}"
                );
                let temp_witnesses = normalize(
                    reader,
                    temp_captures.clone(),
                    reader.uses_consumer_identity().then_some(consumer),
                )
                .unwrap();

                let explain_sql = format!("EXPLAIN QUERY PLAN {}", reader.lookup_sql());
                let mut stmt = conn.prepare(&explain_sql).unwrap();
                let plan: Vec<String> = if reader.surface_parameter() {
                    stmt.query_map([super::super::shared_capture_surface().as_str()], |row| {
                        row.get::<_, String>(3)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap()
                } else {
                    stmt.query_map([], |row| row.get::<_, String>(3))
                        .unwrap()
                        .collect::<rusqlite::Result<_>>()
                        .unwrap()
                };
                assert!(
                    !plan
                        .iter()
                        .any(|row| row.contains("AUTOMATIC") && row.contains("cr_capture_keys")),
                    "{state:?} {reader:?} must not build an automatic index on cr_capture_keys: {plan:?}"
                );

                // Poison temp.cr_capture_keys so the CTE oracle would fail if it read TEMP.
                conn.execute("DELETE FROM temp.cr_capture_keys", [])
                    .unwrap();
                conn.execute(
                    "INSERT INTO temp.cr_capture_keys VALUES(999, ?1, 'bogus', 'bogus', 'bogus', 'bogus')",
                    [missing.as_slice()],
                )
                .unwrap();

                let oracle_sql = wrap_lookup_sql_with_json_keys(reader, "?1", Some("?2"));
                let mut oracle_stmt = super::super::topology_statement(&conn, &oracle_sql).unwrap();
                let (json_captures, json_rows) =
                    capture_raw_json_statement(reader, &keys, &mut oracle_stmt).unwrap();
                let json_witnesses = normalize(
                    reader,
                    json_captures.clone(),
                    reader.uses_consumer_identity().then_some(consumer),
                )
                .unwrap();

                assert_eq!(
                    temp_rows, json_rows,
                    "{state:?} {reader:?}: decoded row count mismatch between temp.cr_capture_keys and JSON CTE"
                );
                assert_eq!(
                    temp_captures.len(),
                    json_captures.len(),
                    "{state:?} {reader:?}: capture count mismatch"
                );
                for (temp_c, json_c) in temp_captures.iter().zip(&json_captures) {
                    assert_eq!(temp_c.key, json_c.key, "{reader:?}: key order mismatch");
                    assert_eq!(
                        temp_c.rows.len(),
                        json_c.rows.len(),
                        "{reader:?} {:?}: row count mismatch",
                        temp_c.key
                    );
                    for (tr, jr) in temp_c.rows.iter().zip(&json_c.rows) {
                        assert_eq!(
                            tr.canonical, jr.canonical,
                            "{reader:?} {:?}: canonical mismatch",
                            temp_c.key
                        );
                        assert_eq!(
                            tr.execution, jr.execution,
                            "{reader:?} {:?}: execution mismatch",
                            temp_c.key
                        );
                    }
                }
                assert_eq!(
                    temp_witnesses
                        .iter()
                        .map(|w| (w.unit_key, w.digest))
                        .collect::<Vec<_>>(),
                    json_witnesses
                        .iter()
                        .map(|w| (w.unit_key, w.digest))
                        .collect::<Vec<_>>(),
                    "{reader:?}: witness digest mismatch"
                );
                checked += 1;
            }
            assert_eq!(checked, Reader::ALL.len() - 1);
        }
    }
}

#[cfg(test)]
mod staging_cancellation_tests {
    use super::*;
    use brokk_bifrost_core::cache_db::sql_profile::{
        ListenerEvent, ListenerGuard, attach_listener,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Cancel `token` once the first statement inserting into `table` runs, and
    /// count the insert statements that ran.
    fn cancel_after_first_insert(
        conn: &Connection,
        table: &'static str,
        token: &crate::CancellationToken,
    ) -> (ListenerGuard, Arc<AtomicUsize>) {
        let inserts = Arc::new(AtomicUsize::new(0));
        let prefix = format!("INSERT INTO temp.{table}");
        let guard = attach_listener(conn, {
            let inserts = inserts.clone();
            let token = token.clone();
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.starts_with(&prefix)
                {
                    inserts.fetch_add(1, Ordering::SeqCst);
                    token.cancel();
                }
            })
        });
        (guard, inserts)
    }

    #[test]
    #[hardwon(
        "#14219: a capture cancelled during its last key insert still ran its lookup and decoded every row"
    )]
    fn capture_cancelled_during_its_only_key_insert_runs_no_lookup() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        // Ten keys: one chunk, so no later insert can observe the cancellation.
        let keys: Vec<LookupKey> = (0..10)
            .map(|item| LookupKey::Name {
                unit_key: [7; 32],
                module_path: "crate".into(),
                namespace: "type".into(),
                name: format!("Item{item}"),
            })
            .collect();
        let token = crate::CancellationToken::new();
        let (guard, inserts) = cancel_after_first_insert(&conn, "cr_capture_keys", &token);
        let error = capture_raw(
            &conn,
            Reader::SurfaceLookup,
            &keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &token,
        )
        .expect_err("cancelled capture");
        drop(guard);
        assert!(error.is_cancelled(), "{error}");
        assert_eq!(inserts.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[hardwon(
        "#14219: the impl declaration group capture dropped the cancellation token and decoded every group after the request was cancelled"
    )]
    fn cancelled_impl_group_capture_stops_decoding() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        conn.execute(
            "INSERT INTO temp.cr_foreign_summary VALUES(?1, 20)",
            [[7_u8; 32].as_slice()],
        )
        .unwrap();
        let keys: Vec<LookupKey> = (0..10)
            .map(|item| LookupKey::Name {
                unit_key: [7; 32],
                module_path: "crate".into(),
                namespace: "type".into(),
                name: format!("Item{item}"),
            })
            .collect();
        let decode = |token: &crate::CancellationToken| {
            capture_raw(
                &conn,
                Reader::ImplDeclarationGroups,
                &keys,
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                token,
            )
        };
        let (_, rows) = decode(&crate::CancellationToken::default()).unwrap();
        assert_eq!(rows, 10, "one group row per key");
        // Cancel once the group lookup starts: no group row may be decoded.
        let token = crate::CancellationToken::new();
        let guard = attach_listener(&conn, {
            let token = token.clone();
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.starts_with("-- A symbolic declaration multiset")
                {
                    token.cancel();
                }
            })
        });
        let error = decode(&token).expect_err("cancelled group capture");
        drop(guard);
        assert!(error.is_cancelled(), "{error}");
    }

    #[test]
    #[hardwon(
        "#14219: a cancel during the last captured-row insert returned a staged partition, so writer SQL ran after cancellation"
    )]
    fn cancelled_last_chunk_row_staging_reports_cancellation() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let unit = [7_u8; 32];
        let target: String = [9_u8; 32]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // Eight rows: one chunk staged by one 8-row statement, so no later
        // statement can observe the cancellation.
        let captures: Vec<KeyCapture> = (0..8)
            .map(|item| KeyCapture {
                key: LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: format!("crate::n{item}"),
                    namespace: "type".into(),
                },
                rows: vec![CapturedRow {
                    canonical: Vec::new(),
                    execution: vec![
                        serde_json::json!(target),
                        serde_json::json!("crate::t"),
                        serde_json::json!("T"),
                    ],
                }],
            })
            .collect();
        let reader = Reader::Uncertain;
        let witnesses = vec![Witness {
            reader,
            unit_key: unit,
            captures,
            digest: [0; 32],
        }];
        let token = crate::CancellationToken::new();
        let (guard, inserts) = cancel_after_first_insert(&conn, "cr_captured_foreign", &token);
        let error = reader
            .populate_temp_primary(
                &conn,
                &witnesses,
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &token,
            )
            .expect_err("a cancel during the only chunk's insert is cancellation");
        drop(guard);
        assert!(error.is_cancelled(), "{error}");
        assert_eq!(inserts.load(Ordering::SeqCst), 1, "one chunk was inserted");
        let left: i64 = conn
            .query_row("SELECT count(*) FROM temp.cr_captured_foreign", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(left, 0, "the cancelled partition leaves no staged rows");
    }

    #[test]
    #[hardwon(
        "#14219: a cancelled staging dropped its partial partition's charge before its caller deleted the rows"
    )]
    fn cancelled_staging_keeps_its_rows_charged_through_cleanup() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let unit = [7_u8; 32];
        let target: String = [9_u8; 32]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // 300 rows: the first 64-row chunk is inserted, then the cancel stops staging.
        let captures: Vec<KeyCapture> = (0..300)
            .map(|item| KeyCapture {
                key: LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: format!("crate::n{item}"),
                    namespace: "type".into(),
                },
                rows: vec![CapturedRow {
                    canonical: Vec::new(),
                    execution: vec![
                        serde_json::json!(target),
                        serde_json::json!("crate::t"),
                        serde_json::json!("T"),
                    ],
                }],
            })
            .collect();
        let reader = Reader::Uncertain;
        let witnesses = vec![Witness {
            reader,
            unit_key: unit,
            captures,
            digest: [0; 32],
        }];
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 30);
        let token = crate::CancellationToken::new();
        let at_cleanup = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
        let guard = attach_listener(&conn, {
            let token = token.clone();
            let at_cleanup = at_cleanup.clone();
            let owner = owner.clone();
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                    if sql.starts_with("INSERT INTO temp.cr_captured_foreign") {
                        token.cancel();
                    } else if sql.starts_with("DELETE FROM temp.cr_captured_foreign") {
                        at_cleanup.store(owner.snapshot().accounted_bytes, Ordering::SeqCst);
                    }
                }
            })
        });
        let error = reader
            .populate_temp_primary(&conn, &witnesses, &owner, &token)
            .expect_err("a cancel after the first chunk is cancellation");
        drop(guard);
        assert!(error.is_cancelled(), "{error}");
        let at_cleanup = at_cleanup.load(Ordering::SeqCst);
        assert!(
            at_cleanup != u64::MAX && at_cleanup > 0,
            "the inserted rows are still charged when they are deleted: {at_cleanup}"
        );
        assert_eq!(
            owner.snapshot().accounted_bytes,
            0,
            "the charge ends after cleanup"
        );
    }

    #[test]
    #[hardwon(
        "#14219: typed foreign-capture staging used a fresh cancellation token and staged every chunk after the request was cancelled"
    )]
    fn cancelled_multi_chunk_staging_leaves_no_temp_rows() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        super::super::prepare_tables(&conn).unwrap();
        let unit = [7_u8; 32];
        let target: String = [9_u8; 32]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        // 300 keys and rows: five 64-row chunks.
        let captures: Vec<KeyCapture> = (0..300)
            .map(|item| KeyCapture {
                key: LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: format!("crate::n{item}"),
                    namespace: "type".into(),
                },
                rows: vec![CapturedRow {
                    canonical: Vec::new(),
                    execution: vec![
                        serde_json::json!(target),
                        serde_json::json!("crate::t"),
                        serde_json::json!("T"),
                    ],
                }],
            })
            .collect();
        let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();

        let token = crate::CancellationToken::new();
        let (guard, inserts) = cancel_after_first_insert(&conn, "cr_capture_keys", &token);
        let error = populate_capture_keys(
            &conn,
            &captures,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &token,
        )
        .expect_err("cancelled key staging");
        drop(guard);
        assert!(error.is_cancelled(), "{error}");
        assert_eq!(
            inserts.load(Ordering::SeqCst),
            1,
            "cancelled after one chunk"
        );
        assert_eq!(count("SELECT count(*) FROM temp.cr_capture_keys"), 0);

        let reader = Reader::Uncertain;
        let witnesses = vec![Witness {
            reader,
            unit_key: unit,
            captures,
            digest: [0; 32],
        }];
        let token = crate::CancellationToken::new();
        let (guard, inserts) = cancel_after_first_insert(&conn, "cr_captured_foreign", &token);
        let error = reader
            .populate_temp_primary(
                &conn,
                &witnesses,
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &token,
            )
            .expect_err("cancelled row staging");
        drop(guard);
        assert!(error.is_cancelled(), "{error}");
        assert_eq!(
            inserts.load(Ordering::SeqCst),
            1,
            "cancelled after one chunk"
        );
        assert_eq!(count("SELECT count(*) FROM temp.cr_captured_foreign"), 0);

        // The same staging with a live token stages every row.
        let staged = reader
            .populate_temp_primary(
                &conn,
                &witnesses,
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .unwrap();
        assert_eq!(staged.rows, 300);
        assert_eq!(count("SELECT count(*) FROM temp.cr_captured_foreign"), 300);
    }
}

#[cfg(test)]
mod authority_blocker_multiplicity_tests {
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::{Connection, StatementStatus, params};

    /// The capture before #14219's review: each local blocker row counted its
    /// selector's rows with a correlated scan, quadratic in the selector's size.
    const CORRELATED_SQL: &str = r#"-- Only published symbolic interface facts. Neither evidence placement nor a
-- topology fallback participates in a dependent derivation.
WITH selected AS MATERIALIZED (
 SELECT k.*,s.summary_id, f.crate_key IS NOT NULL AND s.summary_id IS NULL AS unpublished
 FROM cr_capture_keys k LEFT JOIN cr_foreign f ON f.crate_key=k.crate_key
 LEFT JOIN cr_foreign_summary s ON s.crate_key=k.crate_key
), blockers AS MATERIALIZED (
 SELECT s.ordinal,s.summary_id,o.module_path,b.namespace,b.name,b.reason,b.boundary,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_unit_key ELSE s.crate_key END AS evidence_unit_key,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_module_path ELSE o.module_path END AS evidence_module_path,
 b.evidence_kind,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_reason ELSE b.reason END AS evidence_reason,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_name ELSE b.name END AS evidence_name,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_namespace ELSE b.namespace END AS evidence_namespace,
 CASE WHEN b.evidence_form='foreign' THEN b.evidence_occurrences ELSE
 (SELECT count(*) FROM rust_resolution_unit_summary_binding_blockers matching
 WHERE matching.summary_id=b.summary_id AND matching.owner_handle=b.owner_handle
 AND matching.reason=b.reason AND matching.evidence_kind=b.evidence_kind
 AND matching.name=b.name AND matching.namespace=b.namespace) END AS evidence_occurrences
 FROM selected s JOIN rust_resolution_unit_summary_binding_owners o
 ON o.summary_id=s.summary_id AND o.module_path=s.path AND o.kind='module'
 JOIN rust_resolution_unit_summary_binding_blockers b
 ON b.summary_id=o.summary_id AND b.owner_handle=o.owner_handle AND b.name=''
)
SELECT ordinal,1,
 json_array(summary_id,NULL,module_path,namespace,name,reason,boundary,hex(evidence_unit_key),
 evidence_module_path,'',evidence_kind,0,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences),
 json_array(namespace,name,reason,boundary,hex(evidence_unit_key),evidence_module_path,
 evidence_kind,evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
FROM blockers
UNION ALL
SELECT s.ordinal,0,CASE WHEN s.unpublished THEN NULL ELSE json_array() END,json_array()
FROM selected s WHERE s.unpublished OR NOT EXISTS(SELECT 1 FROM blockers b WHERE b.ordinal=s.ordinal)
ORDER BY 1;
"#;

    type Row = (i64, i64, Option<String>, String);

    /// One dependency summary whose root module has `macros` unplaced macro
    /// blockers sharing one selector, a three-row selector with another reason,
    /// `foreign` foreign-form rows sharing a third selector, each of which
    /// keeps its own count, and `named` per-name blockers that the module-wide
    /// capture never reads.
    fn fixture(macros: i64, foreign: i64, named: i64) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../bifrost-core/migrations/cache/current-schema.sql"
        )))
        .unwrap();
        conn.execute_batch(concat!(
            foreign_summary_schema!(),
            "CREATE TEMP TABLE cr_foreign(crate_key BLOB PRIMARY KEY,topology_id INTEGER NOT NULL,crate_name TEXT NOT NULL) WITHOUT ROWID,STRICT;"
        ))
        .unwrap();
        let unit = [1u8; 32];
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
              producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,
              interface_digest,consumed_count)
             VALUES(1,'rust','rust_crate',?1,zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete',
              zeroblob(32),zeroblob(32),0)",
            [unit.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed)
             VALUES(1,0,'crate','module',0)",
            [],
        )
        .unwrap();
        let blocker = |ordinal: i64, namespace: &str, reason: &str, kind: &str| {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,
                  reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
                 VALUES(1,0,?1,'',?2,'workspace',?3,'crate',?4,?5,'unplaced')",
                params![namespace, reason, unit.as_slice(), kind, ordinal],
            )
            .unwrap();
        };
        for ordinal in 0..macros {
            blocker(ordinal, "macro", "UnresolvedMacroInvocation", "macro");
        }
        for ordinal in 0..3 {
            blocker(ordinal, "value", "UnresolvedImport", "import");
        }
        for ordinal in 0..named {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,
                  reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
                 VALUES(1,0,'value',?1,'ConditionalExport','workspace',?2,'crate','declaration',0,'unplaced')",
                params![format!("item{ordinal}"), unit.as_slice()],
            )
            .unwrap();
        }
        for ordinal in 0..foreign {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,
                  reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,
                  evidence_reason,evidence_name,evidence_namespace,evidence_occurrences)
                 VALUES(1,0,'type','','ForeignBlocker','workspace',?1,'crate','declaration',?2,'foreign',
                  'Ambiguous','Item','type',5)",
                params![[2u8; 32].as_slice(), ordinal],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO temp.cr_foreign_summary(crate_key,summary_id) VALUES(?1,1)",
            [unit.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.cr_capture_keys(ordinal,crate_key,kind,path,namespace,name)
             VALUES(1,?1,'module','crate','macro','')",
            [unit.as_slice()],
        )
        .unwrap();
        conn
    }

    fn capture(conn: &Connection, sql: &str) -> (Vec<Row>, i32) {
        let mut statement = conn.prepare(sql).unwrap();
        let mut rows = statement
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<Row>>>()
            .unwrap();
        rows.sort();
        let steps = statement.get_status(StatementStatus::VmStep);
        (rows, steps)
    }

    #[test]
    #[hardwon(
        "#14219: each local authority blocker recounted its selector's rows, so N macro invocations sharing a selector cost N squared rows per capture"
    )]
    fn blocker_multiplicity_is_counted_once_per_selector() {
        let current = include_str!("rust_crate_capture_authority_blockers.sql");
        let mut steps = Vec::new();
        for n in [1i64, 8, 64] {
            let conn = fixture(n, 1, 0);
            let (expected, old_steps) = capture(&conn, CORRELATED_SQL);
            let (actual, new_steps) = capture(&conn, current);
            assert_eq!(expected, actual, "n={n}");
            assert_eq!(expected.len() as i64, n + 4, "n={n}: {expected:#?}");
            assert!(
                actual.iter().any(|row| row.3.ends_with(&format!(",{n}]"))
                    && row.3.contains("UnresolvedMacroInvocation")),
                "n={n}: the shared selector's rows carry multiplicity {n}: {actual:#?}"
            );
            steps.push((n, old_steps, new_steps));
        }
        // Steps added from n=8 to n=64 against those from n=1 to n=8: about 8
        // for a linear capture, about 63 for a quadratic one.
        let growth = |pick: fn(&(i64, i32, i32)) -> i32| {
            f64::from(pick(&steps[2]) - pick(&steps[1]))
                / f64::from(pick(&steps[1]) - pick(&steps[0]))
        };
        let (old, new) = (growth(|s| s.1), growth(|s| s.2));
        eprintln!(
            "authority blocker VM steps (n, correlated, grouped): {steps:?}; growth {old:.1} -> {new:.1}"
        );
        assert!(
            old > 20.0,
            "the step counter must see the old quadratic scan: {old} {steps:?}"
        );
        assert!(
            new < 12.0,
            "the capture must grow linearly in the selector's size: {new} {steps:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14219: the per-selector count aggregated selectors whose blockers were all foreign, which carry their own count and which the correlated form never counted"
    )]
    fn foreign_only_selectors_are_not_counted() {
        let current = include_str!("rust_crate_capture_authority_blockers.sql");
        let mut steps = Vec::new();
        for n in [1i64, 64] {
            let conn = fixture(0, n, 0);
            let (expected, old_steps) = capture(&conn, CORRELATED_SQL);
            let (actual, new_steps) = capture(&conn, current);
            assert_eq!(expected, actual, "n={n}");
            assert!(
                actual
                    .iter()
                    .filter(|row| row.3.contains("ForeignBlocker"))
                    .all(|row| row.3.ends_with(",5]")),
                "n={n}: a foreign row keeps its own count: {actual:#?}"
            );
            steps.push((old_steps, new_steps));
        }
        // Each extra foreign row costs the grouped capture one more filtered
        // read than the correlated one, which never counted it. Measured on
        // the bundled SQLite: 1.22x the correlated growth when only selectors
        // with a non-foreign row are counted, 1.41x when every selector is
        // grouped; the bound sits between them.
        let (old, new) = (steps[1].0 - steps[0].0, steps[1].1 - steps[0].1);
        eprintln!("foreign-only VM steps (correlated, grouped) for n=1,64: {steps:?}");
        assert!(
            new * 10 <= old * 13,
            "foreign-only selectors must not be counted: {steps:?}"
        );
    }

    #[test]
    #[hardwon(
        "#14219: the module-wide blocker joins left namespace unconstrained, so name='' could not seek and every per-name blocker of the owner was scanned"
    )]
    fn named_blockers_are_not_scanned() {
        let current = include_str!("rust_crate_capture_authority_blockers.sql");
        let mut steps = Vec::new();
        for n in [1i64, 64] {
            let conn = fixture(0, 0, n);
            let (expected, old_steps) = capture(&conn, CORRELATED_SQL);
            let (actual, new_steps) = capture(&conn, current);
            assert_eq!(expected, actual, "n={n}");
            assert!(
                actual
                    .iter()
                    .all(|row| !row.3.contains("ConditionalExport")),
                "n={n}: a per-name blocker is not a module-wide row: {actual:#?}"
            );
            steps.push((old_steps, new_steps));
        }
        // The correlated query scans the owner's range, named rows included; the
        // grouped one seeks to name='' in each namespace and never reads them.
        let (old, new) = (steps[1].0 - steps[0].0, steps[1].1 - steps[0].1);
        eprintln!("named-blocker VM steps (correlated, grouped) for n=1,64: {steps:?}");
        assert!(
            old >= 63,
            "the correlated query visits each named blocker: {steps:?}"
        );
        assert!(new < 63, "named blockers must not be scanned: {steps:?}");
    }

    #[test]
    #[hardwon(
        "#14219: module-wide authority blocker reads could reorder or seek a shorter key prefix and scan per-name blockers on an analyzed store at batch size"
    )]
    fn blocker_reads_seek_name_before_and_after_statistics_refresh() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let units = 256;
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            super::super::prepare_tables(&conn).unwrap();
            // Each provider summary has two module owners, 32 per-name blockers
            // and two module-wide ones each; one capture batch demands every
            // provider's root module.
            conn.execute_batch(&format!(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{units})
                 INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                   producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,
                   interface_digest,consumed_count)
                 SELECT i,'rust','rust_crate',unhex(printf('%064x',i)),unhex(printf('%064x',i)),'test',
                   zeroblob(32),1,zeroblob(32),'complete',unhex(printf('%064x',i)),zeroblob(32),0 FROM n;
                 INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed)
                 SELECT summary_id,handle,CASE handle WHEN 0 THEN 'crate' ELSE 'crate::inner' END,'module',0
                 FROM resolution_unit_summaries CROSS JOIN (SELECT 0 AS handle UNION ALL SELECT 1);
                 WITH RECURSIVE named(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM named WHERE i<31)
                 INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,
                   reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
                 SELECT o.summary_id,o.owner_handle,'value','item'||named.i,'ConditionalExport','workspace',
                   unhex(printf('%064x',o.summary_id)),o.module_path,'declaration',0,'unplaced'
                 FROM rust_resolution_unit_summary_binding_owners o CROSS JOIN named;
                 INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,
                   reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
                 SELECT o.summary_id,o.owner_handle,'macro','','UnresolvedMacroInvocation','workspace',
                   unhex(printf('%064x',o.summary_id)),o.module_path,'macro',ordinal,'unplaced'
                 FROM rust_resolution_unit_summary_binding_owners o
                 CROSS JOIN (SELECT 0 AS ordinal UNION ALL SELECT 1);
                 INSERT INTO temp.cr_foreign_summary(crate_key,summary_id)
                 SELECT unit_key,summary_id FROM resolution_unit_summaries;
                 INSERT INTO temp.cr_capture_keys(ordinal,crate_key,kind,path,namespace,name)
                 SELECT summary_id,unit_key,'module','crate','macro','' FROM resolution_unit_summaries;"
            ))
            .unwrap();
        }
        use crate::analyzer::store::planner_statistics::pinned_plans::pinned_queries;
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        // The registered statement, so the operator replay and this pin plan
        // the same SQL.
        let pin = pinned_queries()
            .into_iter()
            .find(|pin| pin.name == "rust_binding_authority_blockers_capture")
            .expect("registered authority blocker capture");
        let sql = pin.sql.as_str();
        let check = |label: &str| {
            let conn = store.conn.lock().unwrap();
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let blocker_reads = plan
                .iter()
                .filter(|step| {
                    step.starts_with("SEARCH b ") || step.starts_with("SEARCH matching ")
                })
                .collect::<Vec<_>>();
            assert_eq!(blocker_reads.len(), 3, "{label}: {plan:#?}");
            assert!(
                blocker_reads.iter().all(|step| step.contains(
                    "USING PRIMARY KEY (summary_id=? AND owner_handle=? AND namespace=? AND name=?)"
                )),
                "{label}: every blocker read seeks name='': {plan:#?}"
            );
            assert!(
                plan.iter().all(|step| {
                    !["b", "matching"].iter().any(|alias| {
                        *step == format!("SCAN {alias}")
                            || step.starts_with(&format!("SCAN {alias} "))
                    })
                }),
                "{label}: no blocker read scans: {plan:#?}"
            );
            let rows: i64 = conn
                .query_row(
                    &format!(
                        "SELECT count(*) FROM ({})",
                        sql.trim_end().trim_end_matches(';')
                    ),
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                rows,
                units * 2,
                "{label}: two module-wide rows per root module"
            );
        };
        for state in PlannerStatisticsState::BOTH {
            state.install(&store.conn.lock().unwrap());
            check(&state.to_string());
        }
        store.refresh_planner_statistics().unwrap();
        let analyzed: bool = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_stat1 WHERE tbl='rust_resolution_unit_summary_binding_blockers')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(analyzed, "the refresh must analyze the blocker table");
        check("after the planner-statistics refresh");
    }
}
