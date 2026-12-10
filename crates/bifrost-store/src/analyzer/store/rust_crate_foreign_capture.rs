//! Reader-specific foreign projections. Reader execution and verification use
//! the same SQL; only the demanded logical keys differ.
//!
//! Raw lookup inputs are bound keys and explicitly selected immutable summaries. Pending/GapNames normalize inventory coordinates in
//! Rust per consumer after capture. Main content tables supply blob/property/
//! code-unit facts. Demand SQL separately uses consumer producer relations.
use std::collections::{BTreeMap, BTreeSet};

use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, RefusalCause, Retained, RetainedBytes, RetentionBudget,
};
use rusqlite::Connection;
use serde_json::{Value, json};

use super::super::{Result, StoreError};
use super::SummaryDigest;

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
    const EXPORTS: &str = "SELECT module_path path,namespace,name FROM rust_resolution_unit_summary_exports_surface WHERE summary_id IN (SELECT summary_id FROM selections)";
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
/// from a JSON array expression for single-SQL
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
            "SELECT 'gap' kind,gap_kind a,subject b,
             json_group_array(CASE WHEN evidence.type IN ('object','array') THEN json(evidence.value)
              WHEN evidence.type IN ('true','false','null') THEN json(evidence.type) ELSE evidence.value END ORDER BY evidence.key) c,NULL d,NULL e,0 opening
             FROM main.rust_resolution_unit_summary_gaps gap
             CROSS JOIN json_each(CASE WHEN json_type(gap.detail,'$.evidence') IS 'array' AND json_array_length(gap.detail,'$.evidence')>0
              THEN json_extract(gap.detail,'$.evidence') ELSE json_array(json(gap.detail)) END) evidence
             WHERE summary_id={summary}
               AND gap_kind IN ('open_export_inventory','unknown_activation','unresolved_visibility')
               AND (CASE WHEN evidence.type IS 'object' THEN json_extract(evidence.value,'$.binder_scope') IS NULL
                OR (json_extract(evidence.value,'$.member_blob')=0 AND json_extract(evidence.value,'$.binder_scope')=0) ELSE 1 END)
             GROUP BY gap_kind,subject
             UNION ALL
             SELECT 'name',o.module_path,c.namespace,c.name,c.complete,c.explicit_target_occurrences,
              CASE WHEN c.complete=1 AND c.explicit_target_occurrences>0 THEN
               c.explicit_target_occurrences<>(
                SELECT count(*) FROM main.rust_resolution_unit_summary_binding_names n
                CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives a INDEXED BY rust_summary_alternatives_owner
                 ON a.summary_id=n.summary_id AND a.owner_handle=n.owner_handle
                 AND a.namespace=n.namespace AND a.name=n.name AND a.origin IN ('declaration','named_import')
                WHERE n.summary_id=o.summary_id AND n.owner_handle=o.owner_handle
                 AND n.namespace=c.namespace AND n.name=c.name AND n.complete=1)
              ELSE 0 END
             FROM main.rust_resolution_unit_summary_binding_owners o
             LEFT JOIN main.rust_summary_inventory_name_coverage c
               ON c.summary_id=o.summary_id AND c.owner_handle=o.owner_handle
             WHERE o.summary_id={summary} AND o.kind='module'
             UNION ALL
             SELECT 'container',module_path,NULL,NULL,NULL,NULL,0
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
        "WITH selected_summary(crate_key,summary_id) AS MATERIALIZED (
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
        super::selected_publication_rows_sql!("selected_summary"),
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
    let records=conn.prepare_cached("/* debug-only */ SELECT f.consumer_unit,r.reader,r.expected_digest,json(s.keys) FROM rust_content_frontiers f JOIN rust_frontier_providers p USING(frontier_id) JOIN rust_frontier_readers_v2 r USING(provider_id) JOIN rust_frontier_reader_sets s ON s.reader_set_id=r.reader_set_id WHERE p.provider_unit=?1 AND p.captured_publication_digest=?2")?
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
            let mut statement = super::direct_capture_statement(conn, reader, &sql)?;
            let (capture, _) = if reader == Reader::ImplDeclarationGroups {
                capture_chase_statement(
                    reader,
                    &proof.keys,
                    &mut statement,
                    &crate::CancellationToken::default(),
                    None,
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
            Self::ImplDeclarationGroups => include_str!("rust_crate_impl_chase_groups.sql"),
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
    /// The execution payload shape of one captured key, for the in-memory
    /// solver. The SQL writer path uses the same table through
    /// `execution_columns_for`.
    pub(in crate::analyzer::store) fn solver_execution_columns(
        self,
        key: &LookupKey,
    ) -> &'static [(&'static str, ExecutionKind)] {
        self.execution_columns_for(key)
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
    #[cfg(test)]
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

/// Value kind of a captured execution column, used to validate its decoded type.
#[derive(Clone, Copy)]
pub(in crate::analyzer::store) enum ExecutionKind {
    Text,
    Integer,
    Bytes,
}

/// Read admitted, pinned summaries directly. The returned captures include
/// empty reads, so the existing frontier evidence can invalidate negative
/// answers when a selected summary changes. Missing admissions are never
/// interpreted as empty summaries.
pub(in crate::analyzer::store) struct DirectCaptures {
    witnesses: Vec<Witness>,
    budget: crate::analyzer::store::rust_inmem_solver::arena::ArenaBudget,
}

impl DirectCaptures {
    pub(super) fn into_parts(
        self,
    ) -> (
        Vec<Witness>,
        crate::analyzer::store::rust_inmem_solver::arena::ArenaBudget,
    ) {
        (self.witnesses, self.budget)
    }
}

impl std::ops::Deref for DirectCaptures {
    type Target = [Witness];
    fn deref(&self) -> &Self::Target {
        &self.witnesses
    }
}

/// Raw pinned-summary captures stay consumer-independent so a request can
/// reuse them across consumers before applying consumer-relative normalization.
pub(in crate::analyzer::store) struct DirectRawCaptures {
    pub(in crate::analyzer::store) captures: Vec<KeyCapture>,
    pub(in crate::analyzer::store) decoded_rows: usize,
    pub(in crate::analyzer::store) _budget:
        crate::analyzer::store::rust_inmem_solver::arena::ArenaBudget,
}

pub(in crate::analyzer::store) fn capture_direct(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    selections: &[([u8; 32], i64)],
    consumer: [u8; 32],
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<DirectCaptures> {
    let raw = capture_direct_raw(conn, reader, keys, selections, owner, cancellation)?;
    let witnesses = normalize(
        reader,
        raw.captures,
        reader.uses_consumer_identity().then_some(consumer),
    )?;
    Ok(DirectCaptures {
        witnesses,
        budget: raw._budget,
    })
}

pub(in crate::analyzer::store) fn direct_capture_sql(reader: Reader) -> String {
    let body = if reader == Reader::ImplDeclarationGroups {
        reader.lookup_sql().trim().trim_end_matches(';').to_owned()
    } else {
        wrap_lookup_sql_with_json_keys(reader, "?1", Some("?2"))
    };
    // SQLite may build an automatic index on native_selected. This CTE is
    // bounded by the request's admitted selections, already charged above,
    // and lives only for this statement. An explicit TEMP index would write
    // on streaming readers, which use query_only. Persisted source tables
    // must still seek their summary-first indexes.
    format!(
        "WITH native_selected AS MATERIALIZED (SELECT unhex(value->>0) AS crate_key,value->>1 AS summary_id FROM json_each(?3)), cr_foreign AS (SELECT crate_key FROM native_selected), cr_foreign_summary AS (SELECT crate_key,summary_id FROM native_selected) SELECT * FROM ({body})"
    )
}

pub(in crate::analyzer::store) fn capture_direct_raw(
    conn: &Connection,
    reader: Reader,
    keys: &[LookupKey],
    selections: &[([u8; 32], i64)],
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<DirectRawCaptures> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("foreign capture cancelled"));
    }
    let mut budget = crate::analyzer::store::rust_inmem_solver::arena::ArenaBudget::new(owner);
    if keys.is_empty() {
        return Ok(DirectRawCaptures {
            captures: Vec::new(),
            decoded_rows: 0,
            _budget: budget,
        });
    }
    let mut bytes = selections.len().saturating_mul(256);
    for key in keys {
        reader.assert_key_schema(key);
        bytes = bytes
            .saturating_add(key.retained_bytes().saturating_mul(8))
            .saturating_add(512);
    }
    budget.ensure(bytes);
    let selected: BTreeMap<_, _> = selections.iter().copied().collect();
    if selected.len() != selections.len() {
        return Err(StoreError::corrupt(
            "duplicate pinned Rust summary selection",
        ));
    }
    for key in keys {
        if !selected.contains_key(&key.unit_key()) {
            return Err(StoreError::corrupt(
                "DemandsChanged: Rust foreign capture needs an admitted publication",
            ));
        }
    }
    let selected_json = Value::Array(
        selected
            .iter()
            .map(|(unit, summary)| json!([lower_hex_string(unit), summary]))
            .collect(),
    )
    .to_string();
    let sql = direct_capture_sql(reader);
    let mut statement = super::direct_capture_statement(conn, reader, &sql)?;
    let (captures, decoded_rows) = if reader == Reader::ImplDeclarationGroups {
        capture_chase_statement(
            reader,
            keys,
            &mut statement,
            cancellation,
            Some(&selected_json),
        )?
    } else {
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
        let mut rows = statement.query(rusqlite::params![
            key_json,
            super::shared_capture_surface().as_str(),
            selected_json
        ])?;
        let mut charge_row = |bytes| budget.ensure(bytes);
        let count = decode_capture_rows(
            reader,
            &mut captures,
            &mut rows,
            cancellation,
            Some(&mut charge_row),
        )?;
        (captures, count)
    };
    Ok(DirectRawCaptures {
        captures,
        decoded_rows,
        _budget: budget,
    })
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
        None,
    )?;
    Ok((captures, decoded_rows))
}

fn decode_capture_rows(
    reader: Reader,
    captures: &mut [KeyCapture],
    rows: &mut super::TopologyRows<'_>,
    cancellation: &crate::CancellationToken,
    mut charge: Option<&mut dyn FnMut(usize)>,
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
            if let Some(charge) = charge.as_deref_mut() {
                let execution = row.get_ref(2)?.as_str().map_err(|error| {
                    StoreError::corrupt(format!("invalid Rust capture execution text: {error}"))
                })?;
                let canonical = row.get_ref(3)?.as_str().map_err(|error| {
                    StoreError::corrupt(format!("invalid Rust capture canonical text: {error}"))
                })?;
                charge(
                    execution
                        .len()
                        .saturating_add(canonical.len())
                        .saturating_mul(8)
                        .saturating_add(1024),
                );
            }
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

#[cfg(test)]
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
/// unit they name.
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

fn capture_chase_statement(
    reader: Reader,
    keys: &[LookupKey],
    statement: &mut super::TopologyStatement<'_>,
    cancellation: &crate::CancellationToken,
    selected_json: Option<&str>,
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
    let mut rows = if let Some(selected_json) = selected_json {
        statement.query(rusqlite::params![
            keys_json,
            super::shared_capture_surface().as_str(),
            selected_json
        ])?
    } else if reader.surface_parameter() {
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

#[cfg(test)]
mod direct_summary_read_tests {
    use super::*;

    #[test]
    fn direct_capture_tracks_positive_negative_and_unadmitted_reads_without_temp() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER,crate_name TEXT); CREATE TABLE rust_resolution_unit_summary_container_attributes(summary_id INTEGER,module_path TEXT); CREATE TABLE rust_resolution_unit_summary_exports_surface(summary_id INTEGER,module_path TEXT,namespace TEXT,name TEXT,origin TEXT,surface TEXT,visibility TEXT,occurrences INTEGER); INSERT INTO rust_resolution_unit_summary_contexts VALUES(42,'dep');").unwrap();
        let unit = [7; 32];
        let key = LookupKey::Unit { unit_key: unit };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let cancellation = crate::CancellationToken::default();
        let capture = |reader, keys: &[LookupKey], selections: &[([u8; 32], i64)]| {
            capture_direct(
                &conn,
                reader,
                keys,
                selections,
                [9; 32],
                &owner,
                &cancellation,
            )
        };
        let selected = [(unit, 42)];
        let before = owner.accounted_bytes();
        let named = capture(Reader::CrateName, std::slice::from_ref(&key), &selected).unwrap();
        assert!(owner.accounted_bytes() > before);
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].captures[0].rows.len(), 1);
        assert_eq!(named[0].captures[0].rows[0].execution[1], json!("dep"));
        drop(named);
        assert_eq!(owner.accounted_bytes(), before);
        let absent = capture(Reader::Containers, std::slice::from_ref(&key), &selected).unwrap();
        assert_eq!(absent.len(), 1);
        assert!(absent[0].captures[0].rows.is_empty());
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_container_attributes VALUES(42,'crate::api')",
            [],
        )
        .unwrap();
        let present = capture(Reader::Containers, std::slice::from_ref(&key), &selected).unwrap();
        assert_eq!(present[0].captures[0].rows.len(), 1);
        assert_ne!(absent[0].digest, present[0].digest);
        assert!(
            capture(Reader::Containers, std::slice::from_ref(&key), &[])
                .err()
                .unwrap()
                .to_string()
                .contains("DemandsChanged")
        );
        conn.execute("INSERT INTO rust_resolution_unit_summary_exports_surface VALUES(42,'crate','type','Item','declaration',?1,'public',2)", [super::super::shared_capture_surface().as_str()]).unwrap();
        let group = LookupKey::Name {
            unit_key: unit,
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };
        let groups = capture(Reader::ImplDeclarationGroups, &[group], &selected).unwrap();
        assert_eq!(groups[0].captures[0].rows[0].execution, vec![json!(2)]);
        let temp_tables: i64 = conn
            .query_row(
                "SELECT count(*) FROM temp.sqlite_schema WHERE type='table'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(temp_tables, 0);
        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        assert!(
            capture_direct(
                &conn,
                Reader::CrateName,
                &[key],
                &selected,
                [9; 32],
                &owner,
                &cancelled
            )
            .err()
            .unwrap()
            .is_cancelled()
        );
    }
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
").unwrap();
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
            capture_direct_raw(
                &conn,
                Reader::BindingOpen,
                std::slice::from_ref(key),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .unwrap()
            .captures
            .remove(0)
        };
        assert!(
            capture(&name).rows.is_empty(),
            "intact explicit name has no openness obligation"
        );
        assert!(capture(&module).rows.is_empty());
        for (detail, visible) in [
            (r#"{"evidence":[]}"#, true),
            (r#"{"evidence":["damaged"]}"#, true),
            (
                r#"{"evidence":[{"member_blob":7,"binder_scope":8}]}"#,
                false,
            ),
            (
                r#"{"evidence":[{"member_blob":7,"binder_scope":8},"damaged"]}"#,
                true,
            ),
        ] {
            conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'unknown_activation','crate',jsonb(?1))", [detail]).unwrap();
            assert_eq!(
                !capture(&module).rows.is_empty(),
                visible,
                "BindingOpen: {detail}"
            );
            let pending = capture_direct_raw(
                &conn,
                Reader::Pending,
                std::slice::from_ref(&module),
                &[([0; 32], 1)],
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .unwrap()
            .captures
            .remove(0);
            assert_eq!(!pending.rows.is_empty(), visible, "Pending: {detail}");
            conn.execute("DELETE FROM rust_resolution_unit_summary_gaps", [])
                .unwrap();
        }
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
        conn.execute(
            "INSERT INTO rust_summary_inventory_name_coverage VALUES(1,0,'type','Hidden',1,1)",
            [],
        )
        .unwrap();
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
            "CREATE TABLE rust_frontier_footprints_v3(reader_set_id INTEGER,family TEXT,module_any INTEGER,module_path TEXT,name_any INTEGER,name TEXT,PRIMARY KEY(reader_set_id,family,module_any,module_path,name_any,name)) WITHOUT ROWID",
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
                    "INSERT INTO rust_frontier_footprints_v3 VALUES(?1,?2,?3,?4,?5,?6)",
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
            read.contains("rust_resolution_unit_summary_exports_surface")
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
            conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES(?1,'lib','dep','2021','std',jsonb('[]'),1,0,1)",[id]).unwrap();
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
            conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
              VALUES(?1,'rust',0,zeroblob(32),?2,?2)",params![workspace,id]).unwrap();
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
        assert!(certify(), "baseline provider fixture must certify");
        // Compare the opening obligation independently of provider families:
        // a different family can already veto total child loss.
        conn.execute_batch("SAVEPOINT opening_counts;
            UPDATE rust_summary_inventory_name_coverage SET explicit_target_occurrences=2;
            INSERT INTO rust_resolution_unit_summary_binding_names VALUES(7,0,'type','Item',1),(9,0,'type','Item',1);
            INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,provider_form)
            VALUES(7,0,0,'type','Item',zeroblob(32),'crate','Item','named_import','anchor','public','none'),
                  (7,1,0,'type','Item',zeroblob(32),'crate','Item','named_import','anchor','public','none'),
                  (9,0,0,'type','Item',zeroblob(32),'crate','Item','named_import','anchor','public','none'),
                  (9,1,0,'type','Item',zeroblob(32),'crate','Item','named_import','anchor','public','none');
").unwrap();
        let opening_key = LookupKey::Name {
            unit_key: [0; 32],
            module_path: "crate".into(),
            namespace: "type".into(),
            name: "Item".into(),
        };
        let opening = |id| {
            !capture_direct_raw(
                &conn,
                Reader::BindingOpen,
                std::slice::from_ref(&opening_key),
                &[([0; 32], id)],
                &owner,
                &crate::CancellationToken::default(),
            )
            .unwrap()
            .captures[0]
                .rows
                .is_empty()
        };
        for (remaining, complete, origin, expected) in [
            (1, 1, "named_import", true),
            (0, 1, "named_import", true),
            (2, 1, "named_import", false),
            (1, 0, "named_import", true),
            (2, 1, "glob", true),
        ] {
            conn.execute_batch("SAVEPOINT opening_case").unwrap();
            conn.execute("DELETE FROM rust_resolution_unit_summary_binding_alternatives WHERE summary_id=9 AND alternative_handle>=?1", [remaining]).unwrap();
            conn.execute("UPDATE rust_resolution_unit_summary_binding_names SET complete=?1 WHERE summary_id=9", [complete]).unwrap();
            conn.execute("UPDATE rust_resolution_unit_summary_binding_alternatives SET origin=?1, provider_form=CASE WHEN ?1='glob' THEN 'module' ELSE 'none' END, provider_unit_key=CASE WHEN ?1='glob' THEN zeroblob(32) END, provider_module_path=CASE WHEN ?1='glob' THEN 'crate' END, glob_visibility=CASE WHEN ?1='glob' THEN 'public' END WHERE summary_id=9", [origin]).unwrap();
            assert!(!opening(7));
            assert_eq!(
                opening(9),
                expected,
                "capture {remaining} {complete} {origin}"
            );
            for same_interface in [true, false] {
                conn.execute(
                    "UPDATE resolution_unit_summaries SET interface_digest=?1 WHERE summary_id=9",
                    [if same_interface { [0u8; 32] } else { [1u8; 32] }.as_slice()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(9,0,0,0)",
                    [],
                )
                .unwrap();
                assert!(
                    summary_changes(&conn, SummaryDigest([7; 32]), SummaryDigest([9; 32]))
                        .unwrap()
                        .is_some(),
                    "both summaries remain eligible"
                );
                let certified = provider_captures_unchanged(
                    &conn,
                    &snapshot,
                    [0; 32],
                    SummaryDigest([7; 32]),
                    9,
                    &SummaryChangeMemo::new(&owner),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
                assert_eq!(
                    certified, !expected,
                    "provider 7->9, remaining={remaining}, same_interface={same_interface}"
                );
            }
            for (old, new) in [(7, 9), (9, 7)] {
                assert_eq!(
                    summary_obligations_differ(&conn, old, new).unwrap(),
                    expected,
                    "obligations {old}->{new}, {remaining} {complete} {origin}"
                );
            }
            conn.execute_batch("ROLLBACK TO opening_case; RELEASE opening_case")
                .unwrap();
        }
        conn.execute_batch("ROLLBACK TO opening_counts; RELEASE opening_counts")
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
                "SEARCH gap USING INDEX sqlite_autoindex_rust_resolution_unit_summary_gaps_1 (summary_id=?",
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
                        && !line.starts_with("SCAN evidence VIRTUAL TABLE")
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
                    "rust_resolution_unit_summary_exports_surface",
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
        conn.execute_batch("INSERT INTO rust_content_frontiers(frontier_id,workspace_id,generation,consumer_unit,summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count)
            VALUES(1,'fixture',0,zeroblob(32),7,1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,1,1,0);").unwrap();
        conn.execute("INSERT INTO rust_frontier_providers(provider_id,frontier_id,provider_unit,captured_publication_digest,availability,read_kind) VALUES(1,1,zeroblob(32),?1,'present','closure_bindings')",[[7u8;32].as_slice()]).unwrap();
        conn.execute("INSERT INTO rust_frontier_reader_sets(reader_set_id,key_set_digest,key_count,footprint_complete,footprint_digest,keys) VALUES(1,zeroblob(32),1,0,zeroblob(32),jsonb('[]'))",[]).unwrap();
        conn.execute("INSERT INTO rust_frontier_readers_v2(reader_id,provider_id,reader,reader_set_id,expected_digest) VALUES(1,1,?1,1,zeroblob(32))",[Reader::Pending.as_str()]).unwrap();
        conn.execute(
            "UPDATE rust_frontier_readers_v2 SET reader=?1 WHERE reader_id=1",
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
        conn.execute("DELETE FROM rust_frontier_readers_v2 WHERE reader_id=1", [])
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
            "DELETE FROM rust_resolution_unit_summary_versions WHERE summary_id=9",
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
        conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',0,zeroblob(32),9,9)",[&workspace]).unwrap();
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
        let provider = [2_u8; 32];
        let target = [3_u8; 32];
        conn.execute_batch(
            "INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));",
        )
        .unwrap();
        // A type re-export `pub use inner::Widget as Alias;` and a value
        // re-export `pub use inner::one as run;`, with their route rows.
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name,declaration_kind,occurrences,surface)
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
        let captures = capture_direct_raw(
            &conn,
            Reader::ReexportSteps,
            &[LookupKey::Unit { unit_key: provider }],
            &[(provider, 20)],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap();
        let routes: BTreeMap<String, bool> = captures.captures[0]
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
}

#[cfg(test)]
mod authority_blocker_multiplicity_tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::{Connection, params};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn fixture(macros: i64, foreign: i64, named: i64) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../bifrost-core/migrations/cache/current-schema.sql"
        )))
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
        conn
    }

    fn capture(conn: &Connection) -> (Vec<CapturedRow>, usize) {
        let steps = Arc::new(AtomicUsize::new(0));
        let counter = steps.clone();
        conn.progress_handler(
            1,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )
        .unwrap();
        let key = LookupKey::Module {
            unit_key: [1; 32],
            module_path: "crate".into(),
        };
        let result = capture_direct_raw(
            conn,
            Reader::AuthorityBlockers,
            &[key],
            &[([1; 32], 1)],
            &RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap();
        conn.progress_handler(0, None::<fn() -> bool>).unwrap();
        (
            result.captures.into_iter().next().unwrap().rows,
            steps.load(Ordering::Relaxed),
        )
    }

    #[test]
    #[hardwon("#14219: repeated blocker selectors must not trigger quadratic capture work")]
    fn blocker_multiplicity_is_counted_once_per_selector() {
        let mut steps = Vec::new();
        for n in [1i64, 8, 64] {
            let conn = fixture(n, 1, 0);
            let (rows, count) = capture(&conn);
            assert_eq!(rows.len() as i64, n + 4);
            assert!(
                rows.iter()
                    .any(|row| row.execution[4] == "UnresolvedMacroInvocation"
                        && row.execution[14] == n),
                "n={n}: {rows:?}"
            );
            steps.push((n, count));
        }
        let growth = (steps[2].1 - steps[1].1) as f64 / (steps[1].1 - steps[0].1) as f64;
        assert!(
            growth < 12.0,
            "native pinned capture must grow linearly: {steps:?}"
        );
    }

    #[test]
    #[hardwon("#14219: foreign blockers carry their own multiplicity")]
    fn foreign_only_selectors_are_not_counted() {
        for n in [1i64, 64] {
            let (rows, _) = capture(&fixture(0, n, 0));
            let foreign: Vec<_> = rows
                .iter()
                .filter(|row| row.execution[4] == "ForeignBlocker")
                .collect();
            assert_eq!(foreign.len() as i64, n);
            assert!(foreign.iter().all(|row| row.execution[14] == 5));
        }
    }

    #[test]
    #[hardwon("#14219: module-wide blocker reads must seek past named blockers")]
    fn named_blockers_are_not_scanned() {
        let mut steps = Vec::new();
        for n in [1i64, 64] {
            let (rows, count) = capture(&fixture(0, 0, n));
            assert!(
                rows.iter()
                    .all(|row| row.execution[4] != "ConditionalExport")
            );
            steps.push(count);
        }
        assert!(
            steps[1].saturating_sub(steps[0]) < 63,
            "native module lookup must not scan per-name blockers: {steps:?}"
        );
    }
}

#[cfg(test)]
mod summary_reader_coverage {
    use super::Reader;

    #[test]
    fn production_foreign_readers_are_summary_backed() {
        let readers: Vec<_> = Reader::ALL
            .iter()
            .copied()
            .filter(|reader| !matches!(reader, Reader::DependencyExports))
            .collect();
        let names: Vec<_> = readers.iter().map(|reader| reader.as_str()).collect();
        assert_eq!(
            names,
            [
                "rust_crate_insert_foreign",
                "rust_crate_containers_all",
                "rust_crate_foreign_reexport_steps",
                "rust_crate_foreign_glob_steps",
                "rust_crate_canonical_dependency_declarations",
                "rust_crate_macro_use_imports",
                "rust_crate_public_surface_lookup",
                "rust_binding_foreign",
                "rust_crate_public_surface_bindings",
                "rust_crate_public_surface_globs",
                "rust_crate_public_surface_inventories",
                "rust_binding_foreign_macro",
                "rust_binding_foreign_root",
                "rust_binding_unproven",
                "rust_crate_public_surface_aliases",
                "rust_crate_public_surface_lookup_aliases",
                "rust_binding_foreign_open",
                "rust_binding_authority_blockers",
                "rust_binding_authority_explicit_names",
                "rust_binding_authority_alternatives",
                "rust_binding_foreign_conflict",
                "rust_binding_uncertain",
                "rust_binding_ambiguity",
                "rust_binding_pending",
                "rust_binding_gap_names",
                "rust_crate_impl_declaration_groups",
            ]
        );
        for reader in readers {
            assert!(
                reader.lookup_sql().contains("summary"),
                "{} must read a selected summary",
                reader.as_str()
            );
        }
    }
}

#[cfg(test)]
mod direct_capture_cancellation_tests {
    use super::*;
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: impl declaration capture ignored cancellation and decoded every group"
    )]
    fn impl_group_capture_stops_when_the_lookup_is_cancelled() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let keys: Vec<_> = (0..10)
            .map(|item| LookupKey::Name {
                unit_key: [7; 32],
                module_path: "crate".into(),
                namespace: "type".into(),
                name: format!("Item{item}"),
            })
            .collect();
        let owner = RetentionBudget::retain_nothing();
        let capture = |token: &crate::CancellationToken| {
            capture_direct_raw(
                &conn,
                Reader::ImplDeclarationGroups,
                &keys,
                &[([7; 32], 20)],
                &owner,
                token,
            )
        };
        assert_eq!(
            capture(&crate::CancellationToken::default())
                .unwrap()
                .decoded_rows,
            10
        );
        let token = crate::CancellationToken::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let guard = attach_listener(&conn, {
            let token = token.clone();
            let calls = calls.clone();
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.contains("A symbolic declaration multiset")
                {
                    calls.fetch_add(1, Ordering::SeqCst);
                    token.cancel();
                }
            })
        });
        let result = capture(&token);
        drop(guard);
        assert!(calls.load(Ordering::SeqCst) > 0, "the lookup must run");
        assert!(matches!(result, Err(error) if error.is_cancelled()));
    }
}

#[cfg(test)]
mod binding_foreign_plan_oracle {
    use super::*;

    #[test]
    fn indexed_foreign_bindings_match_original_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE cr_capture_keys(ordinal INTEGER,kind TEXT,crate_key BLOB,path TEXT,namespace TEXT,name TEXT);
          CREATE TABLE cr_foreign(crate_key BLOB);
          CREATE TABLE cr_foreign_summary(crate_key BLOB,summary_id INTEGER);
          CREATE TABLE rust_resolution_unit_summary_exports_surface(summary_id INTEGER,module_path TEXT,namespace TEXT,name TEXT,origin TEXT,visibility TEXT,restricted_module_path TEXT,target_unit_key BLOB,target_module_path TEXT,target_name TEXT,declaration_kind TEXT,occurrences INTEGER,surface TEXT);
          CREATE INDEX rust_resolution_unit_summary_exports_surface_point ON rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,surface);
          INSERT INTO cr_foreign VALUES(x'01'),(x'02');
          INSERT INTO cr_foreign_summary VALUES(x'01',42);
          INSERT INTO cr_capture_keys VALUES(0,'module',x'01','crate',NULL,NULL),(1,'name',x'01','crate','type','Item'),(2,'name',x'01','crate','type','Absent'),(3,'module',x'02','crate',NULL,NULL),(4,'module',x'03','crate',NULL,NULL);").unwrap();
        for i in 0..128 {
            conn.execute("INSERT INTO rust_resolution_unit_summary_exports_surface VALUES(42,'crate','type',?1,'declaration','public',NULL,NULL,NULL,NULL,'struct',1,'production')", [format!("Item{i}")]).unwrap();
        }
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_exports_surface VALUES(42,'crate','type','Item','declaration','public',NULL,NULL,NULL,NULL,'struct',2,'production'),(42,'crate','type','Item','declaration','public',NULL,NULL,NULL,NULL,'struct',3,'production'),(99,'crate','type','Item','declaration','public',NULL,NULL,NULL,NULL,'struct',7,'production'),(42,'crate','type','Private','declaration','private',NULL,NULL,NULL,NULL,'struct',1,'production');").unwrap();
        let current = Reader::BindingForeign.lookup_sql();
        let original = current.replace(
            " INDEXED BY rust_resolution_unit_summary_exports_surface_point",
            "",
        );
        let read = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
            conn.prepare(sql)
                .unwrap()
                .query_map(["production"], |row| (0..4).map(|i| row.get(i)).collect())
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let expected = read(&original);
        assert_eq!(expected.len(), 133);
        assert_eq!(read(current), expected);
    }
}

#[cfg(test)]
mod surface_inventory_plan_oracle {
    use super::*;

    #[test]
    fn selected_summary_inventories_match_original_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE cr_capture_keys(ordinal INTEGER,crate_key BLOB,path TEXT);
          CREATE TABLE cr_foreign_summary(crate_key BLOB,summary_id INTEGER);
          CREATE TABLE rust_resolution_unit_summary_gaps(summary_id INTEGER NOT NULL,gap_kind TEXT NOT NULL,subject TEXT NOT NULL,PRIMARY KEY(summary_id,gap_kind,subject)) WITHOUT ROWID;
          CREATE INDEX rust_resolution_unit_summary_gaps_subject ON rust_resolution_unit_summary_gaps(gap_kind,subject,summary_id);
          INSERT INTO cr_capture_keys VALUES(0,x'01','crate'),(1,x'01','crate::missing'),(2,x'02','crate'),(3,x'03','crate');
          INSERT INTO cr_foreign_summary VALUES(x'01',42),(x'02',43);
          INSERT INTO rust_resolution_unit_summary_gaps VALUES(42,'open_export_inventory','crate'),(43,'other','crate'),(99,'open_export_inventory','crate::missing');").unwrap();
        for i in 0..128 {
            conn.execute("INSERT INTO rust_resolution_unit_summary_gaps VALUES(?1,'open_export_inventory','crate')", [i + 100]).unwrap();
        }
        let current = Reader::SurfaceInventories.lookup_sql();
        let original = current.replace("CROSS JOIN rust_resolution_unit_summary_gaps g WHERE s.crate_key=k.crate_key AND g.summary_id=s.summary_id", "JOIN rust_resolution_unit_summary_gaps g ON g.summary_id=s.summary_id WHERE s.crate_key=k.crate_key");
        let read = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
            conn.prepare(sql)
                .unwrap()
                .query_map([], |row| (0..4).map(|i| row.get(i)).collect())
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let expected = read(&original);
        assert_eq!(expected.len(), 4);
        assert_eq!(read(current), expected);
    }
}

#[cfg(test)]
mod authority_alternatives_plan_oracle {
    use super::*;

    #[test]
    fn selected_generated_alternatives_match_original_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE cr_capture_keys(ordinal INTEGER,kind TEXT,crate_key BLOB,path TEXT,namespace TEXT,name TEXT);
          CREATE TABLE cr_foreign(crate_key BLOB);
          CREATE TABLE cr_foreign_summary(crate_key BLOB,summary_id INTEGER);
          CREATE TABLE rust_resolution_unit_summary_generated_names(summary_id INTEGER,module_path TEXT,namespace TEXT,name TEXT,visibility TEXT,restricted_module_path TEXT,name_occurrences INTEGER);
          CREATE INDEX generated_name ON rust_resolution_unit_summary_generated_names(name,namespace,summary_id);
          INSERT INTO cr_foreign VALUES(x'01'),(x'02');
          INSERT INTO cr_foreign_summary VALUES(x'01',42);
          INSERT INTO cr_capture_keys VALUES(0,'name',x'01','crate','type','Item'),(1,'name',x'01','crate','type','Missing'),(2,'name',x'02','crate','type','Item'),(3,'name',x'03','crate','type','Item'),(4,'module',x'01','crate',NULL,NULL);
          INSERT INTO rust_resolution_unit_summary_generated_names VALUES(42,'crate','type','Item','public',NULL,2),(42,'crate','type','Item','public',NULL,3),(42,'crate','type','Item','crate',NULL,4),(42,'crate','value','Item','public',NULL,7),(99,'crate','type','Item','public',NULL,8);").unwrap();
        for i in 0..128 {
            conn.execute("INSERT INTO rust_resolution_unit_summary_generated_names VALUES(?1,'crate','type','Item','public',NULL,1)", [100 + i]).unwrap();
        }
        let current = Reader::AuthorityAlternatives.lookup_sql();
        let original = current
            .replace(
                "FROM cr_capture_keys k CROSS JOIN cr_foreign_summary publication",
                "FROM cr_capture_keys k JOIN cr_foreign_summary publication",
            )
            .replace(
                "CROSS JOIN rust_resolution_unit_summary_generated_names g ON",
                "JOIN rust_resolution_unit_summary_generated_names g ON",
            );
        let read = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
            conn.prepare(sql)
                .unwrap()
                .query_map([], |row| (0..4).map(|i| row.get(i)).collect())
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let expected = read(&original);
        assert_eq!(expected.len(), 4);
        assert_eq!(read(current), expected);
    }
}
