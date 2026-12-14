//! Name-keyed reverse gaps of mixed JVM workspaces, read through the nominal
//! reverse request. Producers do not emit these gaps yet, so every fixture
//! publishes its gaps by hand on top of the facts a real adapter produced.

use brokk_bifrost_analysis::analyzer::resolution::ResolutionCompletion;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::{
    MutableGenerationProject, parsed_operation_state,
};
use brokk_bifrost_analysis::analyzer::store::{
    ConcreteAnalyzerStore, PersistBatchTargets, WorkspaceFileRow, WorkspaceId,
    WorkspacePackageFileRow, WorkspaceSnapshots,
};
use brokk_bifrost_analysis::analyzer::store_bridge::parsed_blob::AnalyzerStoreEngineExt;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ResolutionGapKind, ResolutionNameId, ResolutionNamespace, ResolutionRouteGap,
    ResolutionSiteKind,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_utils::rel_path_string;
use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;
use brokk_bifrost_jvm_analysis::analyzer::kotlin::adapter::KotlinAdapter;
use brokk_bifrost_jvm_analysis::analyzer::scala::adapter::ScalaAdapter;
use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;
use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationInput;
use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;
use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;
use brokk_bifrost_store::analyzer::store::resolution_operation::nominal_reverse::{
    NominalReverseCandidateOutcome, NominalReverseCandidateSet, NominalReverseConfirmed,
};
use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;
use brokk_bifrost_store::analyzer::store::workspace_inputs::WorkspaceConfigurationInput;
use git2::{ObjectType, Oid};
use std::collections::BTreeMap;
use std::sync::Arc;

/// One gap published by hand into a file's resolution facts.
#[derive(Clone, Copy)]
enum HandGap {
    /// A name-keyed reverse boundary of the given kind.
    Convention {
        kind: ResolutionGapKind,
        name: &'static str,
        namespace: ResolutionNamespace,
    },
    /// The existing omitted-reference route, which also opens enumeration.
    Omitted {
        name: &'static str,
        namespace: ResolutionNamespace,
    },
}

const fn boundary(name: &'static str, namespace: ResolutionNamespace) -> HandGap {
    HandGap::Convention {
        kind: ResolutionGapKind::ConventionBoundary,
        name,
        namespace,
    }
}

#[derive(Clone)]
struct Source {
    storage: &'static str,
    path: &'static str,
    text: &'static str,
    gaps: Vec<HandGap>,
}

fn source(storage: &'static str, path: &'static str, text: &'static str) -> Source {
    Source {
        storage,
        path,
        text,
        gaps: Vec::new(),
    }
}

impl Source {
    fn with_gaps(mut self, gaps: &[HandGap]) -> Self {
        self.gaps = gaps.to_vec();
        self
    }
}

fn language_of(storage: &str) -> Language {
    match storage {
        "java" => Language::Java,
        "kotlin" => Language::Kotlin,
        "scala" => Language::Scala,
        other => panic!("not a JVM storage language: {other}"),
    }
}

/// Publish the hand-written gaps on top of the adapter's facts.
fn hand_publish(state: &mut FileState, gaps: &[HandGap]) {
    if gaps.is_empty() {
        return;
    }
    let facts = &mut state.resolution_facts;
    let scope = facts.scopes[0].id;
    let mut known = facts
        .names
        .iter()
        .map(|name| (name.spelling.clone(), name.id))
        .collect::<std::collections::HashMap<String, ResolutionNameId>>();
    // Every gap of a file shares one site, as a producer's gaps at one
    // construct do: each persisted origin must lower against its own route.
    let site = facts.add_site(scope, ResolutionSiteKind::UnsupportedRoute, 0, 0);
    for gap in gaps {
        match *gap {
            HandGap::Convention {
                kind,
                name,
                namespace,
            } => {
                let name = facts
                    .intern_name(&mut known, name)
                    .expect("gap names are not empty");
                facts.add_convention_gap(site, kind, name, namespace);
            }
            HandGap::Omitted { name, namespace } => {
                let terminal = facts
                    .intern_name(&mut known, name)
                    .expect("gap names are not empty");
                facts.add_route_gap(
                    site,
                    ResolutionRouteGap::OmittedReference {
                        scope,
                        terminal: Some(terminal),
                        namespace: Some(namespace),
                    },
                );
            }
        }
    }
}

struct Workspace {
    project_root: tempfile::TempDir,
    store: ConcreteAnalyzerStore,
    project: MutableGenerationProject,
    workspace_id: WorkspaceId,
    files: BTreeMap<&'static str, Source>,
    states: BTreeMap<&'static str, Arc<FileState>>,
    snapshots: WorkspaceSnapshots,
    languages: Vec<SelectedResolutionLanguage>,
}

impl Workspace {
    fn new() -> Self {
        let project_root = tempfile::tempdir().unwrap();
        let store =
            ConcreteAnalyzerStore::open_persistent(&project_root.path().join("store.db")).unwrap();
        let project = MutableGenerationProject::new(project_root.path(), Language::Java);
        Self {
            project_root,
            store,
            project,
            workspace_id: WorkspaceId(
                "9595959595959595959595959595959595959595959595959595959595959595".to_owned(),
            ),
            files: BTreeMap::new(),
            states: BTreeMap::new(),
            snapshots: WorkspaceSnapshots::default(),
            languages: Vec::new(),
        }
    }

    fn with(sources: &[Source]) -> Self {
        let mut workspace = Self::new();
        workspace.publish(sources);
        workspace
    }

    /// Add or replace files and publish every selected file again; a file
    /// whose content is unchanged keeps its blob.
    fn publish(&mut self, sources: &[Source]) {
        for source in sources {
            self.files.insert(source.path, source.clone());
        }
        let mut prepared = Vec::new();
        let mut rows = BTreeMap::<&'static str, Vec<WorkspaceFileRow>>::new();
        let mut packages = BTreeMap::<&'static str, Vec<WorkspacePackageFileRow>>::new();
        let mut generations = BTreeMap::new();
        for file in self.files.values() {
            let generation = *generations.entry(file.storage).or_insert_with(|| {
                self.store
                    .ensure_resolution_producer_epoch(file.storage, language_of(file.storage))
                    .unwrap();
                self.store
                    .ensure_language_epoch_value(file.storage, "name-keyed-gap-v1")
                    .unwrap()
            });
            let (mut state, _) = match file.storage {
                "java" => parsed_operation_state(
                    self.project_root.path(),
                    file.path,
                    file.text,
                    &JavaAdapter,
                ),
                "kotlin" => parsed_operation_state(
                    self.project_root.path(),
                    file.path,
                    file.text,
                    &KotlinAdapter,
                ),
                _ => parsed_operation_state(
                    self.project_root.path(),
                    file.path,
                    file.text,
                    &ScalaAdapter,
                ),
            };
            hand_publish(
                Arc::get_mut(&mut state).expect("the fixture owns its file state"),
                &file.gaps,
            );
            // A hand-published gap changes the facts, not the source text, so
            // key the blob by the facts' gaps as well.
            let identity = format!("{}\n{:?}", file.text, file.gaps.len())
                + &file
                    .gaps
                    .iter()
                    .map(|gap| match gap {
                        HandGap::Convention {
                            kind,
                            name,
                            namespace,
                        } => format!("{kind:?}{name}{namespace:?}"),
                        HandGap::Omitted { name, namespace } => {
                            format!("omitted{name}{namespace:?}")
                        }
                    })
                    .collect::<String>();
            let oid = Oid::hash_object(ObjectType::Blob, identity.as_bytes()).unwrap();
            let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, file.storage);
            let package = state.package_name.clone();
            self.states.insert(file.path, state.clone());
            macro_rules! prepare {
                ($adapter:expr) => {
                    prepared.push(
                        ConcreteAnalyzerStore::prepare_parsed_blob(
                            &key, generation, $adapter, state,
                        )
                        .unwrap(),
                    )
                };
            }
            match file.storage {
                "java" => prepare!(&JavaAdapter),
                "kotlin" => prepare!(&KotlinAdapter),
                _ => prepare!(&ScalaAdapter),
            }
            rows.entry(file.storage)
                .or_default()
                .push(WorkspaceFileRow {
                    decision: None,
                    rel_path: file.path.to_owned(),
                    blob_oid: oid,
                });
            packages
                .entry(file.storage)
                .or_default()
                .push(WorkspacePackageFileRow {
                    package_name: package,
                    rel_path: file.path.to_owned(),
                });
        }
        let (outcomes, _) = self
            .store
            .persist_prepared_blobs(prepared, PersistBatchTargets::PRODUCTION)
            .unwrap();
        assert!(
            outcomes.iter().all(|outcome| outcome.error.is_none()),
            "{outcomes:?}"
        );
        let configuration = [WorkspaceConfigurationInput::new(
            "pom.xml".to_owned(),
            b"<project><groupId>test</groupId><artifactId>mixed-jvm</artifactId><version>1</version></project>"
                .to_vec()
                .into_boxed_slice(),
        )];
        self.snapshots = WorkspaceSnapshots::default();
        self.languages.clear();
        for (storage, rows) in rows {
            let snapshot = self
                .store
                .sync_workspace_inputs_for_workspace(
                    &self.workspace_id,
                    storage,
                    generations[storage],
                    &rows,
                    &[],
                    &[],
                    &packages[storage],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                )
                .unwrap();
            self.snapshots.insert(storage.to_owned(), snapshot);
            self.languages.push(SelectedResolutionLanguage::new(
                storage,
                language_of(storage),
            ));
        }
        self.store
            .reconcile_jvm_package_contexts(&self.snapshots)
            .unwrap();
    }

    fn target(&self, path: &str, short_name: &str, kind: fn(&CodeUnit) -> bool) -> CodeUnit {
        self.states
            .values()
            .flat_map(|state| state.declarations.iter())
            .find(|unit| {
                unit.short_name() == short_name
                    && kind(unit)
                    && rel_path_string(unit.source()) == path
            })
            .cloned()
            .unwrap_or_else(|| {
                let available = self
                    .states
                    .values()
                    .flat_map(|state| state.declarations.iter())
                    .map(|unit| {
                        format!(
                            "{} {:?} {:?}",
                            unit.short_name(),
                            unit.fq_segments_debug(),
                            unit.source().rel_path()
                        )
                    })
                    .collect::<Vec<_>>();
                panic!("no declaration {short_name} in {path}; available: {available:#?}")
            })
    }

    /// The class-shaped declaration of one source file whose fq segments end
    /// with the given (kind, name) pair, such as a Scala object.
    fn class_with_last_segment(&self, path: &str, kind: &str, name: &str) -> CodeUnit {
        self.states
            .values()
            .flat_map(|state| state.declarations.iter())
            .find(|unit| {
                unit.is_class()
                    && rel_path_string(unit.source()) == path
                    && unit
                        .fq_segments_debug()
                        .last()
                        .is_some_and(|(k, n)| *k == kind && n == name)
            })
            .cloned()
            .unwrap_or_else(|| panic!("no class ending {kind} {name} in {path}"))
    }

    /// The declaration with this short name and parameter signature.
    fn target_signed(&self, path: &str, short_name: &str, signature: &str) -> CodeUnit {
        self.states
            .values()
            .flat_map(|state| state.declarations.iter())
            .find(|unit| {
                unit.short_name() == short_name
                    && unit.signature() == Some(signature)
                    && rel_path_string(unit.source()) == path
            })
            .cloned()
            .unwrap_or_else(|| panic!("no declaration {short_name}{signature} in {path}"))
    }

    fn candidates(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Option<NominalReverseCandidateSet> {
        self.try_candidates(target, cancellation).unwrap()
    }

    fn outcome(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<NominalReverseCandidateOutcome, brokk_bifrost_store::analyzer::store::StoreError>
    {
        let admission = CancellationToken::new();
        let operation = match self
            .store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &self.project,
                    &self.workspace_id,
                    &self.snapshots,
                    &self.languages,
                    &[],
                ),
                &admission,
            )
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
            _ => panic!("the fixture selection must open Ready"),
        };
        operation.nominal_reverse_candidate_sites(target, cancellation)
    }

    fn try_candidates(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> Result<Option<NominalReverseCandidateSet>, brokk_bifrost_store::analyzer::store::StoreError>
    {
        Ok(match self.outcome(target, cancellation)? {
            NominalReverseCandidateOutcome::Ready(candidates) => Some(candidates),
            NominalReverseCandidateOutcome::Cancelled => None,
            _ => panic!("the fixture target must be covered"),
        })
    }

    /// Whether the target's candidate stage is Complete; `None` when the
    /// target is not a covered reverse target at all.
    fn complete_if_covered(&self, target: &CodeUnit) -> Option<bool> {
        match self.outcome(target, &CancellationToken::new()).unwrap() {
            NominalReverseCandidateOutcome::Ready(candidates) => {
                Some(candidates.completion == ResolutionCompletion::Complete)
            }
            _ => None,
        }
    }

    fn confirmed(&self, target: &CodeUnit) -> NominalReverseConfirmed {
        let admission = CancellationToken::new();
        let operation = match self
            .store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &self.project,
                    &self.workspace_id,
                    &self.snapshots,
                    &self.languages,
                    &[],
                ),
                &admission,
            )
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => operation,
            _ => panic!("the fixture selection must open Ready"),
        };
        let NominalReverseCandidateOutcome::Ready(candidates) = operation
            .nominal_reverse_candidate_sites(target, &admission)
            .unwrap()
        else {
            panic!("the fixture target must be covered");
        };
        let SelectedResolutionOperationOutcome::Native(confirmed) = operation
            .confirm_nominal_reverse_candidates(
                candidates,
                &admission,
                &mut SelectedResolutionContextMetrics,
            )
            .unwrap()
            .0
        else {
            panic!("selected JVM confirmation must produce a native result");
        };
        confirmed
    }

    fn complete(&self, target: &CodeUnit) -> bool {
        let candidates = self
            .candidates(target, &CancellationToken::new())
            .expect("an uncancelled request answers");
        candidates.completion == ResolutionCompletion::Complete
    }

    fn incomplete_among(&self, targets: &[(&str, CodeUnit)]) -> Vec<String> {
        targets
            .iter()
            .filter(|(_, unit)| !self.complete(unit))
            .map(|(label, _)| (*label).to_owned())
            .collect()
    }

    fn gap_rows(&self) -> Vec<(i64, i64, i64, i64, i64)> {
        let connection = rusqlite::Connection::open_with_flags(
            self.project_root.path().join("store.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut statement = connection
            .prepare(
                "SELECT gap.covers, gap.subject, gap.lookup, reason.origin, gap.gap
                 FROM resolution_gaps AS gap
                 JOIN resolution_gap_reasons AS reason
                   ON reason.blob_id=gap.blob_id AND reason.reason=gap.reason
                 WHERE gap.covers IN (1, 6)
                 ORDER BY gap.covers, gap.lookup, reason.origin, gap.gap",
            )
            .unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
}

fn is_function(unit: &CodeUnit) -> bool {
    unit.is_function()
}
fn is_field(unit: &CodeUnit) -> bool {
    unit.is_field()
}
fn is_class(unit: &CodeUnit) -> bool {
    unit.is_class()
}

const R_JAVA: &str =
    "package p; public class R { public R() {} public void next() {} public void other() {} }\n";
const FIELDS_JAVA: &str = "package p; public class Fields { public int next; }\n";
const NEXT_JAVA: &str = "package p; public class next {}\n";
const GAPPY_JAVA: &str = "package p; class Gappy { void m() {} }\n";

fn java_sources(gaps: &[HandGap]) -> Vec<Source> {
    vec![
        source("java", "src/p/R.java", R_JAVA),
        source("java", "src/p/Fields.java", FIELDS_JAVA),
        source("java", "src/p/next.java", NEXT_JAVA),
        source("java", "src/p/Gappy.java", GAPPY_JAVA).with_gaps(gaps),
    ]
}

struct JavaTargets {
    method_next: CodeUnit,
    method_other: CodeUnit,
    field_next: CodeUnit,
    type_next: CodeUnit,
    type_r: CodeUnit,
    constructor_r: CodeUnit,
}

impl JavaTargets {
    fn of(workspace: &Workspace) -> Self {
        Self {
            method_next: workspace.target("src/p/R.java", "R.next", is_function),
            method_other: workspace.target("src/p/R.java", "R.other", is_function),
            field_next: workspace.target("src/p/Fields.java", "Fields.next", is_field),
            type_next: workspace.target("src/p/next.java", "next", is_class),
            type_r: workspace.target("src/p/R.java", "R", is_class),
            constructor_r: workspace.target("src/p/R.java", "R.R", is_function),
        }
    }

    fn labelled(&self) -> Vec<(&'static str, CodeUnit)> {
        vec![
            ("R.next()", self.method_next.clone()),
            ("R.other()", self.method_other.clone()),
            ("Fields.next", self.field_next.clone()),
            ("class next", self.type_next.clone()),
            ("class R", self.type_r.clone()),
            ("R()", self.constructor_r.clone()),
        ]
    }
}

// P1(a), committed failing first: an isolated covers-6 row (no covers-1 row)
// in a Java-only workspace, so the blanket peer rule cannot mask the answer.
#[test]
fn an_isolated_name_keyed_gap_opens_exactly_the_targets_it_can_name() {
    // (gap, the targets that must be Incomplete)
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        // Same-language control: no gap, nothing is open.
        ("no gap", vec![], vec![]),
        // Java Callable reaches methods only: not a field, a class or another method.
        (
            "(Callable, next)",
            vec![boundary("next", ResolutionNamespace::Callable)],
            vec!["R.next()"],
        ),
        (
            "(Value, next)",
            vec![boundary("next", ResolutionNamespace::Value)],
            vec!["Fields.next"],
        ),
        (
            "(Type, next)",
            vec![boundary("next", ResolutionNamespace::Type)],
            vec!["class next"],
        ),
        // The type R and its other members stay complete; only the constructor opens.
        (
            "(Constructor, R)",
            vec![boundary("R", ResolutionNamespace::Constructor)],
            vec!["R()"],
        ),
        // A TypeOrValue gap is stored as (Value, x) and (Type, x): it reaches a
        // field and a type, never a method.
        (
            "TypeOrValue next",
            vec![boundary("next", ResolutionNamespace::TypeOrValue)],
            vec!["Fields.next", "class next"],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&java_sources(&gaps));
        let targets = JavaTargets::of(&workspace);
        let mut incomplete = workspace.incomplete_among(&targets.labelled());
        incomplete.sort();
        let mut expected = expected
            .iter()
            .map(|label| (*label).to_owned())
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(incomplete, expected, "gap {label}");
    }
}

fn incomplete_labels(workspace: &Workspace, targets: &[(&str, CodeUnit)]) -> Vec<String> {
    let mut labels = workspace.incomplete_among(targets);
    labels.sort();
    labels
}

fn labels(expected: &[&str]) -> Vec<String> {
    let mut labels = expected
        .iter()
        .map(|label| (*label).to_owned())
        .collect::<Vec<_>>();
    labels.sort();
    labels
}

#[test]
fn an_omitted_reference_gap_is_covered_by_its_enumeration_row() {
    // The omitted-reference route keeps its covers-1 row, which opens every
    // target of the file, and publishes its name-keyed row besides. The
    // name-keyed reader ignores that origin, so an unrelated target is open
    // through the mount inventory alone.
    let workspace = Workspace::with(&java_sources(&[HandGap::Omitted {
        name: "zzz",
        namespace: ResolutionNamespace::Callable,
    }]));
    let targets = JavaTargets::of(&workspace);
    let rows = workspace.gap_rows();
    assert!(rows.iter().any(|row| row.0 == 1), "{rows:?}");
    assert!(rows.iter().any(|row| row.0 == 6 && row.1 == -1), "{rows:?}");
    assert_eq!(
        incomplete_labels(&workspace, &targets.labelled()),
        labels(&[
            "R.next()",
            "R.other()",
            "Fields.next",
            "class next",
            "class R",
            "R()"
        ])
    );
}

#[test]
fn a_qualified_reference_gap_is_covered_by_its_nominated_row() {
    // `x.next()` with an unresolvable receiver publishes a qualified-reference
    // gap that keeps its identifier: the site is nominated for `next` and its
    // confirmation is Undecided, so the target is open without the name-keyed
    // reader, and an unrelated target stays complete.
    let mut sources = java_sources(&[]);
    sources.retain(|file| file.path != "src/p/Gappy.java");
    sources.push(source(
        "java",
        "src/p/Gappy.java",
        "package p; class Gappy { void m(Missing x) { x.next(); } }\n",
    ));
    let workspace = Workspace::with(&sources);
    let targets = JavaTargets::of(&workspace);
    assert!(
        workspace
            .gap_rows()
            .iter()
            .any(|row| row.0 == 6 && row.1 == -1),
        "the qualified reference publishes a name-keyed row: {:?}",
        workspace.gap_rows()
    );
    let candidates = workspace
        .candidates(&targets.method_next, &CancellationToken::new())
        .unwrap();
    assert!(
        candidates
            .candidates
            .iter()
            .any(|candidate| candidate.locator.relative_path() == "src/p/Gappy.java"),
        "the qualified site is nominated by its spelling: {candidates:#?}"
    );
    let confirmed = workspace.confirmed(&targets.method_next);
    assert_ne!(
        confirmed.completion,
        ResolutionCompletion::Complete,
        "an unresolved receiver is Undecided"
    );
    let other = workspace.confirmed(&targets.method_other);
    assert_eq!(other.completion, ResolutionCompletion::Complete);
}

#[test]
fn scala_boundary_gaps_reach_callables_values_and_objects_by_the_referencing_rule() {
    let scala = |gaps: &[HandGap], referencing: &'static str| {
        let (path, text) = match referencing {
            "scala" => ("src/p/Use.scala", "package p\nclass Use\n"),
            "java" => ("src/p/Use.java", "package p; class Use {}\n"),
            _ => ("src/p/Use.kt", "package p\nclass Use\n"),
        };
        vec![
            source(
                "scala",
                "src/p/A.scala",
                "package p\nclass A { def f(): Int = 1 }\n",
            ),
            source(
                "scala",
                "src/p/B.scala",
                "package p\nclass B { val f: Int = 1 }\n",
            ),
            source("scala", "src/p/F.scala", "package p\nclass f\n"),
            source(referencing, path, text).with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, &str, Vec<HandGap>, Vec<&str>)> = vec![
        (
            "scala",
            "scala (Callable, f)",
            vec![boundary("f", ResolutionNamespace::Callable)],
            vec!["def f", "val f", "class f"],
        ),
        (
            "scala",
            "scala TypeOrValue f",
            vec![boundary("f", ResolutionNamespace::TypeOrValue)],
            vec!["val f", "class f"],
        ),
        (
            "scala",
            "scala both",
            vec![
                boundary("f", ResolutionNamespace::Callable),
                boundary("f", ResolutionNamespace::TypeOrValue),
            ],
            vec!["def f", "val f", "class f"],
        ),
        (
            "java",
            "java (Callable, f)",
            vec![boundary("f", ResolutionNamespace::Callable)],
            vec!["def f"],
        ),
        (
            "kotlin",
            "kotlin (Callable, f)",
            vec![boundary("f", ResolutionNamespace::Callable)],
            // A Kotlin call position also looks a type up, so the class f opens.
            vec!["def f", "class f"],
        ),
    ];
    for (referencing, label, gaps, expected) in cases {
        let workspace = Workspace::with(&scala(&gaps, referencing));
        let targets = vec![
            (
                "def f",
                workspace.target("src/p/A.scala", "A.f", is_function),
            ),
            ("val f", workspace.target("src/p/B.scala", "B.f", is_field)),
            ("class f", workspace.target("src/p/F.scala", "f", is_class)),
        ];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn a_kotlin_callable_gap_reaches_operator_functions_and_invoke_properties() {
    let kotlin = |gaps: &[HandGap]| {
        vec![
            source(
                "kotlin",
                "src/p/Op.kt",
                "package p\nclass Op { operator fun plus(o: Op): Op = o }\n",
            ),
            source(
                "kotlin",
                "src/p/Holder.kt",
                "package p\nclass Inv { operator fun invoke() {} }\nclass Holder { val plus: Inv = Inv() }\n",
            ),
            source("kotlin", "src/p/Use.kt", "package p\nclass Use\n").with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", vec![], vec![]),
        (
            // A Kotlin property binds the callable namespace as well (a
            // call of it is an `invoke`), so a callable gap reaches it.
            "(Callable, plus)",
            vec![boundary("plus", ResolutionNamespace::Callable)],
            vec!["Op.plus()", "Holder.plus"],
        ),
        (
            "(Value, plus)",
            vec![boundary("plus", ResolutionNamespace::Value)],
            vec!["Holder.plus"],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&kotlin(&gaps));
        let targets = vec![
            (
                "Op.plus()",
                workspace.target("src/p/Op.kt", "Op.plus", is_function),
            ),
            (
                "Holder.plus",
                workspace.target("src/p/Holder.kt", "Holder.plus", is_field),
            ),
        ];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn incremental_publication_agrees_with_a_cold_workspace() {
    let gap = [boundary("next", ResolutionNamespace::Callable)];
    let mut incremental = Workspace::with(&java_sources(&[]));
    let targets = JavaTargets::of(&incremental);
    assert_eq!(
        incomplete_labels(&incremental, &targets.labelled()),
        labels(&[])
    );
    // Add the gap-bearing construct to a peer file.
    incremental.publish(&[source("java", "src/p/Gappy.java", GAPPY_JAVA).with_gaps(&gap)]);
    let cold = Workspace::with(&java_sources(&gap));
    let cold_targets = JavaTargets::of(&cold);
    assert_eq!(
        incomplete_labels(&incremental, &targets.labelled()),
        incomplete_labels(&cold, &cold_targets.labelled())
    );
    assert_eq!(
        incomplete_labels(&incremental, &targets.labelled()),
        labels(&["R.next()"])
    );
    // Remove it again.
    incremental.publish(&[source("java", "src/p/Gappy.java", GAPPY_JAVA)]);
    assert_eq!(
        incomplete_labels(&incremental, &targets.labelled()),
        labels(&[])
    );
}

#[test]
fn a_cancelled_gap_read_is_never_a_complete_answer() {
    let workspace = Workspace::with(&java_sources(&[boundary(
        "next",
        ResolutionNamespace::Callable,
    )]));
    let targets = JavaTargets::of(&workspace);
    let baseline = workspace
        .candidates(&targets.method_next, &CancellationToken::new())
        .unwrap()
        .completion;
    assert_ne!(baseline, ResolutionCompletion::Complete);
    let mut cancelled = 0;
    for checks in 1..=300 {
        let token = CancellationToken::cancel_after_checks_for_test(checks);
        match workspace.try_candidates(&targets.method_next, &token) {
            Ok(None) => cancelled += 1,
            // Other candidate readers surface an interrupted statement as an
            // error; either way the request is not a Complete answer.
            Err(error) if error.is_sqlite_interrupted() => cancelled += 1,
            Err(error) => panic!("after {checks} checks: {error:?}"),
            Ok(Some(candidates)) => {
                assert_ne!(
                    candidates.completion,
                    ResolutionCompletion::Complete,
                    "after {checks} checks a finished request is never Complete"
                );
                assert!(
                    candidates.completion == baseline
                        || format!("{:?}", candidates.completion).contains("Cancelled"),
                    "after {checks} checks a finished request keeps the gap or reports the cancellation: {:?}",
                    candidates.completion
                );
            }
        }
    }
    assert!(cancelled > 0, "the sweep must observe cancellation");
}

#[test]
fn an_unreadable_gap_reason_reads_as_open() {
    let workspace = Workspace::with(&java_sources(&[boundary(
        "next",
        ResolutionNamespace::Callable,
    )]));
    let targets = JavaTargets::of(&workspace);
    assert!(!workspace.complete(&targets.method_next));
    {
        let connection =
            rusqlite::Connection::open(workspace.project_root.path().join("store.db")).unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        // Corrupt the gap row's reason, so the reason join finds nothing.
        let removed = connection
            .execute("DELETE FROM resolution_gap_reasons WHERE origin=34", [])
            .unwrap();
        assert_eq!(removed, 1);
    }
    assert!(
        !workspace.complete(&targets.method_next),
        "a gap row without its reason must stay open"
    );
    assert!(
        workspace.complete(&targets.method_other),
        "an unrelated target is not opened by the corrupt row"
    );
}

#[test]
fn an_unrecognized_gap_origin_is_corruption_never_an_absent_gap() {
    let workspace = Workspace::with(&java_sources(&[boundary(
        "next",
        ResolutionNamespace::Callable,
    )]));
    let targets = JavaTargets::of(&workspace);
    assert!(!workspace.complete(&targets.method_next));
    {
        let connection =
            rusqlite::Connection::open(workspace.project_root.path().join("store.db")).unwrap();
        connection
            .execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        // A persisted code this build cannot decode: it matches no key's
        // origin list, so a filter on the list would silently drop the gap.
        let changed = connection
            .execute(
                "UPDATE resolution_gap_reasons SET origin=9999 WHERE origin=34",
                [],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    match workspace.try_candidates(&targets.method_next, &CancellationToken::new()) {
        Err(error) => assert!(
            error.to_string().contains("origin"),
            "a typed corruption error names the origin: {error:?}"
        ),
        Ok(candidates) => assert_ne!(
            candidates.map(|candidates| candidates.completion),
            Some(ResolutionCompletion::Complete),
            "an undecodable gap origin must never read as no gap"
        ),
    }
}

#[test]
fn a_jvm_alias_spelling_of_a_kotlin_target_keys_its_gap() {
    // `@JvmName` gives the member a second spelling that only Java sources
    // write: a Java file's boundary gap keyed `decodeForJava` reaches it.
    let sources = |gaps: &[HandGap]| {
        vec![
            source(
                "kotlin",
                "src/p/Codec.kt",
                "package p\nclass Codec {\n    @JvmName(\"decodeForJava\") fun decode(): Int = 1\n    fun other(): Int = 2\n}\n",
            ),
            source("java", "src/p/Use.java", "package p; class Use {}\n").with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", vec![], vec![]),
        (
            "authored spelling",
            vec![boundary("decode", ResolutionNamespace::Callable)],
            vec!["Codec.decode()"],
        ),
        (
            "alias spelling",
            vec![boundary("decodeForJava", ResolutionNamespace::Callable)],
            vec!["Codec.decode()"],
        ),
        (
            "unrelated spelling",
            vec![boundary("other2", ResolutionNamespace::Callable)],
            vec![],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&sources(&gaps));
        let targets = vec![
            (
                "Codec.decode()",
                workspace.target("src/p/Codec.kt", "Codec.decode", is_function),
            ),
            (
                "Codec.other()",
                workspace.target("src/p/Codec.kt", "Codec.other", is_function),
            ),
        ];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn a_scala_case_class_companion_spelling_keys_its_gap() {
    // `Point(1)` calls the generated companion `apply`: a boundary gap keyed
    // `apply` reaches the case class, and a gap keyed by anything else does not.
    let sources = |gaps: &[HandGap]| {
        vec![
            source(
                "scala",
                "src/p/Point.scala",
                "package p\ncase class Point(x: Int)\n",
            ),
            source("scala", "src/p/Use.scala", "package p\nclass Use\n").with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", vec![], vec![]),
        (
            "apply",
            vec![boundary("apply", ResolutionNamespace::Callable)],
            vec!["Point"],
        ),
        (
            "unrelated",
            vec![boundary("applyx", ResolutionNamespace::Callable)],
            vec![],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&sources(&gaps));
        let targets = vec![(
            "Point",
            workspace.target("src/p/Point.scala", "Point", is_class),
        )];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn a_constructor_gap_never_opens_a_method_named_like_its_class() {
    // `void R(int)` is a legal method of class R. Java selects a constructor
    // through the constructor namespace and a method through the callable one,
    // so each gap opens only its own declaration.
    let sources = |gaps: &[HandGap]| {
        vec![
            source(
                "java",
                "src/p/R.java",
                "package p; public class R { public R() {} public void R(int a) {} }\n",
            ),
            source("java", "src/p/Use.java", "package p; class Use {}\n").with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", vec![], vec![]),
        (
            "constructor gap",
            vec![boundary("R", ResolutionNamespace::Constructor)],
            vec!["R()"],
        ),
        (
            "callable gap",
            vec![boundary("R", ResolutionNamespace::Callable)],
            vec!["R.R(int)"],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&sources(&gaps));
        let targets = vec![
            ("R()", workspace.target_signed("src/p/R.java", "R.R", "()")),
            (
                "R.R(int)",
                workspace.target_signed("src/p/R.java", "R.R", "(int)"),
            ),
        ];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn a_gap_keyed_by_an_owner_spelling_never_opens_its_members() {
    // The family carries owner segments and nomination tries them, but a gap
    // key is only a member's own name or alias: a gap keyed `Outer`, in any
    // namespace, never opens `Outer.inner()` or a field of `Outer`.
    let sources = |gaps: &[HandGap]| {
        vec![
            source(
                "java",
                "src/p/Outer.java",
                "package p; public class Outer { public int count; public void inner() {} }\n",
            ),
            source("java", "src/p/Use.java", "package p; class Use {}\n").with_gaps(gaps),
        ]
    };
    let gaps = [
        ResolutionNamespace::Type,
        ResolutionNamespace::Value,
        ResolutionNamespace::Callable,
        ResolutionNamespace::Constructor,
        ResolutionNamespace::TypeOrValue,
    ]
    .map(|namespace| boundary("Outer", namespace));
    let workspace = Workspace::with(&sources(&gaps));
    let targets = vec![
        (
            "Outer.inner()",
            workspace.target("src/p/Outer.java", "Outer.inner", is_function),
        ),
        (
            "Outer.count",
            workspace.target("src/p/Outer.java", "Outer.count", is_field),
        ),
    ];
    assert_eq!(incomplete_labels(&workspace, &targets), labels(&[]));
    // The control: the same gaps do open the class they name.
    let class = vec![(
        "class Outer",
        workspace.target("src/p/Outer.java", "Outer", is_class),
    )];
    assert_eq!(
        incomplete_labels(&workspace, &class),
        labels(&["class Outer"])
    );
}

#[test]
fn a_scala_generated_constructor_bridge_keys_the_class_family() {
    // The family of a case class includes its generated constructor bridge:
    // `new Point(1)` is a reference to the class, so a constructor-namespace
    // gap keyed by the class name opens the class search, and a gap keyed by
    // another name does not.
    let sources = |gaps: &[HandGap]| {
        vec![
            source(
                "scala",
                "src/p/Point.scala",
                "package p\ncase class Point(x: Int)\n",
            ),
            source("scala", "src/p/Use.scala", "package p\nclass Use\n").with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", vec![], vec![]),
        (
            "constructor gap",
            vec![boundary("Point", ResolutionNamespace::Constructor)],
            vec!["Point"],
        ),
        (
            "other constructor gap",
            vec![boundary("Pointx", ResolutionNamespace::Constructor)],
            vec![],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&sources(&gaps));
        let targets = vec![(
            "Point",
            workspace.target("src/p/Point.scala", "Point", is_class),
        )];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn a_declaration_binds_the_namespaces_its_producer_published() {
    // Namespaces come from what the source declaration binds, not from the
    // shape of its CodeUnit: a Scala object is class-shaped but its name binds
    // as a term, and a Kotlin object does too.
    let scala = |gaps: &[HandGap]| {
        vec![
            source(
                "scala",
                "src/p/O.scala",
                "package p\nobject O { def f = 1 }\n",
            ),
            source("scala", "src/p/Use.scala", "package p\nclass Use\n").with_gaps(gaps),
        ]
    };
    let kotlin = |gaps: &[HandGap]| {
        vec![
            source(
                "kotlin",
                "src/p/K.kt",
                "package p\nobject K { fun g() {} }\n",
            ),
            source("kotlin", "src/p/Use.kt", "package p\nclass Use\n").with_gaps(gaps),
        ]
    };
    for (label, gap_language, namespace) in [
        (
            "scala object, scala Value gap",
            "scala",
            ResolutionNamespace::Value,
        ),
        (
            "scala object, java Value gap",
            "java",
            ResolutionNamespace::Value,
        ),
        (
            "scala object, scala Type gap",
            "scala",
            ResolutionNamespace::Type,
        ),
    ] {
        let mut sources = scala(&[]);
        let gap_file = match gap_language {
            "java" => source("java", "src/p/UseJ.java", "package p; class UseJ {}\n"),
            _ => sources.pop().unwrap(),
        }
        .with_gaps(&[boundary("O", namespace)]);
        sources.push(gap_file);
        let workspace = Workspace::with(&sources);
        let targets = vec![(
            "object O",
            workspace.class_with_last_segment("src/p/O.scala", "Companion", "O"),
        )];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&["object O"]),
            "{label}"
        );
    }
    let workspace = Workspace::with(&scala(&[]));
    let targets = vec![(
        "object O",
        workspace.class_with_last_segment("src/p/O.scala", "Companion", "O"),
    )];
    assert_eq!(
        incomplete_labels(&workspace, &targets),
        labels(&[]),
        "no gap"
    );

    let gaps = [boundary("K", ResolutionNamespace::Value)];
    let workspace = Workspace::with(&kotlin(&gaps));
    let targets = vec![("object K", workspace.target("src/p/K.kt", "K", is_class))];
    assert_eq!(
        incomplete_labels(&workspace, &targets),
        labels(&["object K"]),
        "kotlin object, Value gap"
    );
    let workspace = Workspace::with(&kotlin(&[]));
    let targets = vec![("object K", workspace.target("src/p/K.kt", "K", is_class))];
    assert_eq!(
        incomplete_labels(&workspace, &targets),
        labels(&[]),
        "no gap"
    );
}

/// One source per language that declares every kind of target worth auditing,
/// each under a unique spelling.
fn audit_sources(storage: &'static str, gaps: &[HandGap]) -> Vec<Source> {
    let (path, text, use_path, use_text) = match storage {
        "java" => (
            "src/p/J.java",
            "package p;\npublic class JClass {\n    public int jField;\n    public static final int JConstField = 1;\n    public JClass() {}\n    public void jMethod() {}\n    public static class JNested { public void jDeep() {} }\n    public enum JEnum { JConst }\n    public interface JIface { void jAbstract(); }\n}\n",
            "src/p/UseJ.java",
            "package p; class UseJ {}\n",
        ),
        "kotlin" => (
            "src/p/K.kt",
            "package p\nclass KClass(val kProp: Int) {\n    var kVar: Int = 0\n    fun kFun() {}\n    companion object KComp { fun kCompFun() {} }\n}\nobject KObject { fun kObjFun() {} }\nenum class KEnum { KEntry }\ninterface KIface { fun kAbstract() }\n",
            "src/p/UseK.kt",
            "package p\nclass UseK\n",
        ),
        _ => (
            "src/p/S.scala",
            "package p\nclass SClass { val sVal = 1; var sVar = 2; def sDef = 3 }\ncase class SCase(x: Int)\nobject SObject { def sObjDef = 1 }\ntrait STrait { def sAbstract: Int }\n",
            "src/p/UseS.scala",
            "package p\nclass UseS\n",
        ),
    };
    vec![
        source(storage, path, text),
        source(storage, use_path, use_text).with_gaps(gaps),
    ]
}

/// For each language and namespace, the declarations opened by a gap keyed by
/// their own spelling in that namespace: the namespaces each kind of target is
/// keyed in, read back through the reverse search.
#[test]
fn every_target_kind_is_keyed_in_the_namespaces_its_declaration_binds() {
    let namespaces = [
        ("Type", ResolutionNamespace::Type),
        ("Value", ResolutionNamespace::Value),
        ("Callable", ResolutionNamespace::Callable),
        ("Constructor", ResolutionNamespace::Constructor),
    ];
    let mut table = Vec::new();
    for storage in ["java", "kotlin", "scala"] {
        let audit_units = |workspace: &Workspace| {
            workspace
                .states
                .values()
                .flat_map(|state| state.declarations.iter())
                .filter(|unit| unit.is_class() || unit.is_function() || unit.is_field())
                .cloned()
                .collect::<Vec<_>>()
        };
        let label_of = |unit: &CodeUnit| {
            let kind = if unit.is_class() {
                "class"
            } else if unit.is_field() {
                "field"
            } else {
                "fn"
            };
            format!("{kind} {}", unit.short_name())
        };
        let baseline_workspace = Workspace::with(&audit_sources(storage, &[]));
        let units = audit_units(&baseline_workspace);
        // Targets that are Incomplete with no gap at all (nested types, for
        // one) or are not reverse targets are not attributable to a key.
        let mut always_open = Vec::new();
        let mut uncovered = Vec::new();
        for unit in &units {
            match baseline_workspace.complete_if_covered(unit) {
                Some(false) => always_open.push(label_of(unit)),
                None => uncovered.push(label_of(unit)),
                Some(true) => {}
            }
        }
        always_open.sort();
        uncovered.sort();
        table.push(format!("{storage} always open: {always_open:?}"));
        table.push(format!("{storage} not targets: {uncovered:?}"));
        let spellings = {
            let mut spellings = units
                .iter()
                .map(|unit| unit.terminal_name().to_owned())
                .collect::<Vec<_>>();
            spellings.sort();
            spellings.dedup();
            spellings
        };
        for (label, namespace) in namespaces {
            let gaps = spellings
                .iter()
                .map(|spelling| HandGap::Convention {
                    kind: ResolutionGapKind::ConventionBoundary,
                    name: Box::leak(spelling.clone().into_boxed_str()),
                    namespace,
                })
                .collect::<Vec<_>>();
            let workspace = Workspace::with(&audit_sources(storage, &gaps));
            let mut opened = audit_units(&workspace)
                .iter()
                .filter(|unit| workspace.complete_if_covered(unit) == Some(false))
                .map(label_of)
                .filter(|label| !always_open.contains(label))
                .collect::<Vec<_>>();
            opened.sort();
            table.push(format!("{storage} {label}: {opened:?}"));
        }
    }
    // The audited table. Each line lists the declarations a gap keyed by their
    // own spelling in that namespace opens, beyond the ones that are open
    // without any gap (the baseline) or are not reverse targets. It records
    // which namespaces each kind of declaration is keyed in:
    //  - Java: methods Callable, constructors Constructor, fields and enum
    //    constants Value, classes Type.
    //  - Kotlin: classes and objects Type, Value and Callable (a class name is
    //    its companion object and a call position), properties Value and
    //    Callable (invoke), functions Callable.
    //  - Scala: classes, case classes and objects Type and Value, plus Callable
    //    through the language's own application rule; vals and vars Value and
    //    Callable; defs Callable; a case class's generated constructor bridge
    //    keys its class in Constructor.
    let expected: &[&str] = &[
        "java always open: [\"class JClass.JEnum\", \"class JClass.JIface\", \"class JClass.JNested\", \"field JClass.JEnum.JConst\", \"fn JClass.JIface.jAbstract\", \"fn JClass.JNested.jDeep\"]",
        "java not targets: []",
        "java Type: [\"class JClass\", \"class UseJ\"]",
        "java Value: [\"field JClass.JConstField\", \"field JClass.jField\"]",
        "java Callable: [\"fn JClass.jMethod\"]",
        "java Constructor: [\"fn JClass.JClass\"]",
        "kotlin always open: [\"fn KClass.KClass\"]",
        "kotlin not targets: [\"field KEnum.KEntry\"]",
        "kotlin Type: [\"class KClass\", \"class KClass.KComp\", \"class KEnum\", \"class KIface\", \"class KObject\", \"class UseK\"]",
        "kotlin Value: [\"class KClass\", \"class KClass.KComp\", \"class KEnum\", \"class KIface\", \"class KObject\", \"class UseK\", \"field KClass.kProp\", \"field KClass.kVar\"]",
        "kotlin Callable: [\"class KClass\", \"class KClass.KComp\", \"class KEnum\", \"class KIface\", \"class KObject\", \"class UseK\", \"field KClass.kProp\", \"field KClass.kVar\", \"fn KClass.KComp.kCompFun\", \"fn KClass.kFun\", \"fn KIface.kAbstract\", \"fn KObject.kObjFun\"]",
        "kotlin Constructor: []",
        "scala always open: []",
        "scala not targets: []",
        "scala Type: [\"class SCase\", \"class SCase$\", \"class SClass\", \"class SObject$\", \"class STrait\", \"class UseS\"]",
        "scala Value: [\"class SCase\", \"class SCase$\", \"class SClass\", \"class SObject$\", \"class STrait\", \"class UseS\", \"field SCase.x\", \"field SClass.sVal\", \"field SClass.sVar\"]",
        "scala Callable: [\"class SCase\", \"class SCase$\", \"class SClass\", \"class SObject$\", \"class STrait\", \"class UseS\", \"field SCase.x\", \"field SClass.sVal\", \"field SClass.sVar\", \"fn SClass.sDef\", \"fn SObject$.sObjDef\", \"fn STrait.sAbstract\"]",
        "scala Constructor: [\"class SCase\", \"fn SCase.SCase\"]",
    ];
    assert_eq!(table, expected, "audit table");
}

#[test]
fn a_java_accessor_is_keyed_by_the_kotlin_property_it_is_read_as() {
    // Kotlin reads `getFooBar()`/`setFooBar(v)` as the property `fooBar` and
    // `isOk()` as `isOk`; only a Kotlin file can write those spellings.
    let sources = |storage: &'static str, gaps: &[HandGap]| {
        let (path, text) = match storage {
            "kotlin" => ("src/p/Use.kt", "package p\nclass Use\n"),
            _ => ("src/p/UseJ.java", "package p; class UseJ {}\n"),
        };
        vec![
            source(
                "java",
                "src/p/Bean.java",
                "package p; public class Bean {\n    public int getFooBar() { return 1; }\n    public void setFooBar(int v) {}\n    public boolean isOk() { return true; }\n    public void other() {}\n}\n",
            ),
            source(storage, path, text).with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, &'static str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", "kotlin", vec![], vec![]),
        (
            "kotlin fooBar",
            "kotlin",
            vec![boundary("fooBar", ResolutionNamespace::Value)],
            vec!["getFooBar()", "setFooBar(int)"],
        ),
        (
            "kotlin isOk",
            "kotlin",
            vec![boundary("isOk", ResolutionNamespace::Value)],
            vec!["isOk()"],
        ),
        (
            "java fooBar",
            "java",
            vec![boundary("fooBar", ResolutionNamespace::Value)],
            vec![],
        ),
    ];
    for (label, storage, gaps, expected) in cases {
        let workspace = Workspace::with(&sources(storage, &gaps));
        let targets = vec![
            (
                "getFooBar()",
                workspace.target("src/p/Bean.java", "Bean.getFooBar", is_function),
            ),
            (
                "setFooBar(int)",
                workspace.target("src/p/Bean.java", "Bean.setFooBar", is_function),
            ),
            (
                "isOk()",
                workspace.target("src/p/Bean.java", "Bean.isOk", is_function),
            ),
            (
                "other()",
                workspace.target("src/p/Bean.java", "Bean.other", is_function),
            ),
        ];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}

#[test]
fn every_java_setter_is_keyed_by_both_kotlin_property_spellings() {
    // `bean.ok = v` and `bean.isOk = v` both reach `setOk`: the setter is keyed
    // by the plain property spelling and by `is<Rest>`, whether or not the same
    // class declares the `isOk()` getter (Base declares it, Sub only the
    // setter), and acronyms decapitalize as the Kotlin producer does.
    let sources = |gaps: &[HandGap]| {
        vec![
            source(
                "java",
                "src/p/Bean.java",
                "package p; public class Bean {\n    public boolean isOk() { return true; }\n    public void setOk(boolean v) {}\n    public String getURL() { return \"\"; }\n    public void setURL(String v) {}\n    public int getX() { return 1; }\n    public void setX(int v) {}\n}\n",
            ),
            source(
                "java",
                "src/p/Base.java",
                "package p; public class Base { public boolean isFlag() { return true; } }\n",
            ),
            source(
                "java",
                "src/p/Sub.java",
                "package p; public class Sub extends Base { public void setFlag(boolean v) {} }\n",
            ),
            source("kotlin", "src/p/Use.kt", "package p\nclass Use\n").with_gaps(gaps),
        ]
    };
    let cases: Vec<(&str, Vec<HandGap>, Vec<&str>)> = vec![
        ("none", vec![], vec![]),
        (
            "isOk",
            vec![boundary("isOk", ResolutionNamespace::Value)],
            vec!["Bean.isOk()", "Bean.setOk(boolean)"],
        ),
        (
            "ok",
            vec![boundary("ok", ResolutionNamespace::Value)],
            vec!["Bean.setOk(boolean)"],
        ),
        (
            "isFlag (inherited getter)",
            vec![boundary("isFlag", ResolutionNamespace::Value)],
            vec!["Base.isFlag()", "Sub.setFlag(boolean)"],
        ),
        (
            "flag",
            vec![boundary("flag", ResolutionNamespace::Value)],
            vec!["Sub.setFlag(boolean)"],
        ),
        (
            "url",
            vec![boundary("url", ResolutionNamespace::Value)],
            vec!["Bean.getURL()", "Bean.setURL(String)"],
        ),
        (
            "isURL",
            vec![boundary("isURL", ResolutionNamespace::Value)],
            vec!["Bean.setURL(String)"],
        ),
        (
            "x",
            vec![boundary("x", ResolutionNamespace::Value)],
            vec!["Bean.getX()", "Bean.setX(int)"],
        ),
        (
            "isX",
            vec![boundary("isX", ResolutionNamespace::Value)],
            vec!["Bean.setX(int)"],
        ),
    ];
    for (label, gaps, expected) in cases {
        let workspace = Workspace::with(&sources(&gaps));
        let targets = vec![
            (
                "Bean.isOk()",
                workspace.target_signed("src/p/Bean.java", "Bean.isOk", "()"),
            ),
            (
                "Bean.setOk(boolean)",
                workspace.target_signed("src/p/Bean.java", "Bean.setOk", "(boolean)"),
            ),
            (
                "Bean.getURL()",
                workspace.target_signed("src/p/Bean.java", "Bean.getURL", "()"),
            ),
            (
                "Bean.setURL(String)",
                workspace.target_signed("src/p/Bean.java", "Bean.setURL", "(String)"),
            ),
            (
                "Bean.getX()",
                workspace.target_signed("src/p/Bean.java", "Bean.getX", "()"),
            ),
            (
                "Bean.setX(int)",
                workspace.target_signed("src/p/Bean.java", "Bean.setX", "(int)"),
            ),
            (
                "Base.isFlag()",
                workspace.target_signed("src/p/Base.java", "Base.isFlag", "()"),
            ),
            (
                "Sub.setFlag(boolean)",
                workspace.target_signed("src/p/Sub.java", "Sub.setFlag", "(boolean)"),
            ),
        ];
        assert_eq!(
            incomplete_labels(&workspace, &targets),
            labels(&expected),
            "{label}"
        );
    }
}
