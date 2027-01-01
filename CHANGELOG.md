# Changelog

This changelog records meaningful changes to Bifrost's public interfaces,
analysis behavior, integrations, and release artifacts. It is curated from the
complete private release range because the public open-core repository is a
projection and its commit history does not contain every source commit.

## [Unreleased]

## [0.17.5] - 2027-01-01

### Compatibility

- The policy report schema version is 36. A relational assertion now checks
  optional (`may`) rows both all included and all excluded. A verdict it cannot
  prove this way is inconclusive with the new reason `may_proof_incomplete`,
  and `treat-may-as-finding` reports a possible finding only for a violation
  that holds in one of the two (#21534, #21640).
- More Go answers stay open where they used to report verified absence:
  symbols reached through `//go:linkname`, through indirect imports, from local
  `replace` modules or from compiled code that Bifrost does not index. A
  `vendor/modules.txt` that the go command would ignore or reject, for example
  under a `go.work`, is no longer reported as locked (#22728, #22868, #23139,
  #23157, #23165, #23135, #23140, #23169).
- More Rust answers are incomplete instead of naming one target: a trait import
  under an undecided `cfg`, a `#[cfg]` on a `let`, a competing impl on a
  reference type, impls in files mounted twice, guarded records in rustdoc
  packs, and `--extern` flags passed on by another workspace (#22939, #23045,
  #23160, #20575, #20838, #14969).
- More Python answers are incomplete or corrected for constructor keywords and
  class attributes: dataclass fields that are inherited, shadowed, unannotated
  or possibly absent, replaced `__init__` or `__new__`, classes with
  metaclasses or non-plain bases, and guard predicates whose result is saved
  (#23227, #23235, #23258, #23265, #23273, #23278, #23299, #22986, #22758).
- Go to Definition on a bare call in Java or Scala no longer selects an
  implicit type such as `java.lang.String` unless the call is known to bind it
  (#23737).
- Configuration predicates withhold values that contain a placeholder in
  Spring and Log4j files, and report incomplete (#17873).
- For Rust, `list_function_sources` takes names and `is_test` from a walk of
  each Cargo target's module tree. A file whose mount it cannot decide has no
  records and is reported incomplete, and `is_test` is null where it cannot
  decide (#20541).
- The cache schema gains migrations and several analysis cache identities
  rotate. The first analysis after upgrade recomputes the affected artifacts.

### Added

- `require-both` accepts `dependency-evidence` as its `:code` input, so a query
  or policy can require a configuration fact and a locked dependency version
  together. Dependency rows carry `dependency_id`. Policies that use this need
  policy document schema 10 (#22778).
- `file_graph` takes an optional `paths` array to return only the edges of
  selected files or directories (#20830).
- Go `scan_usages` warns when files outside the selected build mention the
  symbol (#23166).

### Changed

- Go `rename_symbol` refuses renames that would break the build or the program:
  collisions with imports, dot imports, linkname targets or names declared in
  build-excluded files, renaming `main` or `init`, and unexporting a name used
  from another package. It also no longer refuses valid renames because of an
  unrelated shadowing local (#22623, #23475, #23477, #23166, #23178, #23197,
  #23249, #23128).
- Java, Kotlin and Scala usage graphs and `scan_usages` keep ambiguous or
  implicit-receiver references as unproven evidence, so fewer live declarations
  are reported as dead or unused (#22063, #22085, #23539, #23540, #23556,
  #23606, #23652, #23677, #23701).
- Taint and flow analysis carry values through C# conditional expressions and
  `??=`, copy C# by-value struct arguments in evaluation order, and connect C#
  field accesses between methods of one object (#21724, #17854, #18365).
- Cancelled or timed-out requests stop sooner and say so: code-quality reports
  return an incomplete notice, and MCP tools return `DeadlineExceeded` for an
  expired deadline (#20845, #23802, #14260).

### Performance

- Python policy rules no longer repeat whole-module work for each name, base
  class or decorator they look up, or a class's hierarchy for each of its
  methods. Most rules that stopped at a 60 s limit on a 45,000-line generated
  module now finish within it (#23259).
- `list_function_sources` no longer resolves Rust crates before it answers.
  The cold inventory of a workspace with about 8,000 Rust files, which did not
  finish before, now takes about four minutes (#20541).
- A cold Rust index writes much less to the cache, about 37% less during
  resolution on a large workspace, and Rust policy and definition queries use
  less CPU (#23888, #21518, #22647).
- Files with very many top-level declarations no longer take quadratic time in
  dead-code checks and declaration range lookups (#23203).

### Fixed

- Rust resolves a local binding named like a prelude item (`drop`, `Some`,
  `Vec`) to the local one, proves method calls inside standard macros such as
  `format!` and `assert_eq!`, resolves `mod` in `include!` files, and reads
  receivers through attributes (#22607, #23125, #23121, #22743, #23026).
- Java definitions and usage graphs follow Java scoping and generics more
  closely: fields, member types, catch parameters, pattern bindings, switch
  local classes, record headers, generic and raw return types, array receivers
  and bare annotation names (#22247, #22762, #23513, #23526, #23610, #23494,
  #23582, #23636, #23673, #23515, #22231, #22285).
- Scala no longer panics on a member reached through some renamed or wildcard
  imports, and Scala 3 `export` clauses are followed across files. Comments
  inside Java, Kotlin or Scala types no longer change the answer (#23633,
  #22109, #23511, #23545, #23546).
- Python reads annotations that run at definition time, binds local `def`,
  `class`, `import` and walrus names, and no longer reports values read later
  or in comprehensions as unused (#22941, #23399, #23400, #23626, #23558,
  #23619, #23542, #23607).
- Taint false findings and misses are fixed for Go nil slices and maps, Go
  operator results passed as `any`, C++ class template statics and C/C++
  block-local enumerators (#13249, #21745, #22700, #23727).
- `usage_graph` and `most_relevant_files` keep edges from field and enum
  initializers, imported targets that share a local name, and capped targets
  (#22199, #23425, #23661, #23693).
- `file_graph` keeps include edges in mixed-language workspaces, including
  PHP (#20732).
- Source files that are refused or hidden are reported. `list_function_sources`
  lists skipped files, a refused Python file can still supply a module name,
  and C# gives the same answer on cold and incremental builds (#21632, #18231,
  #18278, #19435).
- Bifrost reads `go.mod`, `go.work` and build directives as the go command
  does, including the `ignore` directive and Windows paths, and treats
  `//go:wasmexport` functions as entry points (#21528, #23113, #23547, #22631,
  #23128).
- `get_symbol_sources` and `get_summaries` report files they could not read,
  a malformed `file_path` glob no longer searches the whole workspace, and
  dotted selectors resolve as in `get_symbol_locations` (#12608, #13361,
  #22681).
- Long-running MCP servers notice configuration changes in intermediate
  directories, and two servers that share a pack cache no longer both fail to
  activate (#22427, #17300).
- Fixes panics in `callees` for a lambda created in `finally` and in usage
  scans when a worker thread cannot start (#23579, #5234).

## [0.17.4] - 2026-12-26

### Compatibility

- `bifrost scan` exits 2 and states the reason when no rules ran, for example
  because the rule packs could not be downloaded. It used to exit 0. It still
  exits 0 when `BIFROST_OPEN_PACKS_DISABLE=1` is set and no policy pack root
  is configured (#22649).
- With `call_edges: "changed_lines"`, `analyze_diff` no longer publishes
  unproven call candidates as added or removed calls. They remain as
  incomplete evidence (#22653).
- MCP tool requests and the `--tool` CLI answer from one pinned view of the
  workspace. A file edited after indexing gives an incomplete result until the
  next refresh, and `score_diff`, `blast_radius` and `missing_tests` refuse a
  worktree patch that does not match the indexed sources (#22432).
- Go to Definition selects a semantic-pack record only when the receiver or
  the bare call is known to bind it. Otherwise the answer is incomplete and
  lists the candidates (#22216, #22235, #22346).
- Name tools report incomplete when a malformed Java, Kotlin or Scala file
  could hold the requested name (#21856).
- Configuration files that cannot be read, or that exceed the size limit, are
  recorded as unavailable for Rust, Python, C#, JS/TS and the JVM languages.
  Affected packages answer incomplete, without guessing a crate or package
  name for their declarations, and unaffected packages keep working (#21881,
  #22308, #22691, #22704).
- Workspace paths that are not valid UTF-8, or that contain a literal
  backslash on Unix, are refused instead of being read as a similarly named
  file (#20816). Declaration reads stay within the workspace root (#22318).
- If an internal error still escapes while Bifrost analyzes a file, a one-shot
  run stops, names the file when it is known, writes no report and exits 101.
  Some of these errors used to be hidden and the run exited 0; `--tool` keeps
  its JSON error and exit 1 (#22745).
- Go discovery runs `go` from outside the analyzed repository, so it ignores
  the repository's tool version files and needs Go 1.20 or newer. Analysis of
  a recorded revision is incomplete when its `replace` or `go.work use` lines
  name an existing directory outside the copy (#14588).
- Taint and flow finding IDs no longer depend on which semantic-pack record a
  source or sink selector binds to. Adding or removing a toolchain pin, such
  as `rust-toolchain.toml`, no longer changes the IDs of unchanged findings.
  This changes some IDs once: those of taint and flow findings whose source or
  sink selector names a qualified callable, value or type that Bifrost
  resolved, or uses an `assignable-to` receiver type. Baseline and suppression
  entries for those findings no longer match after the upgrade; accept the
  current findings again to replace them (#20869).
- The cache schema gains migrations, and the language, structural, ICFG and
  policy cache identities rotate. The first analysis after upgrade recomputes
  the affected artifacts.

### Added

- `flow_query` accepts closures and enclosing callables as `call_path`
  origins (#20388), selects one result of a multi-result call with
  `result_index` (#22430), observes Go predeclared builtins in `value_flow`
  (#22431), and suggests nearby points when it refuses a position (#20450).
- Java annotation type elements are declarations, so symbol search,
  definitions, usages and dead-code reports see them (#22169).
- Python reads package roots from setuptools `package-dir` and
  `packages.find` settings and from static `setup.py` calls (#22070).
- Structural queries can match the replacement fields of Python f-strings as
  string parts, and `kwargs` queries on Java calls are complete (#22384).
- `analyze_diff` between two commits reports exact added and removed Go calls,
  and is complete when every call on the changed lines has a proven target. It
  used to mark every Go diff incomplete and report no Go call changes (#22653,
  #22851).
- A taint policy guard can state `:assume-operand text`, so a check such as
  `name.startswith(ROOT)` clears an untyped Python value. The field requires
  policy schema 9 (#21676).
- Taint flows through Ruby operators, string append and compound assignment,
  and through Scala `s`, `f` and `raw` string interpolations (#21739, #21738).
- Taint through a Rust struct field is reported as a possible finding when one
  file does not know which struct the field belongs to. It used to be missed
  (#22792).

### Changed

- Go method usages and callers cover interfaces satisfied through embedding
  types (#21422) and implementations declared in `_test.go` files (#21396).
- Unchanged non-JDK dependency JARs are reused on warm runs without being read
  again (#21927).
- Syntax trees kept during a request count against the workspace memory
  budget, which reduces reparsing in requests over many files (#22314).
- A call with an unsupported external summary shape leaves only that call
  open, where it used to stop the whole flow run (#22120).
- RQL `except` keeps Python class-body fields that no open member access can
  reach, instead of clearing the whole result (#22034).
- Rust answers that Bifrost cannot prove are now incomplete instead of naming
  one target or reporting none. This covers trait member families and trait
  path calls, traits declared or imported in blocks, block imports and globs
  that can shadow a name, generic trait results, replaced derives, modules or
  files it cannot place, and macros or Cargo flags it cannot see through
  (#13550, #22767, #22820, #16739, #16731, #22832, #17963).
- More Python answers are incomplete where running code can change them:
  unproven class decorators, unmodeled guard predicates, module attributes
  written from other files, unresolved bases, `type` attributes, a
  user-defined `getattr`, frame access and indirect writes to modules (#10484,
  #8100, #3283, #12533, #8113, #22712, #22965, #22823, #8742).
- A Python class-body value read through `self`, an instance or the class is a
  complete definition when no recorded write can replace it, so
  `occurrence-target` no longer withholds it (#21554).
- More Go caller, callee and `call_path` answers are complete: unexported
  methods, built-ins, type conversions, promoted external methods and function
  literals called in place. Unrelated files no longer make Go queries
  incomplete, and members of external types without a pack are named after
  their type (#22680, #22651, #8046).
- Go subtypes and supertypes follow Go's method promotion rules and include
  types that implement an interface only through pointer receivers, also in
  dependency packs (#22626, #22949).
- Go calls through interfaces count as possible uses, across every indexed
  package, without making the reference list incomplete. Dead code no longer
  reports exported Go methods as unused, and `scan_usages` no longer proves
  them absent when a compiled file is not indexed (#7376, #7392, #22833,
  #22868).
- A Go semantic model activates for the module version the build compiles,
  after `replace` and vendoring, not the version `go.mod` requires. A fork or
  local replacement no longer activates a model that needs a version (#21446,
  #21886).
- RQL property reaching reports `may` instead of `exact` when a read or write
  can name more than one object, or when a call or borrow may have changed the
  field in place (#22900, #22901).
- Rust analysis uses less CPU and memory. A refresh after an edit re-solves
  only the units the edit reaches, and a cold index no longer stalls for many
  minutes in one query (#22647, #15107, #15818).
- Python policies use less CPU, and a procedure with many local variables no
  longer makes type-flow analysis grow quadratically (#21235, #3163).

### Fixed

- Procedure effects now report open coverage for bodiless Java, Kotlin and
  Scala methods, including Kotlin `expect` and bodiless Scala `@native`
  definitions. Dead-code reports again consider unused Java native and Kotlin
  external methods (#21603, #21614).

- `bifrost scan` no longer panics on Rust files where parser recovery leaves
  items beside an attribute (#22648).
- Rule packs with catalog files, such as the Java security pack, load from the
  download cache. They used to be rejected there, so the default scan could
  not complete (#22658).
- One undecodable Go or C# source file, such as a UTF-16 file, no longer fails
  every request on the workspace (#22655, #22654).
- Rust parses `safe` as an ordinary name, so `safe!(..)` and variables named
  `safe` no longer produce syntax errors (#16954).
- Keyword and spread arguments bind to external summaries by name and shape
  instead of written order, which could produce a wrong finding (#22098,
  #22157).
- Java types written as `p.Outer<T>.Inner` resolve to the nested type
  (#22145, #22200). A bare field name stays open when an unresolved supertype
  may declare it (#22207).
- Java dead code no longer reports members reached through a qualified name, a
  subtype or a chained receiver (#22152), or classes used only as field types,
  in field initializers or as static qualifiers (#22064).
- Go discovery no longer writes `go.work.sum` in the checkout (#22625), and
  keeps `replace` targets with different spellings distinct (#22640).
- Go queries no longer fail when `byte` and `uint8`, or `rune` and `int32`,
  describe the same type (#22624).
- Go effects fail closed on conditional writes through a pointer with more
  than one possible target (#22293), and Go package absence requires a
  complete workspace listing (#21069, #22311).
- An untracked nested Git repository no longer fails worktree diff tools
  (#22565).
- Cancelling a JVM lookup no longer panics (#22339).
- Malformed or unusual source no longer panics the analyzer. The affected
  facts are reported as incomplete and other files are still analyzed; some
  valid Rust and Python that panicked now works (#22745, #22698, #22809).
- A taint policy no longer loses all its findings because one file cannot be
  lowered. It keeps the findings of other files and is inconclusive for the
  skipped file, and several Go and Python constructs that stopped the run now
  lower (#22811, #22745).
- Taint results are corrected: a Python sanitizer is no longer undone through
  constants or `os.path` functions, a guard such as `value % 4096 == 0` no
  longer clears `value`, a source or sink inside an opaque Rust macro no
  longer gives a complete wrong answer, and a Go `select` receive stays in its
  clause (#21675, #11292, #22842, #22824).
- Rust resolves more calls and types correctly, including `&mut` borrows and
  operators, glob-imported external types, rustdoc generics, paths through
  re-exported imports, literal receivers and local `use`. `flow_query` answers
  in functions that use macros such as `log::info!` (#16378, #15860, #13396,
  #15847, #22914, #22843).
- A Rust field access on an untyped or computed receiver is listed as an
  unproven usage instead of being left out of a complete answer. Dead-code
  findings are no longer all withheld because one file's implicit callers are
  unavailable (#13759, #22924, #20930).
- Rust `usage_graph` no longer drops edges for files shared by several crates,
  macro-generated items or a narrower request. Usage scans no longer fail on
  tuple patterns, or prove absence from unrelated macro definitions (#22731,
  #22695, #22776, #22899, #21220, #22998).
- Fixes a Rust store error for a file mounted in two modules, a failed
  analysis after reusing a store from another build, incomplete answers beside
  a harmless directory link, and handlers whose only statements are removed by
  `#[cfg]` being reported as not empty (#5320, #16067, #16938, #22999).
- Python no longer misses writes or uses made through parentheses, later
  `self` assignments, `setattr` and `__dict__`, renamed imports or `getattr`
  on a subclass, which could give a wrong complete answer (#12618, #22737,
  #21554, #22796, #22981, #8042).
- Fixes Go store errors on `name[X](y)`, wrong or missing declarations and
  scopes, unresolved `/vN` imports, discovery failures on valid `go.work`
  syntax, and lookups or failed hierarchies reported as proven absence
  (#22617, #22708, #22718, #22955, #23017, #22918, #10184).
- Stale or inconsistent results are no longer reused: diff baselines after
  outside Cargo configuration changes, deleted ignored build configuration,
  and policy results affected by other policies or store failures.
  `analyze_diff` with `include_tests: false` no longer drops calls from files
  whose test status is unknown (#14930, #15055, #22837, #22903, #13186).

## [0.17.3] - 2026-12-18

### Compatibility

- JDK semantic-pack member ids stay the same for unchanged JDK source. A
  certified Java self-return now hashes by its owner's name, so
  `:resolves-to member.<sha256>` locators written against packs from earlier
  producers resolve again. The JVM pack producer version moves to 35, and
  those members get new ids relative to packs built by 0.17.x (#22041).
- Java definition and type answers report incomplete when a Scala or Kotlin
  type matches a name the answer looked up at a file-level tier (single-type
  import, same package, on-demand import or default package). Names bound by
  a lexical or member tier stay exact (#22013, #22190).
- Ambiguous Java type references are reported as unproven usages and unproven
  bulk edges, not as verified absence or dead code (#22057, #22061). Java dead
  code no longer reports a candidate used from Kotlin or Scala, or one an
  ambiguous on-demand import may reach (#22156, #22067).
- Java and Kotlin usage graphs keep an unresolved written type unknown instead
  of falling back to the initializer's type (#22153, #22196).
- Python member and receiver lookups prove binding-preserving decorators:
  `functools.cached_property`, `classmethod`, `staticmethod`, `property` and
  its accessors, and modelled binding-preserving decorators. Any other
  decorator makes the lookup incomplete with `python_receiver_decorator_open`.
  A `cached_property` ranks below instance fields (#22038).
- Go dependency discovery fails closed on a `go` run that exits 0 with
  unverified stderr, on cgo probe anomalies, and on a missing vendored package
  without a verified absence receipt (#22094). The Go build cache is validated
  without modifying it (#21652).
- Project listing proves Git 2.31 or newer in the listing command itself and
  falls back safely on Git 2.17 or newer. Unreadable directories are kept as
  omissions (#22084, #21264).
- A Ruby constant that may name a workspace class is reported as unproven
  (#22088), and modelled singleton summaries apply on possible targets as
  possible-only evidence (#22050).
- The cache schema gains a migration that stores Go predeclared builtin
  assumptions per procedure (#22039). The C++, C#, Go, JS/TS, Kotlin, Python,
  Scala, semantic IR, ICFG and policy cache identities rotate. The first
  analysis after upgrade recomputes the affected artifacts.

### Changed

- A policy's pipeline row limit now scales with the source bytes of the
  languages its selectors name, not with every analyzed file, so a JavaScript
  rule no longer gets a row budget sized by the Rust files in the same change.
  Budget telemetry lists each narrowed limit in `policy_pipeline_rows`
  (#16267).
- When a caller uses the whole result of a function, flow analysis now reads
  the returned aggregate's members. Such callers close instead of staying open
  on incomplete boundary-member coverage, and Rust and Go flows find sinks
  they previously missed. A member path that cannot be carried through a
  whole return fails closed (#12777).
- The cache store's writer checkpoints its WAL inline only past 16,384 frames
  and backfills it within about a second of going quiet. Cold builds write
  far less, and reads after a build no longer pay for a large unbackfilled
  WAL (#21437).
- Rooted usage graphs resolve name-only sites instead of dropping them
  (#22116), and rooted scans resolve C++ argument-pack sites with the closed
  arity filter (#22202).
- External summary aliases let a rest formal bind several actuals (#22113),
  and task-spawn summary inputs map through the actual-to-formal and receiver
  convention (#22121).
- Flow analysis models JS/TS literal array and object element stores (#22031),
  C# value flow across `??` (#22026), Scala `try` results (#22030) and Python
  nested f-string format specifiers (#22027).
- Scala uppercase pattern identifiers are stable references (#22237). Python
  undecorated `__new__`, `__init_subclass__` and `__class_getitem__` take the
  class as receiver (#21936). A Java static-imported field is typed in its
  declaring class's scope (#22191).
- A taint entry point skips a selected declaration that lacks the requested
  parameter, such as a parameterless route handler, and names it in a
  `RunIncomplete` diagnostic. The other declarations still report findings,
  where the whole run used to fail with an internal invariant (#21673).

### Fixed

- C++ function-try-block bodies no longer panic the analyzer (#21884), and
  two class-typed declarators in one declaration no longer fail a taint run
  (#22007).
- Go `list_function_sources` and shared inventory reads report withheld
  (Partial) Go inventories as incomplete instead of silently omitting files
  (#21956). A same-package declaration that shadows `copy`, `delete`,
  `clear`, `len` or `cap` no longer leaves builtin effects unsound, and no
  longer blocks sibling procedures in the same file (#21607, #22039).
- Per-file declaration inventory reads, the workspace usage catalog and the
  usage graph cache report a withheld (Partial) declaration inventory as
  incomplete instead of complete (#21944, #21964).
- A Captures lowering gap that drops a binding read now makes binding flow
  queries incomplete, not only same-evaluation queries (#21571).
- Python `del self.x` is no longer treated as a value-less assignment, so
  instance fields fail closed on deletion (#21925). An explicit
  `super(Base, self)` call on a modelled class respects the cursor range and
  own-dictionary guard (#21973).
- Rust completed-root reuse is keyed by its typed-source, finalizer and
  provider authority, so an answer is not reused across typed sources
  (#21342).
- JS/TS warm ICFG and flow cache reuse survives unrelated listing omissions
  such as tracked symlinks (#21975).
- Policy publication no longer panics when a batch's reuse is refused
  (#21978).
- Flow and value analysis fail closed instead of answering complete on
  Kotlin anonymous object initializers (#22029), Kotlin custom indexing and
  unproved index updates (#22028), C# deconstructing assignment results
  (#22167), C++ local reference declarations (#22018), Scala tuple
  expressions (#22030), and non-plain JS/TS element store shapes (#22031).
- JS/TS direct `eval` and primitive receivers see through TypeScript non-null
  and instantiation wrappers (#21899). Module resolution uses folded workspace
  listings as negative proof only where they cover the workspace prefix, and
  binds refused configured-target ancestors and hosted `node_modules` names
  (#21621, #22124, #22125).
- Python workspace summaries fail closed on packaging roots they cannot
  interpret (#21881).
- RQL gap diagnostics name the located call-effect and procedure-effect sites
  without changing proof evidence (#22096, #22051).

## [0.17.2] - 2026-12-16

### Compatibility

- Java, Kotlin and Scala lookups report a definite absence (missing owner,
  member, family or package) only from a Complete external pack. Partial or
  unsealed packs keep the lookup open with a reason (#21486, #21138). Two
  copies of the same JVM declarations that differ only in their completeness
  claims no longer make lookups such as `HashMap` ambiguous (#21647).
- Release packs pass one admission decision on every path: verify, install
  and startup reuse. A Complete pack with a nonzero loss ledger is now refused
  (#21786).
- Rust type ancestor answers for structs, enums, unions and aliases are now
  incomplete, because `macro_rules!` can generate impls. Trait answers are
  unchanged (#21106).
- Ruby calls on modelled singleton owners, such as `Marshal.load` and
  `Net::HTTP.get`, are reported as possible targets, never as exact bindings
  (#21879, #21894).
- JS/TS import resolution models the tsconfig `moduleResolution` modes. Mode
  disagreement and `classic` resolution produce fail-closed import gaps, and
  importer queries now report incomplete on persisted import-graph gaps
  (#20012).
- `(assignment :operator ...)` now matches in Python, PHP, Go, C++, Ruby,
  Kotlin and Scala, where it previously matched nothing. Unsupported
  kind/operator pairs report an unsupported diagnostic (#21723). Multi-token
  operators such as Python `not in` use canonical names, and PHP keyword
  operators match in any case (#21756).
- Partial-flow fixpoint state is bounded at 512 MiB for producers and 2 GiB
  for queries. Reaching the bound stops the flow as incomplete and preserves
  boundary-member completeness (#21453).
- The cache schema gains two migrations, for import-graph gaps and the Rust
  reverse-gap candidate name index, and several language cache identities
  rotate. The first analysis after upgrade recomputes the affected artifacts.

### Added

- `list_function_sources` reports `body_normalized_token_count` for Go,
  Python, JS/TS, Java, Kotlin, Scala, Rust, C, C++ and C# (#21654).
- `candidates-of` over an open selection reports incomplete, with a typed
  reason label, instead of an empty answer (#21805).
- Bounded local Python lambda invocations resolve to their lambda (#4683).

### Changed

- Kotlin prunes branches proven infeasible by immutable integer expressions
  and keeps leaf guards when folding composed conditions (#21797, #21827).
- JS/TS semantic IR emits hidden-call markers for implicit coercions,
  template substitutions, JSX construction, computed property keys and
  reference-based `delete`, making flow results more conservative at those
  points (#21809).

### Fixed

- A UTF-16 `requirements.txt` or Latin-1 `setup.py` no longer fails the whole
  scan (#21872).
- Python structural queries no longer panic on `type(x()).state = y`
  (#21684).
- PHP closures that capture by reference no longer fail the whole taint run
  (#21792).
- Scala `private[x]` boundaries in files with a templated package clause no
  longer abort the workspace query (#21789).
- A tsconfig that extends an uninstalled npm preset no longer marks every
  import indeterminate (#21941).
- An absolute `--query-file` works under Windows short-name or symlinked
  workspace roots (#21929).
- Go nilness passes honor cancellation, so hosted checks no longer overrun
  the rule deadline (#21582).
- Python taint tracks `dict.items()` slots, singleton keys on fresh local
  dictionaries, and list positions through local aliases (#21799, #21801,
  #21802). Python member access no longer drops surviving class members,
  `super()` fields or model descriptors, and store-side mutation inventory
  attributes receiver writes correctly (#21554, #21641, #21642, #21644).
- JS/TS models immutable module-level constant reads again, prunes infeasible
  constant-index switch arms, and honours rebinding gaps at calls and
  suspensions (#21808, #21800, #21794).
- Rust `call-bindings` queries with small authored limits avoid speculative
  prefetch and repeated call-target lookups (#21895).

## [0.17.1] - 2026-12-15

### Compatibility

- Extension semantic relations (`brokk-bifrost-runtime`) now return
  `Unsupported`, naming the missing capability, for the `bounded_calls` and
  `file` scopes and for the `incoming` and `outgoing` directions. Previously
  these silently received the single-procedure answer in every language.
  Only `procedure` scope with `both` direction is served, and
  `SemanticRelationRequest::from_source` now defaults to `both` instead of
  `outgoing`. The `control_flow` capability reports `partial` (#21597).
  Bounded calls, file scope and directional traversal are tracked in #21604.
- Dependency-evidence policy findings may receive new identities once on
  upgrade. Re-record existing baselines and suppressions for those policies
  (#21267).
- Semantic pack schema 52 adds an optional `callable` marker on
  procedure-summary formals. The pack compiler rejects a complete summary whose
  callable formal has no declared callable role, and procedure effects open
  coverage for one (#21592).

### Added

- Policies can select the build targets that own a file with the new
  `file-target-ownership-of` operator, which returns one row per owning target
  with its build project and build file. Policies that use it declare policy
  schema 7; existing schema 6 policies are unchanged (#21011).
- Row assertions can declare violations inconclusive with an authored reason,
  retaining each group as an obligation (#21549).

### Changed

- Dependency-evidence queries scope completeness to the selected ecosystem
  language domains (#21506).
- Extension outcome equality now ignores execution-dependent
  `work.source_bytes` and `tiers`, which can vary with cache warmth (#21620).

### Fixed

- Java, Kotlin and Scala lookups no longer report a definite absence for a class or member
  that an external pack dropped from its indexed inventory. A pack whose inventory omits
  a guarded declaration, a guarded member or a second declaration with the same name is
  no longer treated as exhaustive, so those lookups now report incomplete. Previously an
  installed pack could answer "absent" for them (#21138).

- Procedure-effect coverage stays open when a selected summary declares
  execution that is not composed, or when a model executes a callback whose
  effects have not been followed (#21588).
- Java native and Kotlin external declarations no longer claim exhaustive
  procedure effects when their implementations are unavailable (#21601).
- PHP closures using `$this` no longer prevent semantic analysis of sibling
  procedures (#21606).
- Java, Kotlin and Scala usage answers no longer report a member as complete
  when a language convention can call it without a spelled reference, for
  example try-with-resources `close`, Kotlin `a + b` or destructuring, Scala
  `x(...)`, for-comprehensions and `a += b`, or `toString` in string
  concatenation. Those answers are now incomplete, name the convention family,
  and keep every call site found. Conventions that depend on another language
  apply only when that language's files are present. Gradle `.gradle` files
  count as Groovy, so Kotlin projects with Groovy-DSL builds also report
  `iterator`, `hasNext` and `next` members incomplete (#20443).
- Mixed Java, Kotlin and Scala member usage queries now report Incomplete
  (`jvm_cross_language_member_unresolved`) instead of complete-empty or
  `verified_absent` when the workspace contains another JVM language whose
  member calls the legacy usage graph cannot scan, including non-static,
  non-private Java members in projects with Scala subclasses. Found call sites
  are kept (#21468, #21517).

## [0.17.0] - 2026-12-14

### Added

- A new extended MCP tool, `file_graph`, returns the whole-workspace file
  dependency graph (`files`, `edges`, `complete`, `incomplete`) built from the
  existing import resolution. It takes no arguments in this version
  (#20851).
- `compute_cyclomatic_complexity` and `compute_cognitive_complexity` return
  structured, paginated rows with a completeness account, accept directory,
  glob and whole-workspace scopes, can exclude tests, and honour
  cancellation (#20870).
- RQL gains a Rust `value-transfers` operator
  (`(value-transfers [:direction "upstream"|"downstream"] [:port ...]
  [:depth 0..8] SEED)`). It traces where a value at a procedure's `return`,
  `argument`, `write` or `input` port comes from or goes to, and at
  `:depth` 1 to 8 crosses proven calls in both directions. A trace stopped by
  the 16-gap listing cap is reported as `semantic_analysis_partial`, not
  `execution_budget_exhausted` (#20436, #20511, #20529, #20595, #20623,
  #20626, #20681, #20933).
- RQL `contract_cases` rows carry per-case state `dependencies` and writes, and
  the default `depth=1` no longer implies callee substitution that is not
  implemented (#20391).
- Policy document schema is 6, up from 5. Policies that filter, project or
  join on `path` over the `declaration`, `structural_match`, `call_shape`,
  `call_site` and `call_binding` row domains now require schema 6, and older
  engines refuse them. The engine advertises the `branch-relation-runs`
  capability for the `branch_relation.run_start_ordinal` and
  `intervening_arms` fields (#21296, #20710).
- A policy batch may hold up to 1,024 policies, up from 256, in the CLI and
  MCP, so a full policy catalog runs in one invocation (#21392).
- RQL `(module :decorators ...)` accepts the `:decorators` role constraint,
  matching Rust `#[...]` attributes on modules (#21359).
- PHP fixed double-quoted strings, heredocs and nowdocs without interpolation
  decode to exact string values for string-value matching (#21394).
- Python list, tuple, set and dict literals record whether their elements are
  fully represented, so `count :elements` gives definite answers there. An
  ordered `:elements [...]` miss on an owner whose elements are not fully
  represented is now unknown (`structural_role_coverage_incomplete`) instead
  of false (#21055, #21104).
- Python `python_implicit_string_concatenation` emits one finding per
  unparenthesized concatenated group, anchored on the whole group, and
  separates an unambiguous same-line missing comma from a deliberately wrapped
  literal (#20542).
- Rust and Python `await`: a directly awaited `async` body is entered at the
  await resume, so a value passed into an awaited call reaches the result.
  `flow_query` observes await value endpoints and selects a method call by
  its name (#20720, #20811, #20755, #20479).
- Rust standard-library `Some`, `Ok` and `Err` constructor calls carry the
  absent-sibling witness of their exclusive variant, and Rust model calls
  whose formal is the callee's own generic parameter close instead of staying
  `possible` (#20893, #20524).
- Rust `get_definition` on a qualified external trait impl header such as
  `impl std::fmt::Display for X` resolves to the external trait instead of
  staying incomplete (#20425).
- A Rust rename that hits the call-site or file limit reports
  `too_many_callsites` or `too_many_files` instead of `incomplete_analysis`
  (#20318).
- Sparse checkouts: tracked paths that are absent because of `skip-worktree`
  no longer count as workspace files, which removed missing-source omissions
  on sparse repositories (#21095).
- JVM dead code no longer reports members that the language reaches without a
  spelled call: overriding and implementing methods, annotation-driven entry
  points, launchers, serialization hooks, reflection and functional-interface
  reach, Scala structural calls, Kotlin operators, Scala `implicit`/`given`
  members, Java record accessors and component fields. A vetoed member is
  skipped with an inconclusive reason, not reported (#20672, #20693, #20785,
  #20924, #20943, #21059, #21412).
- Rust dead code no longer reports trait implementation methods, associated
  constants or associated types (#21052).

### Changed

- Rust resolution is prepared on demand, like the other languages: a cold
  parse stores source facts only, and the first request that needs Rust
  resolution prepares it. A request whose deadline passes while preparation
  runs reports a retryable `StillPreparing`, and a read-only or hosted view
  that was never prepared reports `NotPrepared` instead of an empty answer.
  Readiness now survives pack activation and is certified from one SQLite
  snapshot under a wait scoped to Rust writers, so the first Rust request on
  a busy fresh server answers after preparation instead of failing with no
  results (#20768, #21084, #21248, #21325).
- Cache upgrade: in-place migrations 600 (a covering index for convention
  point lookups) and 601 (triggers that maintain Rust selection epochs)
  upgrade an existing cache without a cold rebuild. The Java store salt and
  the Java, Kotlin and Scala resolution bundles change, so the first run
  after upgrading rebuilds the Java canonical-source and resolution facts
  and the Kotlin and Scala resolution facts (#21335, #20911, #20688, #20827,
  #20833).
- Relational policy assertions honour `(on-unknown :verdict ...)` for
  explicit `may` evidence. By default a verdict backed by `may` rows is
  withheld as an unmet obligation instead of published as a `possible`
  finding; a definite lower bound from a monotone aggregate (`count`,
  `count-distinct`, `sum`, `max`) still publishes. Policies that need the old
  findings add `treat-may-as-finding` (#21111).
- Several answers that could be wrong or unstable now report incomplete or
  fail closed: Rust `ancestors` for a type with a custom derive, attribute
  macro or unsupported union root (#21408); a native member lookup whose
  only candidates were removed by access rules is incomplete with an
  access-denied reason, not a confident absence, such as a Rust private
  field (#20430); procedure summaries
  that are partial or fenced during result-contract derivation (#21093);
  JS/TS and PHP type flow past an owner whose semantic-model member inventory
  is open (#20585); Python assertion subjects on an open receiver hierarchy
  and Python hierarchies after a stopped read (#21397, #21333); Java
  records with a damaged header and Kotlin classes whose damaged constructor
  header hides a property (#21314, #21411).
- Cached keyed fact reads keep only request-local evidence, so an answer no
  longer depends on which unrelated requests shared its read. Some answers
  that were incomplete are now complete (#21003).
- Typed execution causes are kept in taint batch failures, typestate selector
  stops and RQL receiver failures, and call-relation diagnostics print
  readable bounded records instead of Rust `Debug` blobs (#20574, #20576,
  #20339, #20303, #20459).
- Repeated identical dispatch coverage reasons in `call_bindings`
  diagnostics are listed once with a repeat count, and `query_code` prints
  shared diagnostic evidence once per page cluster (#21075, #21176).
- Directory symlinks: a tracked directory symlink no longer makes the whole
  workspace `partial_discovery`. Certified, contained links are covered per
  entry and per language family, configuration inputs through a link keep
  their coverage, a refused JS/TS `tsconfig` `extends` fails closed, and the
  cached listing refreshes when an unlisted symlink path is added. Dependency
  discovery for npm, Python, Ruby, Rust, Go and the JVM honours listing
  omissions, and the `git check-ignore` step is time- and size-bounded
  (#20850, #20898, #21041, #21045, #21068, #21144, #21163, #21182, #21254,
  #21414).
- A Rust companion pack of a pinned std pack reports the pinned release in its
  activation decision, not "the project's toolchain is unpinned" (#20675).
- `analyze_diff` with `call_edges="omit"` no longer waits behind the
  background workspace build on a cold Rust repository, and refuses a bare
  repository's worktree endpoint with its documented guidance (#21112,
  #21223, #21237).
- `scan_usages_by_reference` and `scan_usages_by_location` validate their
  arguments before workspace preparation, so a bad argument is reported at
  once on a fresh Rust workspace (#21129).

### Fixed

- A multi-release JAR no longer breaks JVM resolution on the default route. A
  JAR whose only versioned entry is `META-INF/versions/9/module-info.class`
  (for example gson 2.10.1, jackson-databind, kotlin-stdlib and byte-buddy)
  is selected again, and a well-formed multi-release JAR with versioned
  classes no longer makes the JVM reader refuse the whole workspace with
  "JVM selection shards unavailable". Lookups that depend on such a JAR still
  report incomplete (#21028, #21029).
- Scala taint runs over a cold JVM workspace no longer fail with
  `StaleResolution` ("JVM provider inventory changed during the request"):
  JVM external inventory and catalog bindings are prepared before the policy
  scope opens (#21275).
- A repeated sbt `ThisBuild / scalaVersion` with an explicit root project is
  counted once per owner (#20713).
- Scala resolution no longer panics on a method with several type-parameter
  clauses, on structural refinement members, or on repeated parameters,
  path lowering and typed-lowering violations (#20745, #20804, #20813,
  #21027).
- Java: exact binary and source JAR pairs use the binary JAR as the only
  declaration authority, so one unrelated rejected declaration no longer drops
  inherited-call bindings; external nested supertypes such as `Map.Entry` are
  certified; and three leaks that let a partial dependency pack claim more
  completeness than it certified are closed (#21050, #21166, #21194).
- Rust: `imports_of` and `importers_of` keep proven edges and avoid
  full-workspace rebuilds when another file lacks a summary certificate
  (#20843); whole-graph `usage_graph` and `dead_code` runs no longer fail
  with a conflicting hierarchy completion (#20952, #21003); cognitive
  complexity is computed from file declarations, fixing repeated visits of
  Rust cross-file `impl` blocks (#20601).
- Python: annotated class fields written in methods resolve as instance
  fields (#21307); a pending semantic-model view no longer panics the
  descendant fallback, and class-set caches no longer serve stale hits across
  semantic-model activation changes (#21312, #21327); a PEP 695 alias keeps a
  deterministic hierarchy reason (#21429).
- A deadlock between a catalog writer and a semantic-pack session lookup is
  removed (#21308).

### Performance

- Rust resolution on large workspaces is cheaper. Cold preparation overlaps
  parsing with a bounded publisher instead of serializing on SQLite writes;
  one cold verification pass runs per fresh server, and each crate fills the
  unit selection only when its probe misses; and bounded or seekable SQL
  replaces scans in closure binder contexts, active placement, stage
  allocation, inventory imports, implicit-prelude placement, boundary
  imports and macro-frontier discovery. Rust `member_family` lookups skip
  declarations that cannot be trait members (a `value_transfers` query that
  became 3.3 times slower in CPU recovers) (#20491, #21248, #20361, #20372,
  #20386, #21071, #21098, #21128, #21270, #21380, #21401, #21240).
- Warm `run_policy` skips unrelated declarations when preparing procedure
  summary review candidates, and the semantic-pack shard selector is
  memoized per catalog handle (#20918, #21133).

## [0.16.0] - 2026-12-08

### Added

- A policy run that ends `inconclusive` because a summary it consumed was
  refused for a stale resident listing (a deleted or unreadable JVM build
  manifest) now carries the completion reason `stale_workspace_membership`
  beside `partial_discovery`. The remedy is to call `update_paths` and run the
  policy again. Policy reports use schema 34, up from 26 in 0.15.5; readers
  must accept the new reasons and fields. Schema 31 adds field sink bindings
  (#18353), schema 32 adds directive-row anchors (#18405), schema 33
  identifies each diagnostic cause by its diagnostic code and registered
  reason, with at least one origin on every cause (#18649), and schema 34
  adds the completion reason `execution_memory_budget` (#19858) (#16330,
  #17827, #17799).
- A policy stopped by its per-policy or request execution memory budget now
  ends with the completion reason `execution_memory_budget` and the RQL code
  `execution_memory_budget_exhausted`. Before, it reported
  `pipeline_row_budget`, the same as a row-count cap. Row caps and rendered
  output limits keep the old reason (#19858).
- Typestate policies honour `.bifrost/policy-scope.json` `exclude_roots` in
  every language, not only for certified Java subjects. Excluded code stays
  visible to event and dependency queries. Taint and flow policies still
  refuse a scope (#20065).
- Policies can cap their findings at `possible` with
  `:certainty (possible :reason "text")`; such findings carry the certainty
  reason `policy_declared` with the authored text. The RQLP policy document
  schema is 5, up from 2 in 0.15.5: schema 3 adds the certainty cap (#17827),
  schema 4 is required by policies whose sink selects a field or an
  options-object property (#18353), and schema 5 adds the `:access` filter of
  `resolved-value` (#19197).
- A policy run over a language with no active standard-library semantic
  models reports the warning diagnostic `stdlib-models-unavailable`, starting
  with Go (#17799).
- New RQL structure: `inside-iteration` (capability
  `loop-iteration-containment`) matches the per-iteration regions of a loop
  (#17943); `directives-of` projects JS/TS directive prologues as `directive`
  rows (#18059); `failure_handler_state`, `branch_relation`,
  `assignment_relation` and `nilness_operation` rows gain fields (#17934,
  #17879, #17752, #17835); Ruby calls expose a `block` role for literal blocks
  (#18022); Go exposes composite literals as collection rows with keyed member
  targets and value-reference occurrences (#17974, #18056, #18099); PHP binds
  parameter attributes to their attribute class (#17989, #18008) and relates
  files to their owning Composer project in build topology (#18021).
- Semantic pack schema 49 lets Ruby models declare a singleton method
  (`Owner::name`) and an instance method (`Owner#name`) of the same name;
  older engines refuse packs that use them (#18067). Schema 50 lets Rust
  packs declare typed type-parameter bounds on declarations (including
  `?Sized` relaxations); packs that use them require this engine, and the
  bounds are withdrawn when only a release-approximate standard library is
  active (#18074). Schema 51 lets Java source packs declare an explicit
  enclosing type-parameter scope, so static members see only their own type
  parameters; packs that use it require this engine (#19114). Ruby model
  summaries also apply to calls with literal blocks (#18068).
- Conflicting declaration ids for one type across packs are reported as
  `model_type_id_conflict`, and same-id authored declarations from different
  packs reconcile in every language, not only Python (#17976, #17965).
- Java taint is position-precise through closed local lists (#17436).
- `most_relevant_files` reports why a ranking is incomplete
  (`usage_graph_incomplete`, `history_unavailable`,
  `import_neighbourhood_incomplete`); the Python client enum gains these
  values (#17876).
- RQL gains a Rust-only `(exact-external-callee :resolves-to "<locator>" query)`
  selector that picks calls by their resolved external identity, so a modeled
  external function is found even when it is called through a renamed import
  (`use crate_x::f as g`). Name-anchored `:callee (name ...)` selectors keep
  matching the name as written (#17890).
- RQL `site.value` projects typed Boolean and null literals. Filters accept
  `(site.value eq true)`, `false` and `(site-null)`, distinct from the strings
  `"true"` and `"nil"`; Go, PHP and C/C++ spellings stay unknown until they
  are proven non-shadowable (#18226).
- The RQL `call_site` field `self_recursion_bound` (capability
  `self-recursion-depth-bound`) reports whether a direct Rust self-call is
  depth-bounded, with values `proven`, `not-proven`, `not-a-self-call` and
  `unknown` (#18054).
- A TypeScript `resolved-value` selector can select a field read on a
  parameter typed by an npm model type, for example `req.body` on an Express
  `Request` (`:proof exact`) (#18075).
- Usage graph JSON carries a nonempty `reasons` list of `{code, message}`
  entries on each withheld reference, and `withheld_references_complete`
  says whether every withheld reference could be named (#18149).
- A taint sink can bind the properties of an options object (for example
  `{url: ...}` passed to a call) as sink operands, and a field sink is
  refused after an earlier spread argument (#18353, #18648).
- Match policies can anchor a finding on an RQL `directive` row (#18405).
  Directive rows carry file-scoped identities (#18285), unwrap wrapped
  declaration initializers (#18434) and keep strong owners for TypeScript
  overloads (#18680).
- A new RQL step, `sibling-argument`, keeps or excludes a `call-bindings`
  sink by the typed `site.value` of another argument of the same call. An
  argument whose value cannot be proven is reported as incomplete, never
  silently excluded. Packs that use it require the `rql-sibling-argument`
  capability (#18325).
- PHP occurrence rows expose resolver-proven modeled external type targets,
  and PHP modeled type and namespace lookup is case-insensitive (#18402,
  #18399).
- `.mts` and `.cts` files are indexed as TypeScript, and TypeScript import
  types are recognized in every type position (#18756, #18964, #18767).
- Comments are accepted in `tsconfig`/`jsconfig` and in the VS Code
  `settings.json`, `launch.json`, `tasks.json` and `extensions.json` files;
  trailing commas and parser recovery still report incomplete (#18466).
- Java imports of Kotlin declarations resolve, unresolved cross-language
  imports are reported as gaps, and Java reverse imports include static-import
  referrers (pathless imports report incomplete) (#18858, #18751, #18976).
- Rename and symbol search recognize Unicode identifiers, Rust raw
  identifiers and escaped C# identifiers; renames of Kotlin and Scala
  backtick-quoted identifiers are refused (#18719, #18558, #18722, #18870).
- Incomplete `scan_usages` answers report the call-site cap that stopped
  them, and `score_diff` flags call deltas computed from an incomplete call
  graph (#18590, #18907).
- Java, Kotlin, C# and C++ usages are attributed per overload; an undecided
  overload call stays unproven (#18375, #18517).
- Call lowering covers PHP `...$xs` unpacking, C++ parameter pack expansions,
  Scala vararg splices and a final Go `xs...` spread, each as a positional
  spread of unknown or exact width, and Go method expressions and lone results
  of multi-result callees fail closed (#18838, #18849, #18887, #18706,
  #18644, #18860).
- The indexed JDK pack is completed through protected member-type access, JVM
  source extraction normalizes the enum, annotation and record structure the
  JLS implies, and the JVM class-file reader skips unknown attributes, so
  Scala, TASTY and AspectJ classes are no longer rejected (#19202, #18874,
  #19199).
- RQL `resolved-value` accepts `:access read|write|any` to select read or
  write positions; policies that use it need policy document schema 5
  (#19197).
- JS/TS resolves `package.json` `exports` subpath maps (including patterns and
  `null` targets) and `imports` maps such as `#internal` (#18825).
- XML namespace declarations (`xmlns`, `xmlns:p`) have their own
  `xml-namespace-declaration` configuration member role instead of appearing
  as attributes (#19239).
- `search_symbols` reports commit history that is still loading separately
  from history that is unavailable (#19270).
- Python decorator references (`@dec`) are classified as implicit calls in the
  usage graph (#19269).
- `semantic_models_pending` is a new incomplete reason, reported instead of
  `analysis_failure` while semantic models are still activating; the Python
  client enums gain it (#19006).
- Symbol search ranking folds Unicode case, relevance keeps Unicode identifier
  words, and Python ctypes library identities accept Unicode names (#19076,
  #19203).
- Policy `(argument :index N)` is the zero-based runtime positional argument;
  earlier spreads and unknown-width operands fail closed, and Ruby explicit
  block passes (`&blk`) take zero positional width (#19017, #19120).
- Language coverage: PHP direct calls of inline closures and arrow functions
  resolve (#19832); proven generic Rust standard-library inherent methods
  such as `m.lock()` and `s.len()` resolve, and an applicable inherent method
  wins over a same-name trait method (#20035); Rust proves `Unpin`, `Send`
  and `Sync` bounds structurally for primitives, references, raw pointers and
  `Box` (#20176); Rust pointer flow treats `std::ptr::drop_in_place` as
  invalidating its pointee (#20099); Java selects forward overloads by
  reference-typed arguments (#19588); Kotlin lambdas capture enclosing formal
  parameters and a trailing lambda binds to the callee's last formal (#19414,
  #19210); Scala infix tuple operands are separate arguments (#19951); C++
  parenthesized member-call callees resolve in usages, navigation and the
  call graph, and recovered include guards are proven (#19774, #19904,
  #19581); Python computed-key dict reads observe literal-key stores, `__all__`
  shapes public-scope policy facts, and decorated classes have a declaration
  scope (#18940, #18892, #20066); typestate event conditions resolve to the
  written call operands (#19253).
- JVM reverse-import answers include cross-language importers, Java files
  that import Kotlin declarations and the reverse (#18925, #19367).
- Java go-to-definition picks among overloads by argument type, including
  reference types, instead of returning every overload when an argument is
  not a primitive (#19588).

### Changed

- The lower-level library crates are split further. New published crates
  `brokk-bifrost-flow-api`, `brokk-bifrost-flow-lib`,
  `brokk-bifrost-language-registry`, `brokk-bifrost-policy-api`,
  `brokk-bifrost-resolution`, `brokk-bifrost-resolution-api`,
  `brokk-bifrost-rql-api`, `brokk-bifrost-semantic-api` and
  `brokk-bifrost-semantic-model` take over code from `brokk-bifrost-analysis`,
  `brokk-bifrost-flow`, `brokk-bifrost-policy`, `brokk-bifrost-rql` and
  `brokk-bifrost-store`, and `brokk-bifrost-runtime` and `brokk-bifrost-mcp` no
  longer re-export the flow, policy and RQL crates. A host that depends on the
  lower-level crates directly must update its dependencies and imports. This
  release is a minor version so that Cargo does not pick it up as a
  compatible update of 0.15 (#15556).
- The `OverlayProject` API is removed, including its re-export from
  `brokk-bifrost` (#16342).
- When Git tracks a database in the default repository cache, Bifrost warns
  and uses a separate machine-local cache instead (#16768).
- The policy-scan action's default pack pin moves from rules 0.5.1 with packs
  0.6.0 to rules 0.15.0 with packs 0.14.0. Python standard-library declaration
  packs from before schema 19 (packs 0.8.0 and earlier) no longer satisfy
  `python-declaration-models`; use packs 0.9.0 or later (#15239).
- The ids of statement-reachability findings (for example `unreachable-statement`)
  no longer depend on which sibling statements are reported. Each finding is
  keyed by how many byte-identical statements precede it in its file, counted
  from syntax, instead of by how many were reported before it. A finding with
  an earlier identical statement in its file gets a new id once, and that id is
  never one the old numbering produced for any statement, so a suppression or
  baseline that names an old id is reported as orphaned and re-keyed through
  the orphaned-suppression review's candidates, never applied to another
  statement. A finding with no earlier identical statement keeps its id
  (#16432).
- The cache schema floor moves from 586 to 589. An older cache is derived
  state: Bifrost removes it and rebuilds on first use, so the first run after
  upgrading is cold (#17700, #17846, #18017).
- Several answers that were silently complete now report incomplete:
  reverse-usage scans when a candidate file cannot be read or parsed
  (#18028), JS/TS hierarchy answers when the usage index is unavailable
  (#18132), RQL when cross-file members reach a refused source (#18123), and
  C# whole-scope reads with undecided files (#17891).
- Python exact external calls are withheld when the workspace may replace the
  module member, for example `os.chmod = ...` or `setattr` (#18144).
- Taint precision changes that alter findings: comparison and logical-not
  results no longer carry operand taint in Go, JS/TS, Java, PHP and Rust
  (#17775, #17600, #17791); C# struct member taint survives struct copies
  (#17850, #17615); Go slice literals, Ruby string interpolation and PHP
  conditional/match values keep their flow (#17768, #17865, #17644); a proven
  Python `@final` class has closed dispatch (#17604, #17711); Go nil
  dereferences that depend on correlated guards are `possible`, not
  `definite` (#17835).
- Resolution improvements: Java simple names resolve to member types of the
  innermost enclosing scope and lambda parameter types are inferred (#18082,
  #18095); JS/TS calls through nested npm namespaces and destructured
  `require(m).x` members bind to curated models (#18109, #18110, #17933);
  Rust decides `target_env` cfg for built-in targets and no longer marks
  every unit's feature inventory incomplete for one missing registry manifest
  (#18039, #18077).
- Python documentation rules no longer treat nested functions or standalone
  script modules as public documentation targets (#17913).
- Statement-reachability and call-result policies complete on a resident
  `run_policy` with `selected_roots` instead of falling back to the whole
  workspace (#17991, #18020, #17957).
- `bifrost --version`, `--help` and `--list-policies` exit cleanly when the
  reader closes the pipe; policy reports and `--tool` results still fail the
  command when their output is lost (#17576, #17718). `--policy-timings`
  prints progress for each build phase and policy (#17993).
- Callers and usages from non-RQL clients (`CallRelationService` callers,
  `scan_usages_by_reference`, rename and LSP references) now report incomplete,
  with a `SourceAdmissionRefused` diagnostic naming the path, when a source in
  the target's language family was refused by source admission or hidden by a
  listing omission. Previously they could answer complete (#18172).
- A failed selected lookup in Rust dispatch (a store error, a stale snapshot,
  an exhausted budget or a cancellation) is now reported as an operational
  incomplete diagnostic. Before, RQL treated it as content, so
  `call-sites-from :proof proven` could report a clean absence (#18126,
  #18217).
- Rust route-evidence gaps name their cause (compiled-unit listing, unit keys,
  overlay or added edges) instead of reporting "incomplete for units []"
  (#18120).
- Rust call queries use the workspace-scaled receiver-analysis allowance
  rather than stopping at 64 receiver summary expansions when the host grants
  workspace-scaled limits. Policy reports record the six receiver allowances
  in `evaluation.budget.effective_grant`; default interactive limits are
  unchanged (#18065).
- Taint and dispatch precision changes that alter findings: Go, JavaScript and
  TypeScript closures returned from a call no longer prove which instance was
  invoked (a second closure that never received the tainted value is
  `possible`, not `definite`) (#18201); Ruby `if`/`unless`/ternary, `case`,
  `&&`/`||`, parenthesized and `begin`/`rescue`/`ensure` expressions pass the
  selected branch value to sinks instead of proving clean (#18276); a call
  statically bound to an overridable body stays unproven while dispatch is
  open (#18194); Rust calls through a workspace `pub use` re-export prove
  their external callee (#18037); a sink inside a source-defined wrapper
  behind a modeled store call is no longer missed, and type-flow source
  replacement refreshes which procedures the solve enters (#18133).
- Java, Kotlin, Scala, JavaScript, TypeScript, PHP, Ruby, C++ and C# index
  source facts first and build per-file resolution data on the first semantic
  query; symbol, outline and summary tools never trigger it (#18125, #18166).
- Cache upgrade: the cache schema floor stays at 589. New in-place
  migrations 596 (Rust roster epochs and summary attempts), 597 (Rust
  per-module implicit-prelude state; unrecorded modules stay unknown), 598
  (per-file JS/TS module-member mutation facts) and 599 (retires the legacy
  Rust crate-topology tables and clears the derived Rust route and frontier
  caches, which are rebuilt on demand) and semantic-pack catalog migration
  0035 upgrade an existing cache without a cold rebuild (#17487, #18329,
  #18549, #18971, #19125).
- Rust unit summaries are derived by an in-memory solver instead of per-unit
  SQL, and Python and Go defer resolution persistence until the first
  semantic query, as the other languages already did (#18272, #18626,
  #18331).
- Authored (workspace-written) semantic packs are refused for a Cargo, npm or
  Ruby package that its lockfile locks at more than one version. The
  refusal names the package, the versions and the
  `<ecosystem>.lockfile.ambiguous_activation` diagnostic; generated packs
  are unaffected. Ruby reports `ruby.lockfile.ambiguous_activation`, which
  was `rubygems.lockfile.ambiguous_activation` (#19849, #19987).
- MCP `query_code` responses are smaller: 15 diagnostics are inline (was 100;
  the rest stay pageable through `query_code_diagnostics`), and with the
  default `result_detail: "compact"` the structured content leaves out each
  row's `provenance` traces; `"full"` keeps them. CLI output is unchanged
  (#20122). `analyze_diff` in `changed_lines` scope groups per-site gaps by
  file and status instead of one reason per site (#20139).
- Java, C# and C++ declaration rules (for example `undocumented-function`,
  `raw-return-type`, `unknown-xmldoc-parameter`, `missing-header-guard`)
  report their finding on the declaration name or header instead of the
  whole declaration, so diff-scoped review no longer re-reports them after an
  unrelated body edit. Finding regions change; selection is unchanged
  (#19948).
- A durable `run_policy` task that runs out of time while the workspace is
  still preparing completes with the same `workspace_not_ready` result as a
  synchronous call, instead of failing with JSON-RPC `-32603` (#19537). The
  hosted MCP server retries a stale Rust selection once and then returns a
  retryable `snapshot_install_refused` error, not `Internal` (#20083), and
  MCP task calls for a task whose scope record is missing are refused
  (#19549).
- More answers fail closed instead of answering precisely or completely:
  structural and typestate argument picks after a spread (#19129); JS/TS
  import binders whose module is unresolved or unread (#18928, #19590,
  #19802); usage scans over a language whose inventory lost an unpublished
  source (#19690, #19540); Java static-import calls with an applicable
  imported competitor, and same-package expression heads past unresolved
  supertypes (#19807, #19972, #19900); Rust impls whose `Self` is a qualified
  projection, external call proofs shadowed by nearer block imports, and
  qualified paths under a doubted qualifier (#19878, #20049, #20184); C/C++
  unknown-arity callables and ADL-only bare calls (#19673, #19726); JS/TS
  tagged templates and optional-chain assignment targets (#19479, #19701); C#
  unclassified object-initializer member assignments (#19804); Python
  certified pack provenance with a competing arity, and called `@dataclass`
  decorators with unknown keyword arguments (#20033, #20060); Rust placement
  gaps in location scans and test classification (#19794); call-relation
  store faults in `call-sites-to`, callers and callees (#20115).
- Operational stops keep their typed cause: a typestate binding-plan
  capacity overflow is an inconclusive budget stop, not a failed plan
  (#19145); an operational dispatch stop no longer discharges effects
  residuals (#20196); `NoSemanticProvider` is reported only for an
  unsupported semantic outcome, not for budget stops or cancellations
  (#20195); a withdrawn Rust summary is stale resolution, not corruption,
  and pinned unobservable authority inputs are incomplete, not store
  failures (#20025, #19516, #19584).
- `java/undocumented-exception` checks `@throws` coverage before requiring a
  declaration site, `dead_code_smells` honours source-gap coverage, and
  JS/TS private brand checks count as uses (#20154, #19568, #19693, #19718).
- Performance: Python reverse-import lookups are batched, preorder walks carry
  parents, busy resolution selections keep parallel reader copies, Java
  import dependencies are batch-warmed, cached name lookups stop re-preparing
  SQL, JVM point reads are shared per request, Java generic varargs
  applicability is linear, retained memos share read snapshots, and Rust
  reverse paths reuse the macro-frontier cache (#19124, #19301, #19304,
  #19396, #19401, #19427, #19844, #19882, #20180).
- Refusals and operational stops that used to look like content or success:
  parse deadlines are reported as an operational stop rather than
  unavailable syntax (#18733, #18758); JVM provider selection returns open
  when a JVM read is refused (#18448); `run_policy` refuses reuse instead of
  failing on unmaterialized bounded-view inputs such as Gradle and Maven
  wrappers (#18888); a source whose blob identity cannot be proven is
  refused (#18826); HEAD policy row publication is refused when the live
  listing differs from HEAD or committed paths collide after case folding
  (#18556, #19001); the MCP server refuses unapproved Windows UNC and device
  paths and Windows-forbidden path characters before touching the filesystem
  (#18393, #18766).
- Taint and resolution precision changes that alter findings: modeled
  write-back through an unproven call is incomplete, not complete (#18491);
  composition taint no longer claims complete answers when a searched
  procedure reads static state, on implicit receivers or after writeback
  discovery gaps (#18268, #18523, #18432); address-taken and captured lexical
  cells fail closed (#18814, #18953); Ruby plain strings are constants only
  in provably frozen-literal files (#18741); JS/TS const folding requires an
  initialization-order proof (#18367) and certifies the CommonJS loader
  before exact model calls (#18388); Python and JS/TS module proofs are
  refused when the module namespace escapes or a member write is visible
  through a function-local import (#18540, #18543, #18563, #18330, #18544);
  Rust reports field-stored callable calls as open with a typed
  unenumerated-target boundary and fails closed on Cargo resolver v1 feature
  absences (#18322, #18374); C# static member memory and untyped positional
  patterns, and C++ macro-recovered declaration scopes, are reported as
  unsupported or gaps instead of dropped (#18423, #18990, #18745); Java
  resolves same-package types ahead of on-demand imports through one
  type-name tier ladder (#18333).
- Policy findings that depended on parenthesization now keep parentheses that
  change meaning (JS/TS optional chains, C# and C++ `decltype`, callees),
  and ignore optional syntax tokens, so repeated-condition and equality
  findings can change (#18516, #18700, #18721, #18768).
- `--policy`/`run_policy` completes content-incomplete intersect prefixes by
  evaluating the whole policy, and discovery replays no longer count against
  `max_scanned_files` (#18819, #18929).
- Policy diff-base runs in a partial clone (for example `filter: blob:none`)
  that lacks the base revision's objects are refused instead of silently
  labelling persisting findings `new`; the policy-scan action docs say the
  checkout must contain the base revision's file contents (#19111, #19069).
- More constructs fail closed: reflective and unfolded Python `__all__` writes
  (#19012, #18938); re-captured closure capture slots and whole reads of
  captured or address-taken lexical cells (#19105, #19014, #19075); cyclic
  external JVM member-type hierarchies (#19086); JS/TS calls under `with` or
  direct `eval` (#19166); JS/TS global declaration usages are reported
  incomplete instead of verified absent (#19110); Rust diff omit mode goes
  through the workspace analyzer (#19127); unowned Rust reverse callers are
  content gaps, not provider failures (#19187).
- Resolution and flow precision that can change findings: C++
  using-declarations are proven against any imported overload (#19097); C#
  member accesses in index arguments and `with` initializers resolve, and the
  write-accessor `value` parameter is shadowed (#19138, #19208); JS/TS no
  longer assumes spelled `globalThis`, `exports` or `module.exports` receivers
  are non-instances, treats wrapped callees such as `(f)()` as bare calls, and
  prefers same-language external declarations (#19095, #19236, #19258,
  #19273); JS/TS `export const { a, b: c } = x` exports each binder separately
  (#19061); Go, PHP, JS/TS and Kotlin expression results (builtin and tuple
  results, closure captures, magic constants, short-circuit, ternary and
  spread) are defined, so policy flows lost through them are no longer
  reported complete when empty (#19142, #19159, #19262, #19205, #19284,
  #19225).
- Performance: Python reverse-import rebuilds share import-root probes,
  mutation-fact preparation is bounded per file, surface admission reads are
  batched and route narrowing streams in bounded memory (#19039, #19056,
  #19089, #19101); workspace configuration retention uses a few statements
  instead of many (753 to 17 on a 500-file Python workspace) (#19058); C++
  single-call dispatch carries per-file definition state, Go builds import
  indexes once and batches package-clause reads after edits, Ruby memoizes
  require edges per usage query, and the JVM hierarchy request memo keeps
  content-incomplete answers (#19055, #19263, #19220, #19248); RQL
  `inside-iteration` walks are charged and cancellable (#19249).
- Keyed-read RQL selectors continue past certified content gaps, and typed
  runtime read causes survive source aggregation (#18872, #18800).
- Summary owner reads are scoped to their semantic realm, so a failed JVM pack
  read no longer makes unrelated JS and Ruby summaries answer open (#19264).

### Fixed

- Windows path handling in search tools, file tools and diff analysis
  (#18184, #18183, #18215).
- Hosts that embed the published `brokk-bifrost-runtime` crate link again
  (#17738).
- `analyze_diff` no longer fails with `query_failed` when a tracked
  `.cargo/config.toml` is unchanged (#18096).
- Scoped `--sources` runs no longer report coverage gaps for files left
  unselected on purpose (#17908).
- Concurrent processes sharing one semantic-pack catalog no longer fail
  activation with "catalog read changed during selection" (#17803).
- The MCP server uses the CLI's 8 MiB thread stack, fixing stack overflows in
  deep `run_policy` evaluation (#17787).
- Concurrent cache builds no longer race on a retired build-lock sidecar
  (#17637, #17927).
- Analyzer panics (process exit 101) in change-scoped `--policy --sources`
  runs: an unavailable reverse-resolution session and a Java lambda with a
  typed varargs parameter such as `(String... values) -> {}` now yield a typed
  incomplete result (#18198).
- Rust topology publication no longer fails with
  `NOT NULL constraint failed: rust_crate_trait_impls.owner_crate_key` or a
  stale-resolution error when garbage collection reclaims a topology between
  the read and the publication (#18269).
- Semantic-pack activation publishes catalog and analyzer-store membership
  under one shared generation, so concurrent readers and processes no longer
  see a new catalog set with an old store set (#18142).
- Memoized owner-hierarchy and selected-inverse results that depended on
  execution state are recomputed instead of replayed within a stage (#18203).
- Rust macro fragment parsing admits its native memory (retained tree plus
  parser scratch) up front instead of underestimating it (#18140).
- A served symlink alias is refreshed when only its target changes, and JS/TS
  diff expansion selects files through the resolver's own candidates
  (#18803, #18868).
- JS/TS barrel files with declaration-free imports are no longer dropped by
  a fresh analyzer (#18299).
- Python `unsafe-cyclic-import` reports only definitely evaluated reads as
  proven and names the first blocker for open rows (#18532, #18673, #18692).
- Deleting the only `.go` file of a package and running `update_paths` no
  longer leaves usages partial or the next update refused (#19200).
- `python_documentation` accounts for hidden Python importers (admission
  denials and listing omissions) when classifying script modules (#19227).
- In mixed JS/TS workspaces, `discarded-pure-result` on a JavaScript string
  call is complete with both String packs active (#19273).
- A JS/TS `for...of` or `for...in` binder shadowed by a block `class` or
  `function` records one gap instead of failing the file (#19225).
- File-state fallback no longer reads foreign sources in the Java
  reverse-importer lookup (#19326).
- The compiled first-party pack approval covers `packs/v0.14.0` through
  `packs/v0.19.0`, so the official `packs/v0.19.0` `bifrost.rust-stdlib` no
  longer needs a `.bifrost/packs.json` approval (#19950).
- A warm server whose workspace inventory became incomplete recovers on the
  next incremental update instead of staying incomplete until restart, and
  file-watcher rescan events are treated as lost events (#19368, #19486,
  #19439, #19591, #19499). Explicit MCP updates stay incremental (#20161),
  and linked Git worktrees no longer relist the workspace on every update
  (#19464).
- Child processes no longer inherit the analyzer cache build lock or file
  locks between fork and exec, which made background cache GC yield
  (#19667, #19697). Hardened Git spawns use `posix_spawn` again instead of
  forking the resident server (#19339), and a contained `openat2` that
  returns `EAGAIN` is retried and then fails as a typed transient error
  (#19756).
- On a shallow clone, commit-history ranking for `search_symbols` and
  `most_relevant_files` treats the boundary commit as truncated history
  instead of a root commit that changed every file (#19458).
- Rename validates the new name against each language's identifier rules, so
  JavaScript `$` names and combining marks are accepted and non-identifier
  characters refused (#19322). `scan_usages` resolves a location target only
  in the target file (#19440).
- C# callers in files with invalid UTF-8 are indexed and found (#19503).
- Comments inside parenthesized expressions no longer change which operand
  or `else` body a rule sees (#19420, #19424).
- PHP keeps literal backslashes in Unix Composer project identities and
  honours Composer `config.vendor-dir` in dependency evidence (#20117,
  #20138).
- Dependency updates clear open RustSec advisories (including `zip` 9.0.5
  and `rustls` 0.23.46) and the production npm advisories in
  `@brokk/bifrost-agent` (#20047, #20125, #20062).

## [0.15.5] - 2026-11-29

### Breaking

- Policy reports use schema 26, up from 25 in 0.15.4. Readers that pin the
  version must accept 26. A run's `scope.kind` can now be `selected-roots`
  (with its seed files), and workspace scopes attribute a resident fallback
  (#13095). The report's `evaluation.budget.batch_remaining_ms` records the
  caller's remaining request deadline (an integer in MCP, `null` in the CLI);
  normalize it when comparing MCP and CLI reports (#14646, #14721).
- The Python client's `update_paths` returns `UpdatePathsResult`
  (`applied_paths`) instead of `RefreshResult`. `RefreshResult` remains the
  result of `refresh` (#13095).
- A policy rule deadline (`--policy-deadlines-ms`, `policy_deadlines_ms`) now
  counts the time to prepare the policy as well as to evaluate it, but not
  time spent waiting for a worker. Preparation that previously ran outside
  every deadline can now end a policy `inconclusive` with
  `rule_deadline_exceeded` (#14721).
- RQL `(declaration ...)` now matches initialized bindings and constants. An
  initialized variable, `const`, `static`, `val` or `var` binding carries
  `assignment` as its primary kind and `declaration` as its secondary kind,
  so one fact satisfies both selectors. Queries that counted a binding under
  `assignment` alone, or that expected `(declaration :name X)` to miss
  constants, can return different rows (#15165, #15153).

### Added

- MCP `update_paths` fences at least the named paths before later requests,
  including deleted paths, directories and ignore files, and returns
  `applied_paths`. Unconfirmed ignore-input receipts caused only by a
  too-recent timestamp wait once and retry instead of failing (#13000,
  #13095, #14159).
- MCP `update_to_revision` moves a Git-backed workspace analyzer to another
  checked-out commit by diffing the published commit against it, with an
  optional `worktree` mode. It refuses with typed retryable or non-retryable
  reasons when the checkout cannot be certified (dirty worktree, unknown
  recorded revision, changed configuration, submodules, selective checkout)
  and leaves the published snapshot unchanged (#15006, #15251).
- MCP `run_policy` accepts `selected_roots` to evaluate a resident workspace
  from chosen starting files. A source excluded by `.gitignore` or
  `.bifrostignore` is rejected as invalid params, and policy families whose
  selection cannot be proven fall back to the whole workspace instead of
  returning unproven results (#13095, #15246, #15238, #15241).
- The semantic-pack CLI provides `repair-quarantine` to revalidate quarantined
  packs and restore valid ones, with a dry-run preview. Running processes must
  restart to see restored packs (#14415).
- The RQL query diagnostic `source_admission_refused` names a source file in
  the query scope that admission refused (an overlong structural line, a
  rejected proof or a size budget). Policy answers over such a scope report
  a coverage gap instead of completing silently (#14646).
- `--policy-timings` also reports each policy's execution peak
  (`evaluation.peak_tracked_bytes`) (#15244).
- Rust `static_call` edges for calls written inside a closure carry
  `via_closure`, the closure's range. These steps are may-reach: the engine
  does not establish that the closure is invoked (#15034).
- Rust selection: calls, initialized bindings, formal parameters, returns,
  field operations and leaf values can now be selected by `flow_query` and
  policy sources. Argument indices name written positions excluding the
  receiver, and a site with several physical executions stays ambiguous
  rather than selecting a nearby operation (#13639).
- RQL exposes every bound name of multi-name and destructuring bindings in
  Python, Ruby, PHP, C# and C++, so name-filtered queries find them
  (#15197, #15198, #15199).
- Rust workspaces that pin a stable, beta, nightly or floating toolchain
  other than the standard-library pack's release now get approximate
  standard-library semantics instead of none. Activation reports the pinned
  release and the pack's release; an unapproved review-required pack reports
  `ReviewRequired`, not `Missing` (#13869).
- Rust inherent-impl evidence (semantic pack schema 45) also records header
  trait bounds as `inherent_impl_bounds`. Calls on specialized or bounded
  impls stay unresolved unless the bounds are proved, and bare-path
  constructors such as `Vec::new` bind when the family is complete
  (#14450, #14617, #15332).
- `request_cache_gc` returns a retryable `CacheGcBusy` error when another
  collector holds the lease past the wait budget, and `cache_gc_report`
  describes the most recent background pass (#13570).

### Changed

- Cold and resident requests share an execution memory budget (4 GiB per
  request and 10 GiB in total by default) that covers RQL rendering, the
  policy-unit store and staged publication copies, and RQL results stream
  instead of being built whole. Idle analyzers release file caches and
  return memory to the allocator (#15244, #15255, #15280).
- Rust RQL and policy answers that were silently complete are now incomplete
  or resolved where the engine cannot prove them: inactive-`cfg` callers on
  `call-sites-to` report diagnostics, `reaching_files_of` is incomplete for
  files outside every Cargo target, a `match` over an unmodeled external-crate
  call names the boundary, and glob re-exports and qualified references over
  `cfg`-unknown items report open lookups rather than a complete miss
  (#15152, #14968, #14989, #15024, #15036, #15082).
- Rust analysis follows Cargo structure more closely: declarations in
  `include!` files and mounted modules are filed under their real modules,
  explicit `extern crate` declarations bind from their compile inventory,
  use bindings respect namespaces, target-specific and proc-macro
  dependencies follow the active target, and standard macros are limited to
  the site's dependency closure (#14928, #14063, #14873, #15016, #14196).
- Resident hosted checks reuse settled semantic-pack activation across
  sessions and diffs instead of re-activating per binding, and an open-pack
  release is selected by its exact manifest digest so a stale same-version
  manifest cannot change answers (#14705, #14521, #14481).
- `update_paths` treats deliberately non-indexed paths (admission refusals,
  unindexed types, dangling symlinks) as known membership instead of
  incomplete (#14589).
- A taint policy whose only source or only sink names an identity that no
  active model provides now reports `not_run`, listing the missing
  identities as unavailable capabilities, instead of `failed` with
  `endpoint_role_unresolved`. A framework-specific rule no longer makes a
  check of a repository without that framework read as incomplete (#15470).
- Resident `selected_roots` runs evaluate strictly value-local relational
  assertions and presence-only single-binding relational policies over the
  selection instead of falling back to the whole workspace (#15246).
- Rust dataflow models literal initializers, scoped unit variants, labelled
  parameters in `fn` types, and `match` or `if` expressions in argument
  position, which previously left gaps. Diverging, `else`-less, mixed or
  `cfg`-gated branches stay incomplete (#13019).
- Rust answers that depended on a glob `use` or item macro able to redirect
  a root such as `std` to a local item are now incomplete instead of
  complete, and unsaved overlay edits that change module routes (`mod`,
  `#[path]`, `include!`, `cfg`) no longer leave stale placements reported as
  complete (#15563, #15109).

### Fixed

- Cold indexing of large Rust workspaces no longer stalls publishing
  placement root routes. Alternative-binding lookups seek by owner and name
  instead of scanning every summary's alternatives, and cancellation reaches
  the publication and rolls it back (#15818).
- First-party pack approval covers the official v0.16.0 packs and keeps
  verified v0.14.0 and v0.15.0 pack contents approved, so cached packs from
  earlier releases stay enabled. Offline pack archives from different
  releases that share a file name are kept apart by release tag (#14313).
- Python absent-member analysis and the `python-declaration-models` policy
  capability require a stub-produced whole-standard-library declaration surface for the
  resolved CPython toolchain, not any pack that claims a complete surface of its
  own members. A policy that cannot run now reports why: the failed or missing
  activation, the missing standard-library pack for the resolved toolchain
  subject, the toolchain outside the pack's range, or the open-pack acquisition
  the launch skipped (#15239).
- Bifrost no longer reads or hashes files through symlinks that leave the
  checkout. File tools, search, indexing, Git listing, the MCP project
  watcher, and Go module, vendor and workspace reads refuse escaping links
  and report them as gaps rather than absence; Go reads may still reach the
  host `GOROOT/src` and `GOMODCACHE`. Non-regular files such as FIFOs are
  refused without blocking (#14723, #14789, #14788, #15530).
- Maven discovery resolves versions through workspace parent POMs (parent
  chain, properties, managed versions and BOMs), so modules of a
  multi-module project are no longer partial manifests that attach
  `jvm.dependency_unresolved` to every JVM query (#15484).
- RQL `union`, `intersect` and `except` over `call-sites-from`,
  `call-sites-to` and `call-input` treat one call site as one row; a `union`
  arm no longer revives a row an incomplete `except` withheld; and
  `relation_capabilities` gaps are attributed per operand, with cached
  solver results replaying their diagnostics (#15124, #15324, #15315).
- An inconclusive policy whose explanation exceeds the diagnostic size limit
  reports it cut and marked `[truncated]` instead of an empty diagnostics
  list (#15532).
- The Python client decodes `CodeQueryDiagnostic.ambiguity_sites` (#15459).
- Concurrent MCP `get_active_workspace` calls no longer fail with
  `WorkspaceUnavailable` ("workspace session lock is busy") because idle
  pack-settlement or JVM-refresh work took the session lock (#15502), and a
  semantic-pack load waits for a busy catalog writer while the request has
  time left instead of failing after 5 s (#15100).
- C# runs that omit part of a directory report own-file answers that
  provably cannot depend on the omitted part (#13133).
- Rust glob imports no longer claim sibling named external paths, which had
  caused both missed and false findings, and block-local imports that
  shadow an enclosing alias resolve to the local import instead of being
  ambiguous (#15447, #15551).
- Semantic-pack loading no longer permanently quarantines valid packs after
  transient I/O, SQLite contention or resource-limit failures. Quarantine
  requires a proven content defect; damaged generated packs can be regenerated.
  Catalog reads no longer take write intent or fail after a fixed busy wait
  (#14415, #15051).
- Java try-with-resources analysis closes successfully initialized resources
  in reverse order when a later initializer or close throws, restoring
  typestate results for resources declared before the last one (#14540, #13165).
- Java `++` and `--` on fields are recorded as field writes, cross-file Java
  field writes are found through subclasses and peer-language files, and JVM
  selection failures bind as typed gaps instead of opening the whole family
  (#14640, #11759).
- RQL expression-site results retain their rows when an optional source snippet
  cannot be rendered, with explicit source-presentation diagnostics (#14518).
- Semantic-pack catalog readers accept ordinary concurrent SQLite checkpoints
  without reporting healthy catalogs as unavailable, while retaining checks
  for database replacement and unsupported schemas (#14393).
- JVM dependency analysis invalidates generated models when an unpinned JDK
  module is replaced even if its size and modification time are unchanged,
  and refuses a JDK home or JMOD set replaced after discovery (#14419).
- Rust macro and usage-graph resolution roll back interrupted preparation
  and clear stale per-unit macro state, preventing later lookups from
  panicking (#10741, #14514).
- Rust workspaces built with older native source coordinates rebuild affected
  cached facts after upgrading, avoiding failed workspace preparation from
  mismatched declarations (#14724).
- Python callable binding accepts the single semantic pack that certifies a
  callable family when other active packs provide only uncertified
  declarations, restoring supported security-rule matches (#14548).
- Python dependency discovery no longer reports incomplete pin evidence for a
  project-manifest gap when no exact lockfile or requirements pin is present.
  Gaps affecting actual pins still withhold them (#14700).
- Python policies no longer fail with `StaleResolution` in a single cold run
  when installed packs or hierarchy inputs change underneath a request
  (#14715, #14817).
- Rust `call-input` over `call-sites-from`/`call-sites-to` no longer panics or
  returns no rows for proven calls, calls in nested closures are returned,
  and UFCS receivers no longer shift actual arguments (#15016, #15017,
  #15034, #15120).
- Policies with a `not_run` verdict no longer panic resident `selected_roots`
  checks, and `loop-body-never-repeats` no longer panics on small Rust files
  (#15238, #15151).
- RQL and policy runs over C++ keep adopted include fragments and no longer
  drop findings from byte-identical files that collapsed to one call-shape
  row (#14695, #14737, #15052).
- Policy and RQL runs honor cancellation: workers stop with the request,
  cancelled sliced and union evaluations withhold their partial rows, and a
  Go grammar-gap repair deadline no longer cancels the caller's whole request
  (#14830, #14672).
- Relational policy assertions and `Except` operands no longer report
  complete when a subtrahend or refused source was incomplete, and they no
  longer take evidence from tuples a `:where` filtered out (#15312, #15250,
  #15246).
- Go package loading certifies unresolved `go list -e` packages only when the
  failure class is proven, and Go interface method-set closures stay
  complete for usage scans (#14705, #6436).
- Ruby analysis no longer blanks a file when one `require` target lies
  outside the indexed workspace, and `resource-lifecycle` handles packed
  multiple-value returns and non-local control; PHP spread and by-reference
  array elements no longer fail the same check (#15135, #14713, #14712).
- A store file is never opened outside SQLite, preventing POSIX lock loss
  from corrupting a shared cache, and a cold index no longer fails on
  oversized values with SQLite "string or blob too big" (#13722, #14536).
- Policy-unit prefetch no longer fails with "too many SQL variables" above
  about 2,500 units, so broad policies reuse units again (#14590).

### Performance

- Python RQL queries avoid repeated whole-file line-table construction and
  whole-tree searches for individual syntax nodes. Decorated-class hierarchy
  discovery also reuses cached binding rows instead of rereading each file for
  every class. Variable-index preparation observes cancellation without caching
  a partial index (#14583, #14586, #14615). Python policy preparation for large
  test files drops from minutes to seconds, and import-site resolution no
  longer spends seconds per reference on large modules (#14584, #14591,
  #14593, #14721).
- Typestate policies parse each file once and enumerate each callee's callers
  once per request instead of once per call or formal (#15179, #15180).
- JVM call-target resolution shares a file's point work across its
  operations, cutting repeated SQL reads within a request (#15340, #14711).
- Rust unit summaries are reused across edits and reopened stores: body edits
  certify in time linear in a file's declarations, an unchanged store no
  longer re-derives summaries on every reopen, and an older engine's store is
  upgraded in parallel (#14219, #11173, #14765, #14654).
- Rust queries avoid repeated store work: replay probes are memoized, macro
  admission no longer scans every declaration, published-inventory reads and
  span lookups no longer rescan arena JSON, and `control-relations` pushes join
  endpoints into reachability instead of materializing the full closure
  (#13329, #15384, #15392, #15399, #15414).
- Rust usage and call-site queries avoid several quadratic store paths. An
  MCP `usage_graph` over a 902-file workspace drops from 44.5 s to 23.8 s, a
  `call-sites-from` query that ran past two hours finishes in about 14
  minutes at a quarter of the peak memory, summary publication and Copy/Drop
  checks scale near-linearly, and restarted crate derivations no longer
  repeat their tail work (#15437, #15442, #15455, #15548).
- Warm requests list the workspace with one `git status` instead of about
  seven Git subprocesses (#15466).
- Closed summary versions that no live revision references are reclaimed
  after a full re-derivation instead of accumulating (one store held 8 GB of
  them) (#13570).
- Policies with a union followed by a non-structural step, and performance
  assertion policies, reuse units across requests instead of recomputing
  (#15033, #14718).
- Cold semantic-pack production and install for the full JDK avoid redundant
  single-threaded work, and repeated hierarchy crosswalks are shared within a
  request (#14419, #14616).

## [0.15.4] - 2026-11-20

### Breaking

- Policy reports use schema 25, up from 23 in 0.15.3. Readers that pin the
  version must accept 25. Failed definition and flow store reads are
  refused at their admission boundaries instead of being published as
  results, and a flow endpoint role that binds nothing reports the failure
  reason `endpoint_role_unresolved` (#11955, #13322).

### Removed

- The MCP and CLI `relation_brief` tool is removed. Use RQL through
  `query_code` for relation queries (#14424).

### Changed

- The CLI approves installed first-party semantic packs whose exact release
  content is verified by its host approval inventory. Explicit disabling,
  compatibility, license and entitlement checks still apply; third-party
  packs retain their review requirements (#14237).
- The Bifrost DSH launcher requires engine 0.15.4 or later, so it never
  runs an engine that lacks first-party pack approval (#14237).
- Installed third-party Python semantic packs (for example Flask, Werkzeug
  and Django models) activate from exact pins in the workspace's `uv.lock`,
  `poetry.lock` or `requirements.txt` when no runtime environment is
  configured, so CLI and hosted runs that never install dependencies no
  longer leave them dormant (#14581).
- RQL control relations compute only the requested relation families and
  expand results lazily, replacing the former fixed work-count cutoff with
  typed incomplete outcomes when result or retained-memory limits are reached
  (#13657).
- `BIFROST_CACHE_DIR` now keeps the analyzer database and the semantic-pack
  catalog in a Bifrost-created `bifrost-store/` child with a self-ignoring
  `.gitignore`, so a cache directory inside a repository no longer appears in
  `git status` or work-tree diffs. The first run after upgrading rebuilds the
  cache from scratch. Bifrost warns on every run about a database or catalog
  that an earlier version left directly in the directory, so it can be
  deleted; Bifrost never deletes it (#13703).
- Cold MCP analyzer calls return `workspace_not_ready` promptly while workspace
  preparation continues. Clients can poll `get_active_workspace` for readiness
  and build progress before retrying. Request deadline diagnostics identify
  the phase interrupted by the timeout (#13618, #13617).
- Live source-scoped CLI, MCP and Python sessions now select JVM dependencies
  from their full project build while analyzing only the selected sources.
  `--without-project-build` (or the matching scoped-session option) restores
  subset-only dependency discovery. Revision scopes remain incomplete until
  a full revision build authority is available; the option is a no-op there
  (#11968, #12427).

### Added

- RQL `field_writes_of` and `field_reads_of` expose field access sites,
  values and proof evidence. Unproven candidates remain visible with explicit
  incomplete coverage, including unsupported static-field inventories
  (#14040, #14380).
- RQL call-argument results carry structured site context, and query
  diagnostics identify the producing step. Steps that consume input but
  return no rows distinguish filtering, no match and incomplete analysis
  (#13917).
- Rust Taint and flow-backed Match policies support authored guard barriers.
  Configured flow removals require a proven accepting comparison and stable,
  exclusively owned operand; borrowed or uncertain storage retains findings
  (#13554, #13672).
- The CLI and MCP expose `flow_query` for value-flow, control-path and
  callable-reachability questions using selected source locations. Call paths
  describe callable reachability, not ordering between points. Endpoint
  selection and language support remain explicit: unsupported or incomplete
  questions return typed reasons rather than an empty answer (#13677).
- Long-running flow-policy evaluations report their current phase through
  CLI progress on stderr and MCP progress notifications, while fast CLI
  calls remain quiet (#13390).
- The Rust API exposes exact Cargo and rustdoc dependency evidence for
  offline model producers without scanning a project or publishing models
  into a workspace (#13320).

### Fixed

- Taint analysis binds keyword arguments to their own operands, preventing
  missed or misattributed findings when positional and keyword arguments
  are mixed (#14236).
- Taint barrier refinement retains paths through store writes unless a
  proven barrier covers them, avoiding dropped findings (#14319).
- Taint attribution avoids duplicate source events and redundant witnesses,
  allowing supported Ruby multi-sink cases to complete within the existing
  witness budget (#14330, #14442).
- Taint diagnostics retain independent binding, call-resolution and semantic
  incompleteness causes instead of showing only the first blocker (#13608).
- Java typestate can complete calls through an interface or abstract method
  when the dispatch family is proven closed and every executable arm is
  analyzed. A possible leak remains when any arm fails to close the resource
  (#14305).
- Java try-with-resources declarations bind and initialize resource variables
  in order, preserving their identity for typestate checks in later resource
  initializers and the try body (#14441).
- Revision-based analysis classifies symlinks using their Git-tree targets,
  so unrelated file links no longer make source listings incomplete.
  Source-file links, directory aliases and unresolved links retain their
  coverage gaps (#13423).
- Rust analysis retains intentionally unavailable Cargo targets as
  package-owned incomplete evidence while keeping healthy targets usable,
  avoiding dropped binaries and waits for nonexistent target publications
  (#13631).
- RQL state-event and flow-relation queries use the selected procedure body,
  avoiding incorrect empty results and mismatched-body panics (#14262).
- Value-flow analysis carries static-field reads and writes through calls
  and normal or exceptional returns, including transitive calls. Incomplete
  call evidence remains conservative (#13897).
- MCP `list_function_sources` preserves indexed files' sources in mixed
  requests containing deleted or not-yet-indexed paths, reporting path-specific
  incompleteness instead of failing the whole request (#13984).
- Offline launcher startup can reuse an intact pack cache after relocation.
  A selected cache missing required artifacts reports `offline-cache-miss`
  instead of silently omitting its models (#14169).
- Rust type and navigation queries infer supported identifier and struct-pattern
  bindings from their matched values, including supported reference binding
  modes. Unsupported pattern forms remain incomplete (#13255).
- Rust resource-lifecycle analysis no longer assumes a call leaves a tracked
  object unchanged merely because its direct receiver is a different
  allocation. Unproven indirect effects remain uncertain (#13518).
- Rust package identity survives harmless Cargo environment, output,
  documentation and terminal settings; compiler flags that can replace crate
  artifacts preserve uncertainty (#12926).
- A cache store kept inside a repository could be corrupted when two
  Bifrost processes shared it: hashing or listing the live store file
  released SQLite's locks, and the other process then removed the write-ahead
  log in use. Bifrost now never opens its own live database files outside
  SQLite (#13703).
- Rust usage and dead-code analysis retains known references while withholding
  absence proofs across relevant unenumerated macro regions or refused source
  files (#13908).
- Policy explanations and near-miss rankings distinguish absent models from
  unavailable or pending model activation, retaining uncertainty and naming
  the activation cause instead of treating missing evidence as a decision
  (#13602).
- Rust value-flow analysis tracks dynamic-index stores in proven supported
  standard containers as possible writes to their elements. Unsupported
  indexing and operations that may invoke user code retain their coverage
  gaps (#13757).
- RQL guard queries report uncovered decisions as incomplete, and state-event
  queries identify declaration seeds whose events in other procedures were
  not evaluated. Rust records opaque guards for `?`, `let-else` and loop
  exhaustion without treating them as sanitizers (#13335, #13341).
- Rust closures inside opaque macro operands remain queryable with explicit
  unknown capture gaps instead of invalidating the whole file's semantic
  analysis (#13551). Admitted macro operands recover exact captures when the
  selected creation proves every binding and its lexical parent; uncertain
  captures retain their gaps (#13961).
- Native Java resolution honors inherited external member-type shadowing and
  handles supported inherited, array-receiver and generic-return calls.
  Proven-final external receivers can now close dispatch; uncertain hierarchy
  and type evidence stays incomplete (#13624, #13630, #13737, #13741, #13690).
- Java value-flow analysis connects bare instance-field accesses to their
  receiver across calls, preserving supported flows between methods on the
  same object (#13769).
- Value-flow projections interrupted by cancellation or budget exhaustion
  retain truncated coverage, so missing property and event rows cannot be
  mistaken for a complete empty answer (#13880).
- JVM dependency selection includes every dependency returned by discovery
  instead of stopping at 128, avoiding model-selection failures in larger
  projects. Discovery limits still report incomplete coverage (#14081).
- Custom cache locations inside a workspace no longer lose SQLite locks
  through source-file hashing or listing, preventing shared-cache corruption
  on affected POSIX systems (#13722).
- JavaScript and TypeScript test-quality checks recognize Chai `expect` and
  `should` assertions and Node's bare `assert(...)`, avoiding false
  `no-assertions` reports for those forms (#13256).
- MCP reports host request deadlines as typed inconclusive tool results
  instead of generic JSON-RPC errors. Readiness timeouts identify that
  background workspace preparation continues (#13412).
- Policy reports distinguish inconclusive runs from clean runs even when
  the configured exit policy allows them. A flow endpoint role that binds
  nothing because its selectors are incomplete now fails with
  `endpoint_role_unresolved` and exit status 2 (#13322). Static selector/port
  capability mismatches are reported as inconclusive even under partial
  discovery, with exit status governed by `--on-inconclusive` (#13702).
- JVM dependency discovery finds the JDK through `java` on `PATH` when
  `JAVA_HOME` is unset. An explicitly empty `JAVA_HOME` still disables
  environment-based JDK discovery (#13278).
- Java functional-interface analysis uses consistent generic-signature and
  inheritance checks for source navigation and semantic models, retaining
  uncertainty where the signature cannot be proven (#12969).
- Fixes a 0.15.3 regression in which Rust model-declared calls on
  external-crate receivers and constructors became inconclusive when the
  receiver's type arguments were unknown, as for `ZipArchive<File>` without
  a standard-library pack or `Archive::new(upload)` without a turbofish
  (#14209).
- Java `++` and `--` on a field count as writes in the
  `java/non-final-immutable-field` rule and in RQL `field_writes_of`, so a
  field updated only that way is no longer reported as never reassigned
  (#14563, #14274).
- Java call binding no longer reports every call that names a type as
  `callee_unresolved` inside a class whose supertype cannot be resolved
  (#14293). Same-arity Java constructor overloads prove the callee identity
  that dispatch and summaries key on (#14206). A method-call result stored
  into a reference-typed declarator is no longer treated as an identity
  conversion, since the compiler inserts a cast there (#14259).
- Java control flow drops the uncaught exceptional edge of a `try` that
  catches `Throwable` (#13770), and folds `String` `charAt`, `length` and
  `equals` on constant receivers to prune unreachable `switch` arms
  (#13763). The Java final-bound rule no longer treats sealed model types
  as final (#10572).
- Typestate treats a constructor result as a fresh subject, so a finding on
  `new ObjectInputStream(in)` survives unmodeled calls before its use and a
  second live stream in the same method (#14542).
- Taint reports keep call-site evidence for every retained incompleteness
  cause, not only the first (#14555). Under
  `(on-unknown :verdict treat-may-as-finding)`, explicitly selected
  undecided branch, reachability and assignment rows are reported as
  possible findings (#14547).
- Model-catalog lookups that fail in one reader keep the answer open in
  every language instead of only for JVM languages, so a surviving
  declaration is not taken as unique or as proof of absence (#14073).
- Ignore files apply as Git applies them: outside a Git repository,
  `.gitignore` files above the workspace root no longer exclude sources
  (#13429). An incremental update that names an ignored file no longer
  indexes it, and a failed workspace listing no longer selects the files of
  a previous process (#13492). Incremental updates keep a successful source
  selection when the ignore-rule digest is unavailable (#14054).
- The store-file guard from #13703 holds its registry across a work-tree
  hash and registers stores before opening them, closing a race that could
  still release SQLite's locks (#14006).
- JDK `release` files whose `JAVA_VERSION` has more than four dotted
  elements are accepted; the extra vendor elements are ignored for version
  comparison (#13459).
- A semantic-pack warm-up that panics publishes its failure instead of
  leaving MCP requests waiting on it forever (#13479).
- RQL value-flow queries fail instead of silently dropping an endpoint
  whose witness cannot be reconstructed (#13525).
- Rust enum variants inherit their enum's restricted visibility (#13333),
  no longer shadow same-named types inside the enum body (#13315), and a
  block-local item keeps its own visibility under an enum variant or trait
  (#13934).
- A missing value for a host approval option no longer consumes the next
  policy flag, so a malformed policy invocation exits with status 2 rather
  than 1 (#14314).

## [0.15.3] - 2026-11-12

### Breaking

- Policy finding IDs no longer depend on Bifrost's internal semantic
  identifiers or on source positions, so an engine upgrade, or lines added
  above a declaration, do not change them for unchanged code. Two findings
  that share an ID are both reported with a `duplicate_finding_id` advisory
  instead of failing the run. This changes some IDs once. Baseline and
  suppression entries for those findings no longer match after the upgrade;
  accept the current findings again to replace them (#12029). The affected
  findings are those of every relational assertion rule (60 in the open
  rule packs), of `bifrost.rust-codeql-quality.ctor-initialization`, which
  matches dispatch-target rows, and typestate findings whose subject is a
  runtime object read. On the open rule packs' own fixtures, 79 of 626
  strong finding IDs change, all from relational assertion rules:
  `bifrost.cpp-jsf` `av-rule-108` (1), `av-rule-110` (1), `av-rule-159` (3);
  `bifrost.csharp-codeql-quality` `call-to-gc` (2),
  `catch-nullreferenceexception` (2), `catch-of-all-exceptions` (4),
  `console-output` (2), `path-combine` (3), `random-used-once` (9),
  `rethrown-exception-variable` (4), `self-assignment` (9),
  `stringbuilder-initialized-with-character` (2), `use-of-file-upload` (5),
  `use-of-html-input-hidden` (4), `useless-if-statement` (2);
  `bifrost.effects.php.selected-boundary-no-network-io` (3);
  `bifrost.javascript-codeql-quality.file-system-race` (2);
  `bifrost.python-codeql-quality` `call-wrong-named-argument` (6),
  `call-wrong-named-class-argument` (5); `bifrost.security.csharp`
  `signedxml-embedded-key-trust` (5), `xmldocument-url-resolver` (5).
- Policy reports use schema 23, up from 7 in 0.15.2. The version appears in
  the JSON report, the `report` returned by MCP `run_policy`, and SARIF
  `bifrost.policyReportSchemaVersion`. Readers that pin the version must
  accept 23. New fields include finding `evaluation_location`, per-run
  `diagnostic_causes`, `worst_omitted_diagnostic_severity` and
  `budget_refusals`, `evaluation.budget`, and
  `omitted_related_locations_exactness`. New diagnostic codes include
  `builtin-policy-pack-rejected`, `builtin-policy-rejected` and
  `internal_error`. The execution causes `detail_retention` and
  `finding_retention` separate a report that dropped optional detail from
  one that dropped findings to stay within its size limits (#11388, #11420,
  #10941, #11750, #11615, #11896, #12105).
- Python client: `CyclomaticComplexityFunction.is_test`,
  `CyclomaticComplexityChange.in_test_context` and `CommitSymbol.is_test`
  are `bool | None`. `None` means the file's test status is unknown
  (#11385).
- Rust library: `complete_members`, `MemberCompletionCandidate`,
  `MemberCompletionResult`, `LanguageSupport::imported_package_at_range`,
  `go_http_handler_dispatch`, `GoHttpHandlerDispatch` and
  `GoHttpHandlerOpenReason` are removed (#11678).
  `BuiltInPolicyCatalog::without_rules` and `from_embedded_packs` return the
  catalog instead of a `Result`, and record rejected packs and policies in
  it. `BuiltInPolicyCatalogManifest` has `rejected_packs` and
  `rejected_policies` fields (#11640). `CodeQueryBudgetedWork::step_outputs`
  is `Option<Vec<u64>>`, so `max_step_outputs()` returns `Option<u64>`
  (#11741). `AnalyzerConfig::store_cache_budget_bytes` is removed.

### Added

- Semantic-model schema 39 (working number) lets a Rust trait member's
  signature name the trait's `Self`. Rustdoc packs now write a method's own
  generics and a trait's `Self` as type parameters instead of unknown types,
  and keep impls whose conditions use `Fn` sugar (#12733).
- Semantic-model schema 38 records verified Rust toolchain sysroot provenance
  for rustdoc source sets, so cross-document `core`, `alloc`, and `std` IDs
  resolve only from a verified sysroot archive (#12213).
- RQL `call-reachability` returns certified call paths between source and
  sink queries. Packs using it declare `rql-call-reachability`. An incomplete
  search retains paths it has already proved (#11790).
- Semantic-model schema 35 lets a summary transfer a selected receiver or
  argument component to a selected return component, and schema 37 adds
  indexed `element` path steps for arrays, slices and iterators. Taint
  policies can mark just the successful payload of a Rust `Result` as a
  source. Existing policies keep their identities across additive schema
  changes (#11572, #11880, #11844).
- Python documentation queries expose test scope and script entry points.
  Ruby CodeQuery reports incomplete structural coverage for ERB templates
  it cannot analyze (#11705, #11774).
- RQL dead-write queries and the Python query client expose the reasons
  an assignment's liveness could not be determined (#11314, #11467).
- Policy reports tie typestate partial diagnostics to individual acquisition
  sites, and list the possible finding locations when they are proven.
  Reports name rejected policy packs and policies and report incomplete
  identifier-typo tables and pack-catalog reads. JVM dependency diagnostics
  identify the lookup site and report omitted evidence (#11420, #11642,
  #10941).
- Policy documents are no longer limited to 4,096 syntax nodes. The existing
  256 KiB source and 128-level depth limits still bound them (#11757).

- Rust reference storage is tracked through coercions, cleanup and returns.
  A pointer to a named local or inline field keeps its storage origin, so a
  raw-pointer access after the base binding ends can be reported (#4318).
- A bare Rust call bound only by an external glob import, such as
  `stdout()` under `use std::io::*;`, resolves to the modeled standard
  library function when exactly one glob module declares it and every other
  glob is proven not to (#9949).
- Native Java binds calls on parameterized results, such as
  `hm.keySet().contains("k")` and `ls.iterator().next().trim()`, and
  creations with explicit type arguments, such as
  `new ArrayList<String>(al)` (#7860).
- Go call bindings model the boxing of an argument passed to an interface
  parameter, including the predeclared `error`, so value and pointer flow no
  longer treat the boxed copy as the caller's own storage (#10561, #10436).
- C# treats `new T()` as a fresh object when `T` resolves to a class or
  record class in the same file (#9506).
- MCP `run_policy` accepts source selections and an inline-suppression prefix,
  using the CLI's containment checks and refusing stale resident source
  selections (#13008).
- Ruby receiver typing uses supported inline Sorbet signatures and workspace
  `sig/**/*.rbs` declarations to resolve modeled parameter and collection
  element calls, retaining uncertainty for ambiguous or unsupported types
  (#12977, #13038).
- Rust async bodies are analyzed. Locals survive `.await`, and shared or
  escaped memory becomes unknown after an await unless Rust ownership facts
  prove it exclusive. Python, C# and JavaScript/TypeScript treat an await as
  a possible memory interference the same way (#12128).
- Structural queries treat Java `this(...)` and `super(...)` (including
  `outer.super(...)`) and C# `: this(...)` and `: base(...)` as constructor
  calls with their written arguments, keeping C# `ref`, `out`, `in` and named
  arguments. A `call` or argument query over a file that contains them no
  longer leaves them out and reports the answer complete (#10319).
- A match policy's report carries the work metric
  `query.match.candidate_sites`: the number of distinct sites its pattern's
  anchor selected before any filter ran. A run with no findings can now show
  whether it examined candidates. It is identical for cold and warm runs and
  is absent, not zero, when it was not measured (#12581).

### Changed

- Java and C# policy diffs can reuse a cached base evaluation after edits
  when the relevant dependency environment still matches (#11891).
- The analyzer shares one parse thread pool across languages, reducing
  the number of threads used to index mixed-language workspaces (#11893).
- Documentation builds now use `bifrost.slopcop.com` for canonical links
  and sitemaps, including versioned documentation (#11776).
- With `BIFROST_TIMING=1`, service requests, workspace updates and policy
  runs report memory held by each cache region and its shared retention
  budget (#11309).
- A file whose test status cannot be decided is no longer treated as
  production code. Diff symbols report `is_test: null`. Score, missing-test
  and complexity diffs show the status as unknown, with the cause, and the
  result is marked incomplete where it depends on that status. Usage and
  policy results that exclude tests become incomplete instead of counting
  the file. For Rust diffs this affects most changed files that are not
  crate roots: the diff image holds only the changed files, so the parent
  module that decides whether a file is test-only is missing. On one
  measured commit that changed eight such files, 17 of 43 changed symbols
  became unknown, 26 stayed test and none stayed production. #11436
  tracks restoring definite answers (#11385).
- Policy findings in the human, JSON and SARIF reports are ordered by
  workspace-relative path, line and column, then policy ID. Finding contents
  are unchanged. When a finding cap truncates a run, the retained findings
  are the first ones in this order (#12068).
- RQL call-shape and call-binding diagnostics, and policy selectors that use
  them, name the reason each candidate macro invocation was refused
  (#11514).
- Rust lowers deeply nested generic type arguments in linear time; a type
  nested 300 levels deep previously took about 14 seconds. Bounded
  qualified-name lookups in Python, Go and Rust skip unrelated modules
  before reading them, and Rust taint queries reuse modeled trait-owner
  discovery within a query (#11435, #11457, #11969).

- The dead-code smell report carries a `completion` field. Graph and
  dead-code results keep partial rows and withhold absence findings when
  source-inventory coverage is incomplete (#12278).
- Callers and callees diagnostics carry typed facts. Their messages no
  longer contain process-local identifiers, so the same input gives the
  same text on every run (#8407, #12269).
- Cold C# indexing no longer slows down quadratically with the number of
  files: at 1,500 files of dotnet/aspnetcore it scans about 256 times fewer
  rows (#12143).
- Usage search for Java, Kotlin, Scala, Python, C#, C++, JavaScript,
  TypeScript, PHP and Ruby reads the indexed source instead of the working
  tree, and analysis serves only source bytes that match the indexed
  content. An unreadable candidate makes the answer incomplete instead of
  being dropped, and taint evidence selection reports an incomplete run
  instead of panicking (#12160, #12162).
- Rust, Go and Java query-time proofs count the declaration sources they
  read against the request's source budget, so a request cannot exceed its
  budget and still report a complete answer (#12272).
- Incomplete rename evidence uses workspace-relative paths and readable
  target names instead of absolute paths and internal identifiers (#12260).
- Policy reports share their retention budget across policies to keep large
  result sets from crowding out smaller ones. The 10,000-finding batch cap is
  removed, while byte limits still apply. Retention cuts preserve acceptance
  and suppression-audit candidates before ordinary findings (#12498, #12560).
- The Rust analyzer enables all declared Cargo features and the test
  configuration for workspace members, including code outside the default
  feature set (#12335). When two enabled configurations select different
  declarations, the answer is ambiguous instead of a guess (#12164).
- Rust analysis tracks local value flow inside async bodies across an
  `await`. It treats shared or escaped memory as uncertain across suspension
  and distinguishes constructing a future from running its body (#12251).
- A failed listing read in a workspace without analyzers reports an
  incomplete answer instead of an empty one (#12040).

### Fixed

- Fixes a 0.15.2 regression in which a Rust field store that re-reads its
  own field made cold indexing slow. For serde_json, the cold build went
  from about 12 seconds to more than 190, and the first MCP requests timed
  out waiting for the workspace. Data-flow analysis now bounds these
  repeated field paths, reports truncated coverage and continues with
  unrelated operations. Cached partial flows retain their original
  incompleteness (#11503, #11644).
- Java models bind again to overloaded JDK methods that 0.15.2 left unbound,
  restoring lost findings. This covers fixed-arity overloads with a varargs
  sibling, such as `Files.newBufferedWriter(path, charset)`, and calls whose
  arguments are casts, such as `Files.copy((Path) x, ...)` (#12093).
- Java taint policies no longer resolve every external supertype again for
  each call, fixing a 0.15.2 slowdown that roughly doubled policy CPU time
  on a large Java workspace (#12113).
- Policy runs no longer exit without a report when a Rust crate records a
  module gap in its flat form, as happened on Tokio, or when a deadline
  stops a run. They also stay inconclusive instead of crashing when the
  workspace gap sweep and a procedure classify a gap differently (#11352,
  #11908, #11741).
- The policy catalog loads valid packs and policies even when a sibling is
  rejected, and `--list-policies` lists the rejected ones in
  `rejected_packs` and `rejected_policies`. Policy runs can write a report
  after a deadline and retain other policies' results when one encounters a
  store error. A recovered syntax error withholds taint endpoints only in
  its own file (#11640, #11741, #11750, #11915).
- When a taint source query is incomplete, literal, identifier and field
  sources stay possible sources. Earlier versions dropped them without a
  diagnostic. Rust lookups report an unrecognized stored stop reason as a
  separate provider diagnostic (#11701, #11718).
- JavaScript and TypeScript models can activate from npm lockfiles and
  bind named imports and destructured `require` calls. JVM models with
  version ranges use the selected Maven version, and Go policy queries can
  match a vendored function to its active module model (#11821, #11806,
  #11872).
- Java data-flow analysis tracks values by key in supported local maps.
  Scala dead-code analysis recognizes Scala types referenced from Java
  or Kotlin (#11337, #11875).
- C# flow analysis passes an extension method's receiver to the modeled
  first parameter. Ruby models bind keyword arguments, attribute writers
  and element access. Python constructor queries can bind a declared
  initializer in a partial model (#11695, #11693, #11717, #11805, #11815).
- Rust lookup resolves types through imported module paths, interprets
  leading `::` paths using the crate edition and dependency names, and
  resolves built-in derive methods to their standard traits. Rustdoc models
  expose public re-exports of functions from private modules and can certify complete
  free-function families in a partial pack (#11878, #11899, #11924, #11810,
  #11865).
- Python reverse lookups handle unsaved edits after indexing without
  panicking. Rust module queries use the edited module layout and report
  uncertainty when a new module's placement is unproven (#11737, #11694,
  #11719, #11779).
- Taint queries keep source and sink identities stable across processes
  for unchanged inputs (#11697). Rust taint analysis keeps a discarded
  success payload from a `?` expression out of unrelated return values (#11944).
- Cached data-flow results are invalidated when a semantic pack they
  depend on is activated or deactivated (#11958).
- Rust resolution snapshots give ambiguous candidates a stable order
  across processes. Affected tool diagnostics identify declarations by
  name, identity and relative path (#11624).
- Java call analysis distinguishes concrete calls from interface and
  abstract dispatch. Concrete override expansion stays opt-in, while
  incomplete interface searches retain known implementors (#11148).
- Batched navigation keeps incomplete lookups scoped to the affected
  rows. Cached usage searches preserve coverage and cancellation, and
  respect the current request's limits (#11550, #11600).
- Taint findings highlight the sink operand and literal source while
  preserving finding IDs, SARIF fingerprints and baseline matches. Inline
  `bifrost: ignore` directives match either the operand or the enclosing
  call's line. Rust pointer findings retain related source ranges and report
  when evidence was omitted (#11388, #11489).
- Python unused-variable checks recognize reads on the next loop
  iteration. Go workspaces select the same analysis profile on initial
  indexing and refresh, and update declaration locations after edits. Go
  function-value analysis recognizes proven package-variable bindings in
  grouped declarations (#11429, #11543, #11625).
- C# project analysis evaluates compile items and conditional metadata per
  target framework. C# record structs are recognized as value types during
  constructor lookup (#11261, #11293).
- Rust crate-rooted lookups through a file excluded by the active build
  configuration report incomplete coverage. In path calls, a macro alias
  no longer hides a same-named module (#11616, #11601).
- Typestate findings keep stable IDs across cold and cached runs when
  several candidates share the same acquisition site (#11602).
- Rust test exclusions recognize custom Cargo test targets and their
  modules, including test targets outside conventional directories (#11613).
- Rust analysis models imported logging macros when their crate identity
  is proven, and resolves modeled return types on inferred generic
  receivers. Lookup without source text preserves bindings inside supported
  macro operands. Dead-code checks recognize unreachable short-circuit operands
  and limit uncertainty from opaque macros to bindings in scope
  (#11386, #11522, #11508, #11287, #11315).
- Rust lookup reports incomplete macro coverage when it cannot locate an
  unexpanded item macro. Policy reports identify which lexical binding limit
  was reached and give its configured and observed values (#12003, #11949).
- Rust analysis treats calls to candidate non-standard macros as opaque
  until the workspace proves their identity (#11242).
- Rust dead-code checks recognize closure captures read in struct literal
  values, such as `Foo { f: Some(x) }`, and closure parameters inside
  macros. They also no longer treat the variant in a pattern such as
  `Err(E::V)` as a new binding. Configured Rust models bind generic calls
  such as `text.parse::<usize>()`. Partial standard-library packs bind
  uniquely identified inherent methods such as `String::as_str`. Calls such
  as `String::from(s).as_str()` keep their receiver type when every
  candidate returns the same type (#11960, #11456, #11419, #11312, #12069,
  #11959).
- RQL `resolved-call :proof exact` treats a call bound exactly to a
  different declaration as a clean miss, so the run is not inconclusive
  (#11773).
- A Cargo manifest that is not a workspace member, such as a test fixture
  that names a missing build script, no longer makes every Rust crate's
  route answers incomplete. Each crate now considers only the manifests
  Cargo reads to build it (#12042).
- Ruby analysis types hash and array literals as `Hash` and `Array`
  receivers, so modeled calls such as `{...}.fetch(...)` and `a[0]` can bind
  (#12099).
- A dropped workspace analyzer no longer keeps its caches, and the
  semantic-pack catalog's database, alive through its project. On Windows
  this had left the workspace's temporary directory undeletable (#11109).
- Policy requests that reuse the default analyzer no longer rescan the Git
  index and dirty working tree for npm dependency discovery, and repeated
  requests reuse a complete dependency-pack activation instead of
  republishing the packs (#11890, #11902).
- Analyzing Java with annotated type bounds, such as
  `class C<E extends @Nullable Object>`, and the Scala 3 standard library
  source JAR no longer panics. Scala 3 extensions that differ only in their
  receiver keep distinct identities (#12120, #5997).
- Rust lowering no longer leaves values without a producer for opaque macro
  payloads, `self` receivers captured by closures, and callables nested in
  macros (#12076).
- A Rust `use` binds names only in its own module, not in nested inline
  `mod` items (#12163).
- A file-backed `mod x;` whose `cfg` the selected build decides is false no
  longer makes unqualified lookups at its crate root incomplete (#11834).
- Native Java analysis projects generic type arguments through supertypes
  read from dependency class files, so a dependency's `Concrete<String>`
  can convert to a parameter such as `Iterable<? extends CharSequence>`
  (#10194).
- Incremental policy runs no longer recompute the same caller expansion on
  every base and head evaluation (#11836).
- The Rust usage walk reads each crate owner's manifest once, which removes
  repeated naming-cache rebuilds on large repositories (#11799).
- JavaScript and TypeScript usage analysis proves the receiver of a factory
  call only when every reachable exit of the factory returns it. A path that
  reaches the end of the body now leaves the call site unproven, and a
  `finally` block that always exits replaces the returns it guards (#7239).
- The C# RQL `supertypes` step no longer drops a base class or interface that
  has no indexed declaration, such as `System.ICloneable` read from an
  assembly, while reporting a complete answer. The answer keeps every indexed
  ancestor and is incomplete with an `ancestor_external_unindexed` diagnostic
  that names the type and is located at the type declaration (or partial
  part) whose base list names it, so a match policy that depends on it is
  inconclusive rather than clean. Ambiguous and unreadable base clauses also
  make the answer incomplete. An explicit `object` base and an enum's
  underlying type are not ancestors and stay closed. C# member families that
  reach such a base name it as an unread ancestor (#7363).
- Cache garbage collection no longer fails with `FOREIGN KEY constraint
  failed` after a scoped session ends, which had let the cache grow without
  bound (#11197).
- Rust usages under an editor overlay no longer return a false Success when
  the overlay adds a module or include edge into an already held file, or a
  Failure that discards known usages when an importer adds a module edge.
  Both answers are Incomplete with the known hits (#12203, #12186).
- A syntax-invalid Cargo manifest no longer makes unrelated Rust files
  report incomplete usages (#11799).
- Rust imports guarded by `#[cfg]` keep their external identity when one
  alternative is definitely disabled, as in a `cfg(feature)` and
  `cfg(not(feature))` pair of `use` items. A cfg-disabled later
  `macro_rules!` no longer shadows the active definition (#11825, #12239).
- A Rust path-qualified unit-struct value, such as `types::Marker` defined in
  another file, no longer leaves flows that carry it open. A chained
  qualified projection such as `<Factory as Producer>::Output::get()`
  resolves against the intermediate associated type instead of giving a
  missing or wrong-owner answer (#12210, #12267).
- Rustdoc models never bind a declaration identity by spelling. A
  cross-document reference no longer attaches to a same-named declaration;
  some references that bound that way are now unknown (#12073).
- Go declaration extraction no longer panics on a type under parser
  recovery; the file is reported with a syntax gap (#12125).
- Java `super.m()`, `super.f` and `super::m` read the direct superclass, so
  an override calling `super.m()` no longer gets a proven edge to itself or
  candidates among unrelated methods (#9703).
- A Java creation of a source class is typed only when one of its
  constructors applies, so `new Box(1).foo()` no longer binds when no `Box`
  constructor accepts an `int` (#10089).
- Java `print(String)`, `println(String)` and Locale-first `printf` and
  `format` calls bind against JDK declarations, which recovers 96 OWASP
  BenchmarkJava XSS cases that were not analyzed (#12136).
- A Java call on a `var` local whose initializer has a JDK or dependency
  type binds to the external method, as a call on an explicitly typed
  local already did. For example, the typestate policy
  `objectinputstream-read-without-filter` ended inconclusive on
  `var in = new ObjectInputStream(...); in.readObject()` (#12509).
- A policy run with `--sources` over a C# repository no longer exits with
  "selected source version unavailable" when a committed `.cs` file is
  not selected. The run completes and writes its report (#12508).
- Native Rust type analysis infers supported binary-operator results using
  proven operator-trait and reference identities; unsupported or unresolved
  operator evidence remains incomplete (#12495).
- PHP taint analysis can prove that supported cross-file object allocations
  have no destructor effects, avoiding unnecessary inconclusive results
  while retaining gaps for unresolved lifetime behavior (#13251).
- Cache retention budgets account for allocator size rounding. On glibc
  Linux, idle Bifrost processes return freed heap memory to the operating
  system after foreground and background work finishes (#12891, #12827).
- Java native call analysis recognizes supported array arguments passed
  directly to varargs methods (#13067).
- Call/control analysis admits Rust field reads and raw-pointer
  dereferences, plus Java instance-field and array reads, when their memory
  and exceptional behavior is represented (#12955). Named-field Rust struct
  literals no longer cause an unsupported call/control refusal (#12841).
- PHP secret scanning recognizes single-line literal credentials in
  double-quoted strings and heredoc or nowdoc assignments (#12433).
- Ruby dependency analysis marks a declared gem as indexed only when that
  gem's declaration pack is active (#12459).
- Taint analysis retains selector gaps when failed evidence hides source or
  sink endpoints, keeping the result incomplete (#12590).
- Rust Poem taint analysis recognizes certified Query and Path tuple fields
  as sources and retains evidence from each source (#12300).
- Rust call binding proves standard `Deref` coercions for supported call
  arguments (#12431).
- Rust data-flow analysis checks each selected-payload return arm, allowing
  supported procedures with multiple returns to retain their payload proof
  (#12457).
- C# `uses()` queries report incomplete coverage when unsupported syntax
  prevents reference enumeration (#12461).
- Semantic-pack catalog upgrades preserve installed and custom packs for
  offline use and report failures when an older catalog cannot be imported
  (#12475).
- Symbol search accepts qualified names using each language's separators,
  including PHP namespaces and nested Java and C# types (#12443).
- MCP progress notifications finish before the corresponding response or
  terminal task result. Redundant file-watcher events no longer leave
  `query_code` waiting after a workspace refresh (#12775, #12452).
- Go standard-library packs can be selected from the `go.mod` version when
  a Go toolchain is unavailable, using compatible packs as approximate
  standard-library evidence (#12529).
- Rust inference determines the type of a standard `vec!` result when its
  elements agree on a primitive type (#12370).
- Java native call analysis follows generic return types through calls such
  as `Map<String, String>.get(...).trim()` (#12532).
- Rust indexing handles conditional expressions used as binary operands
  without panicking (#12780).
- Rust dependency discovery preserves configured targets when activating
  standard-library packs and handles absent Cargo configuration under
  symlinked workspace roots. Legal Cargo development-dependency cycles no
  longer make unrelated crate routes incomplete (#12364, #12692, #12762, #12463).
- Python analysis recognizes the implicit `typing.Generic` base of PEP 695
  classes and binds a modeled class and its matching same-named factory as
  one name (#12716, #12721). Class hierarchy queries use alias, mutation and
  metaclass evidence; `eval`, aliased `exec` and builtins-namespace writes
  preserve uncertainty about names that may be rebound (#12114, #12818).
- Call reachability evaluates sink predicates at reachable call sites, so
  unrelated sink matches no longer exhaust the query before reachable paths
  can be checked. Incomplete traversals retain their encountered diagnostics
  and remain incomplete (#12351).
- Java call analysis resolves explicit `super` receivers against the direct
  superclass and can bind generic constructors with explicit class type
  arguments. JDK call analysis also recognizes the String overloads of
  `PrintWriter.print` and `println` and the locale-taking overloads of
  `printf` and `format` (#12334, #12336, #12214).
- Go data-flow analysis distinguishes a value copied into an interface
  parameter from a pointer passed through that interface (#12192).
- Python hierarchy queries keep proven descendants when other possible
  descendants are unresolved and exclude the queried class from its own
  descendants (#12198, #12379).
- Usage search reads the indexed version of each source file. Rust usage
  search under an editor overlay retains known references when it cannot
  establish complete coverage (#12242, #12231).
- Rust go-to-definition navigates to the selected declaration when several
  macro definitions or conditionally compiled items share a name. An inactive
  macro definition no longer shadows an active one, and resolution stays
  ambiguous when no unique declaration remains (#12365, #12317, #12240).
- Rust resolution follows chained associated types through their intermediate
  declarations. Rust ownership analysis checks for destructors across the
  crate and verifies that unqualified `Copy`, `Clone` and `Drop` refer to
  the standard traits before relying on them. Inert-value proofs check a typed
  Drop inventory instead of assuming no drop glue when no `impl Drop` is
  nearby (#12279, #11940, #12359, #12249, #10879).
- Scala source-JAR analysis recognizes when an object's generic method shadows
  an inherited static forwarder, even if their type parameter names differ
  (#12387).
- Rust, Go and Java rename diagnostics now identify uncertain references by
  readable target name and workspace-relative location (#12361).
- Workspace graph queries retain partial results when source coverage is
  incomplete, and dead-code reports withhold findings that depend on proving
  a reference is absent (#12340).
- PHP value flow keeps `foreach` over an object open instead of modeling it
  as an array read, because iterators and `IteratorAggregate` run user code
  that can read and write any heap (#13434).

## [0.15.2] - 2026-11-06

### Breaking

- Rust library: `ExtensionWorkspace::open` takes a `&RetentionBudget` as its
  second argument, re-exported from `brokk_bifrost_runtime::extension`. The
  `CodeIntelligence` builders and `WorkspaceAnalyzer` build entry points also
  take a budget (#9737, #9994).
- Rust library: the built-in semantic-pack registry is removed, including
  `BIFROST_EMBEDDED_PACKS`, `EmbeddedPackRegistry`, `EmbeddedSemanticPack` and
  the `bifrost-semantic-pack export-embedded-registry` command. Without a
  configured bundle the engine registers no semantic packs (#4438).
- Rust library: the core configuration has a public `rustdoc_cfgs` field, so
  struct literals must set it.
- A configured rustdoc artifact built with a feature superset and no
  approximation record is refused instead of activating as complete.
- C# static constructors are their own declarations
  (`Type.<static-constructor>`), so ignores keyed to the merged `Type.Type`
  identity no longer match the static half (#9911).
- Retained policy units and diff baselines are recomputed once after upgrading,
  because policy keys now include lowering identity (#9017).

### Added

- RQL `identical-captures` filters structural matches by proven identity of
  captured nodes. Unresolved comparisons stay incomplete; token identity does
  not imply value equivalence (#10147).
- Composed taint policies support `without-flow` to suppress a finding when a
  second flow reaches the same sink. Unproven absence retains an inconclusive
  candidate (#9943).
- RQL reference and edge queries accept `:enclosing` declaration patterns.
  Missing or ambiguous owner evidence remains incomplete (#9955).
- Match and taint policies can declare `:coverage (proven-subset :reason ...)`
  when intentionally covering only part of a rule. Findings remain visible
  with non-exhaustive coverage; assertion policies reject this declaration
  (#10123).
- RQL configuration facts expose their parent `directory` for sibling-file
  joins. Configuration absence checks accept element bases and document or
  subtree scopes; partially ingested documents cannot prove absence (#10140,
  #10148).
- RQL modifier predicates accept additional C# modifiers, including `virtual`,
  `override` and `internal`, and correctly recognize TypeScript `override`
  (#10153).
- RQL supports `:count` over list roles, including declaration parameters and
  members, with minimum and maximum bounds. Incomplete role coverage or
  unknown child matches remain unknown when they can affect the count (#9747,
  #9765).
- RQL dependency evidence covers Maven, Gradle Kotlin DSL, sbt and JDK pins,
  plus RubyGems and Ruby runtime versions. Unresolved build configuration stays
  incomplete; Ruby code-to-lockfile ownership is not yet available (#9325, #9318).
- PHP semantic models bind class constructors, static calls and calls through
  typed parameters to modeled declarations while preserving workspace
  declaration precedence (#9329).
- Go policies now use cross-procedure taint composition, including modeled
  receiver outputs and callee member writes. Unproven model continuations and
  storage overlap retain inconclusive results (#9165).
- RQL `args` and `kwargs` expose decorator, annotation and attribute arguments
  in Rust, Python, JavaScript, TypeScript, Java, C#, Scala, Kotlin and PHP
  (#9449).
- RQL dependency evidence covers Composer and PHP runtime pins (`composer`,
  `php-toolchain`). JVM build topology reads Gradle Kotlin DSL and `build.sbt`,
  so Kotlin DSL-only Gradle workspaces no longer report
  `topology_derivation_incomplete`; Groovy builds remain gaps (#9328, #9325).
- Package-scoped Ruby gem models activate from exact rubygems.org
  `Gemfile.lock` specs without configuration. Git and path specs activate
  nothing, and multi-version locks report `ruby.lockfile.ambiguous_activation`
  (#9319).
- RQL `references-of`, `edges-of` and `edges-from` accept
  `:enclosing <pattern>`; undecidable owners are withheld with
  `enclosing_pattern_undecided` (#9795).
- The RQL step `identical-captures` keeps, drops or withholds
  (`identical_captures_open`) matches by the structural identity of two
  captures (#10058).
- RQL `configuration_fact` rows carry `directory`, and `configuration-absence`
  accepts any fact as its base with `:scope document|subtree` (#10050).
- Policies may declare `:coverage (proven-subset :reason "...")`, so their runs
  report a proven subset instead of `complete` (#10047).
- Composed taint policies may add a `without-flow` clause that suppresses a
  finding where a second flow reaches the same sink. An unproven absence stays
  inconclusive with `taint/without_flow_unknown` (#9864).
- C# records declaration modifiers and type kinds, so `:modifier` and
  `:type-kind` answer completely, and `(modifier ...)` accepts C# words such as
  `virtual`, `override`, `ref` and `params`. TypeScript `override` is recorded.
  RQL adds the C# XML documentation parameter rules (#4379).
- Rust `statement_reachability` rows carry `region_first`, and
  `assignment_relations` offers `dead_write` (#9863).
- Semantic-model schemas 26 to 28 add receiver lifecycle effects and coverage
  claims, the `Fenced` completeness state (read as `Partial` for now) and
  rustdoc approximation provenance. Ordinary packs stay at schema 22 (#9431,
  #10052, #10034).
- RQL configuration filters can match decoded values with `value_regex`.
  Structural patterns can capture matches across descendants with `each`
  and filter arguments by passing mode. C# queries can distinguish fields
  from properties and find initializers on target-typed `new()` (#10773,
  #10810, #10699, #10856).
- Semantic-model schema 30 lets pack authors describe Rust tuple-struct
  fields. Rust taint policies can recognize Poem `Query` and `Path`
  parameter bindings when the selected model proves the field. SQLx facade
  calls can use models for the re-exported `sqlx_core` function (#10177,
  #10693, #10258).
- Depth-bounded call-graph queries report whether traversal reached the
  limit, stopped short, or could not establish either outcome. RQL policies
  can keep proven findings and mark the search inconclusive (#10410).
- Ruby analysis now includes Gemfiles, Rakefiles, Guardfiles, Rack
  configuration, Rake tasks and gem specifications (#10666).
- Rust unused-variable policies can distinguish shadowed bindings and report
  a directly selected binding once across pattern alternatives (#10389).
- Ruby analysis generates API declarations from vendored Bundler gem archives
  and can activate version-specific models for four-part versions such as
  `7.0.8.1` (#10331).
- Kotlin property reads such as `url.host` can resolve to Java getter calls
  such as `getHost()`. External JVM member lookup accounts for access from
  the caller’s package when selecting a getter (#10359, #10417).
- Scala resolves companion `apply` and library methods from selected source
  JARs. Imported names can also lead to external JVM members and resolve
  overloaded calls when their argument conversions are proven. A parameter
  no longer shadows a package name used in its own type (#10260, #10296,
  #10430, #10445, #10454).
- Python type analysis recognizes the outer class of subscripted annotations
  and the members of union annotations. Proven classmethod receivers and
  method results carry fewer spurious type gaps (#10407, #10422, #10467).
- Policy findings can be accepted in source comments with
  `bifrost: ignore[policy.id]`. A directive on its own line covers the next
  line of code. A blanket directive requires a reason (#11104).
- RQL configuration queries read HOCON keys, dotted paths and scalar values.
  Includes and substitutions remain unresolved, and unsupported object or
  array concatenations make the document incomplete (#11029).
- RQL can match Rust associated calls by the qualifying type and its generic
  arguments through proven aliases. Semantic-model schema 32 supports
  structured alias targets that rustdoc packs can supply. Schema 31 adds
  reviewed Rust destruction effects for library types (#10980, #11050,
  #11081, #11101, #11130).
- Policy reports tie typestate results to individual acquisition sites,
  including proven local absences and undecided sites in an inconclusive run
  (#11125, #11241).

### Changed

- Python analysis treats exception-suppression paths through `with` as
  uncertain when suppression is unproven. Code reachable only through those
  paths remains open or partial, preventing stale cross-file assumptions
  from producing proven answers (#10044).
- Typestate reports complete results only after proving coverage of calls and
  control effects in reached procedures. Unclassified Rust, Go and Java
  constructs retain partial discovery in both analysis engines (#9858).
- Composed resource-lifecycle analysis requires a certain violation or a
  structured relation to the tracked resource before reporting a finding.
  Unsupported paths remain inconclusive without a candidate; admitted possible
  findings identify the unproven handoff or guard and its evidence location
  (#9754).
- Reference results replace `reference_kind` with `reference_facets`, containing
  `known` and `undecided` kinds, in RQL JSON, policy findings and Python client
  models. Kind filters retain uncertainty instead of dropping unclassified
  sites, and edge identities no longer depend on classification (#9771, #9653).
- Analyzer configuration uses `retention_budget_bytes` (default 1 GiB) in place
  of `memo_cache_budget_bytes` and `store_cache_budget_bytes`. The shared
  retention budget is not a hard process-memory cap: required model snapshots
  can exceed it (#9776).
- Python definitions, usages, usage graphs, dead code, call relations and rename
  now use the native resolution engine. Parameter rename is unavailable, and
  quoted forward-reference usages, exports with multiple writers and some
  annotation or class-attribute lookups remain incomplete (#9077).
- Composed taint reuses results for unchanged sink sites, including after
  unrelated Rust edits when their recorded inputs remain valid (#9215, #9252).
- Declaration-only `analyze_diff` parses changed files directly for Rust, Go,
  Java, Kotlin, Scala, JavaScript, TypeScript, PHP and Ruby, avoiding full
  analyzer builds while retaining the fallback for other languages (#9229).
- Rust analysis reuses prepared macro information across compatible lookups,
  reducing repeated work while invalidating reuse when inputs change (#9239).
- Startup reuses a verified stored open-pack install and installs only the
  release entries the workspace's languages can demand (#6397).
- Rust and Go resource-lifecycle typestate, Go value flow and conditional
  sanitizers run on the shared composition search. Composed typestate roots are
  stored and replayed, and witnesses start with the seed step (#8386, #9378,
  #9746, #10096).
- Typestate reports a clean result only after proving every call is accounted
  for; unproven Go, Rust and Java closures stay inconclusive (#9550).
- Partial procedure summaries apply their declared transfers but never prove
  absence (#9937).
- Rust analysis keeps calls incomplete when argument conversion could run
  user code. It can rule this out for supported generic method results,
  operator results and formatting operands of the verified `log` crate
  (#10848, #10954, #10957, #10955).
- Source admission now accepts long lines of parser-identified data across
  supported languages, so a long string literal alone need not exclude a
  source file (#10724).
- RQL queries identify what truncated their results. When a policy exhausts
  its semantic budget, it retains findings from completed outputs and
  reports which outputs stopped (#10805, #10688).
- Taint policies retry only the outputs that hit their own resident memory
  budget. Conditional sanitizers check calls within their owning procedure,
  avoiding repeated binding work on other procedures in the file (#10859,
  #10924, #10834).
- Semantic models rank candidates within the queried language family, so
  a pack for another language cannot hide a matching declaration. C#
  lookups respect per-type and per-member completeness recorded by .NET
  packs (#10721, #10809).
- Policies retain possible flows from an external overload family when its
  members share one owner and pack but its completeness is unproven. A
  qualified locator for a language with no source files no longer prevents
  an otherwise applicable policy from running (#10891, #10868).
- Java reuses the workspace class hierarchy across calls to external types
  in the same snapshot, avoiding repeated database reads when analyzing
  virtual calls (#10682).
- JVM dependency discovery verifies selected JDK modules and source archives
  by content. On filesystems without trusted file identity, each selection
  re-reads the archives (#10576, #10613).
- Python workspaces without a declared interpreter version assume CPython
  3.13.5 for standard-library models. Python type-flow queries now use
  native type and definition answers, including for constructor calls
  (#10519, #10653). Taint models also bind supported keyword calls that
  skip an optional positional argument, such as `urlopen(url, timeout=5)`
  (#10575).
- Policy diagnostics name failed semantic-pack activation in `query_code`
  and identify the gaps behind inconclusive typestate runs (#10520, #10522).
  Findings that use a close-match Rust dependency model retain that
  attribution (#10409).
- A warm `run_policy` can use its previous evaluation as the base across
  edits when no diff base is specified. Rust checks on a committed revision
  now report the files actually omitted from the source listing (#10656,
  #10680). Diff-based checks also distinguish uncommitted manifest and
  lockfile edits from the committed baseline (#10634, #10646).
- Incremental taint runs can reuse unaffected outputs when another output
  needs recomputation. An abandoned attempt no longer consumes the fallback
  run’s budget (#10481, #10584, #10657).
- JavaScript misspelled-identifier checks use a policy pack's typo table and
  skip intrinsic JSX tag names. A missing table yields incomplete coverage
  (#10402, #10414).
- Composed taint analysis can reuse findings and diagnostics from an unchanged
  content-incomplete result. Edits to a dependency that determined a cached
  call target invalidate its dependent results (#10283, #10475).
- The MCP server answers `initialize` while open packs are still being
  acquired, so a slow pack download no longer holds up the client
  handshake (#11048).

### Fixed

- Go typestate preserves resource identity through deferred captures of proven
  function and method pointer results, removing false leaks, and admits
  supported direct closes on external resources such as `os.File`. Unproven
  capture types, compound receivers and open dispatch remain incomplete
  (#10117, #10151, #10155).
- Rust generic call-result analysis handles mixed const and type parameters
  without assuming dense type-parameter positions, avoiding an analyzer panic
  and resolving supported explicit generic results (#9856).
- Ruby gem models activate from exact rubygems.org lockfile specifications in
  CLI, query and MCP runs. Conflicting locked versions remain ambiguous, and
  Git or path dependencies do not gain lockfile-based activation (#10010).
- Match policies accept reference-edge query results and retain their typed
  provenance instead of failing or marking supported edge evidence truncated
  (#10013, #10037).
- Rust statement reachability localizes control uncertainty and identifies
  first-unreachable regions. Reachability and dead-write analysis use proven
  literal-guard and wildcard-pattern successors; unsupported paths remain
  open (#9917, #10041, #10150).
- Reference facets distinguish C# plain, `in`, `ref` and `out` field arguments
  and Java plain versus compound assignment targets. Unsupported access
  positions remain undecided (#9944, #9922).
- Taint analysis clears earlier values on proven exact overwrites of a
  parameter's or receiver's field, fixing a C# recursive-flow false positive.
  Rebound or escaping bases and unresolved accessor effects retain weak
  updates (#9702).
- Go reference facets prove field reads in supported argument, return and
  assignment-value positions, and writes at assignment targets. Unsupported
  access positions remain undecided (#9847).
- C++ definition and signature analysis accepts proven parser-recovery shapes
  for namespace macros, braced default parameters and Clang Blocks formals,
  while keeping malformed parameter lists unproven (#9792).
- Go composed lifecycle analysis recognizes a directly closed resource returned
  by a resolved call, removing a false leak, and proves pointer results
  captured by `defer` (#9799, #9794, #10061, #10161, #10168).
- RQL checks provider capabilities inside `:not`, `all` and `any`, so unsupported
  nested kinds and roles make the answer incomplete rather than producing a
  misleading complete result (#9578).
- Python reverse usage queries keep a site with alternative target bindings
  unproven instead of treating a complete set of alternatives as one proven
  target. Native reverse edges for Java, Go, Rust and Python also remain
  unproven while their answer carries outstanding query obligations
  (#9586, #9825).
- Structural policies, direct RQL queries and file outlines preserve recorded
  analysis incompleteness, including unseen C# conditional branches, instead
  of reporting those answers as complete (#9437).
- Flow-candidate explanations on the ICFG engine follow declared-store
  crossings and associate each path with its own source; incomplete searches
  remain unknown rather than reporting a failed candidate (#9276).
- Rust typestate recognizes a proven by-value resource receiver handoff, so a
  modeled `close(self)` can close its resource; exceptional-only closes remain
  distinct from normal returns (#9475).
- Kotlin resolves selected-JDK constructors and overloaded instance calls and
  carries the proof into dispatch. Scala treats `new T(...)` and parameterless
  selections as call sites, and inapplicable overloads no longer block a call.
  Calls without sufficient evidence remain open (#9323, #9423, #9324, #9479).
- PHP taint and value flow follow array element reads, concatenation,
  null-coalescing and string interpolation. Unsupported dynamic expressions
  retain explicit gaps (#9330, #9331).
- Ruby resolves members across class and module reopenings within one file and
  types block parameters from callee yields. Runtime loads and cross-file
  rewrites retain incomplete coverage (#9321, #9322, #9334, #9336).
- RQL `:modifier` and `:type-kind` queries report incomplete coverage when the
  language adapter cannot establish the requested declaration attributes,
  instead of treating unsupported queries as complete empty results (#9565).
- Rust composed taint no longer treats uninvoked closures as proven execution
  paths; missing root or invocation evidence remains inconclusive (#9225).
- RQL `call-sites-to` retains incomplete coverage for partial caller inventories,
  including Rust calls through `dyn Trait` (#9234).
- JDK model acquisition reads large JDK 25 JMODs within bounded streaming limits
  and stops cancelled archive reads promptly. Incomplete extraction remains
  partial (#9233).
- Selected resolution and Go request paths keep a consistent semantic-model
  snapshot when models are published concurrently (#9237, #9238).
- Kotlin references through renamed object-member imports resolve to the
  original member (#9262).
- `exclude_roots` entries that exclude no file no longer make taint, flow or
  typestate policies `unsupported` (#8850).
- Match policies over `edges-of` and `edges-from` rows no longer fail with
  `internal_invariant` (#9971).
- A warm MCP server keeps dependency-discovery results after unrelated edits
  (#9840).
- The analyzer's own cache database is excluded from the workspace inventory
  (#10166).
- Definition navigation reads overlay source instead of disk (#8472).
- Rust incompleteness evidence names workspace paths instead of store blob IDs
  (#7040). Rust target discovery reports unplaced targets as incomplete instead
  of dropping them, and a malformed workspace no longer crashes discovery
  (#10042).
- Rust taint no longer fails on summaries written against a `pub use` alias
  (#9903), and generic call results are instantiated by formal ordinal (#9835).
- An exact overwrite through a parameter's field clears earlier taint, removing
  a C# false positive (#9651).
- JavaScript and TypeScript taint flows from a throwing call into `catch`
  (#7960).
- C# keeps the normal path after `yield return` (#9270), selects
  object-initializer writes for `field-write-value` (#8305), and selects
  `Request.Query[...]` sources (#8307).
- Java override matching compares erased parameter types (#9900).
- Java and C# reference facets decide field reads and writes from assignment
  operators and `ref`, `out` and `in` arguments (#9773).
- Attribute predicates inside `:and`, `:or` and `:not` inherit the enclosing
  kind (#9614).
- PHP builtin functions are complete callable families (#9337).
- Kotlin parses comments before annotated constructors.
- Go records channel direction in type identity (#7509).
- C#, C++ and PHP usage searches visit files in path order, making capped
  results reproducible (#10876). Java control-flow analysis excludes the
  unreachable branch when a comparison can be decided from constant
  `int` or `long` values (#10905).
- TypeScript library selection explains why a tsconfig or its parent could
  not be used, including cycles, unreadable files and read limits (#10779).
- Batched definition and declaration lookups report incomplete reads only
  on the affected lookup. An unrelated missing JAR no longer makes an
  unshadowed, explicitly imported `java.*` JDK type incomplete (#10932, #10894).
- Java model binding uses argument types to select the most specific
  supported overload. The JDK source reader can certify complete callable
  families, and Java usage searches find references to Scala classes
  (#10755, #10839, #10902, #10875).
- C# project analysis evaluates MSBuild property conditions in assignment
  order and recognizes the Razor SDK’s default compile files. Generated
  Razor sources can still be unknown. Search, definition and usage tools
  report when a conditional branch has not been analyzed (#10825, #10897,
  #10896, #10888).
- Taint analysis follows nested reads after a store through a reference and
  follows uncaught exceptions through intermediate calls. Typestate analysis
  retains possible leaks when a call cannot be resolved (#10737, #10790,
  #10826).
- Go analysis distinguishes values copied into interface parameters from
  arguments that retain their identity. A single refused source file no
  longer discards the whole workspace graph (#10685, #10823).
- Incremental Rust analysis invalidates affected cached answers when edits
  can change trait implementations, import aliases or macro references
  used by those answers (#10970).
- Rust analysis reads crate names and target layouts from the manifests
  selected for the snapshot. Rustdoc models retain methods whose owner is
  declared in another document of the same source set (#10804, #10730,
  #10830, #10945). Rust tail expressions now report gaps for individual unproven
  values, so supported expressions can produce complete results (#10457).
- Workspace updates recognize changed files supplied through an alias for
  the project root. The watcher ignores writes to the configured workspace
  pack catalog, and upgrading a populated pre-273 cache preserves the
  existing index (#10722, #10706, #10857).
- RQL configuration filters decode values according to the document format,
  including TOML scalars, JSON primitives and XML CDATA. An undecodable
  value now makes an absence check incomplete (#10668).
- PHP taint analysis follows values through array literals and binds omitted
  trailing arguments to supported defaults. Go taint analysis follows
  elements stored in slice and map literals and preserves origins through
  supported assignment conversions (#10549, #10677, #10573, #10577).
- Java resolves overloaded external constructors when argument types select a
  target. Scala and Kotlin definition lookup follows the receiver of a
  member selection even when a local has the same name (#10558, #10506).
- C# tracks member accesses through qualified types declared in the same
  file when the type can be resolved unambiguously (#10625).
- Rust treats a module path that matches a selected file only by letter case
  as unresolved, avoiding false reports of a missing module (#10631).
- Version-specific crates.io models activate only when Cargo lockfile evidence
  selects one version. Go keeps calls in build-constrained files unresolved when
  `go list` fails and file selection cannot be proven (#10608, #10675, #10622).
- Value-flow analysis preserves alternatives that reach the same target in
  one event. Composed taint analysis attaches modeled transformations to
  the call that produces their result (#10592, #10599). Partial-flow queries
  preserve truncation in stored results and distinguish an unproven return
  member from a budget limit (#10488, #10546).
- C# analysis returns a partial result when a struct copy exceeds the
  32-slot limit, preserving the rest of the semantic analysis (#10395).
- JVM analysis now limits declaration-specific warnings to queries that use
  the affected declaration. Artifact-wide warnings still apply to the whole
  query (#10388).
- On Windows, the Ruby and JavaScript analyzers can reuse unchanged gem and
  npm discovery results across edits when the paths are canonical (#10383).
- Shared value-flow analysis preserves members of copied aggregates across
  branch joins, allowing taint to flow through the returned value (#10196).
- Capped taint policy runs retain findings from completed sink sites when a
  later site exhausts the budget. Findings suppressed by `without-flow` no
  longer consume the finding allowance (#10439).
- Go analysis preserves supported result identities by position in typed
  multi-result variable declarations. A written standard-library type with
  no source or active model stays incomplete (#10287, #10452, #10474).
- Python inheritance diagnostics recognize classes imported from external
  modules, avoiding false definite failures for bases such as
  `unittest.TestCase` (#10442).
- Rust closure analysis preserves a tentative capture when a pattern name
  shadows an import, avoiding a missing capture while retaining uncertainty
  about the binding (#10471).
- Java try-with-resources resolves an implicit `close()` against its
  resource type. Java and Kotlin dispatch can find workspace overrides
  through external intermediate supertypes, keeping known candidates when
  part of the hierarchy is missing (#11054, #11245). Typestate analysis
  can use supported Java instance methods with return values as protocol
  summaries (#11044).
- C# taint analysis can follow proven cross-file members and indexers.
  Modeled calls can select an exact overload by argument type and bind
  visible extension methods written in receiver form. Taint analysis also
  follows supported property chains and typed locals whose types come from
  a model or indexed assembly (#11038, #11058, #11075, #11115).
- C# model lookup resolves nested external types through a visible
  `using` directive (#11059). C# projects evaluate framework symbols per
  target and preserve uncertainty for configuration-dependent symbols
  when the build configuration is unknown (#11121, #11223).
- Rust dependency lookup reads target-specific Cargo dependency tables and
  honors the library name of a path dependency. On unpinned workspaces,
  compatible toolchain-specific companion packs can use the same assumed
  Rust version as the standard library (#10974, #11164).
- Rust analysis can prove when `?` needs no user-defined error conversion
  through generic type aliases and directly awaited async functions. It
  also preserves values returned by labeled breaks and recognizes glob-
  imported constants and unit structs in patterns (#11051, #11209, #10704,
  #11039).
- Rust policy queries can identify a method callee as declared when its
  concrete receiver resolves uniquely. Policy evaluation also preserves a
  proven qualifying-type match when another query branch is inconclusive
  (#11214, #11146).
- RQL row filters preserve uncertainty when an enum field has an undecided
  value, avoiding a definite nonmatch on partial evidence (#11181).
- Cache eviction no longer deadlocks when releasing an entry triggers
  another eviction under the same retention budget. Reusing a cached
  semantic result now checks the transient memory its computation required
  (#11097, #11077).
- Workspace updates preserve the listed spelling of files on
  case-insensitive volumes and detect changes to ignored configuration
  files the analyzer reads explicitly. Failed input synchronization is
  reported as incomplete dependency evidence (#11191, #11239, #11028).
- Rust tools report incomplete crate routing when it affects a result,
  including when a local name shadows the `log` dependency (#10959, #11057,
  #11142).

## [0.15.1] - 2026-11-03

### Added

- Native flow and taint policies support cross-procedure composition, including
  declared taint entry points and store crossings retained in witnesses
  (#8903, #8907, #8995). Composition also follows values that a callee writes
  through a reference argument and struct members returned from calls, and
  flow-candidate explanations follow composed store crossings instead of
  declining store-ended candidates (#8931, #9028, #9107).
- Rust and Go `procedure-effects` follows calls even when return values are
  discarded, keeps lambda annotations separate from enclosing procedures, and
  retains incompleteness for unsupported invocation behavior (#8980).
- RQL `dependency-evidence` covers Go. `go.mod`, `go.work`, `go.sum` and
  `vendor/modules.txt` produce `go-module` rows, and `go` and `toolchain`
  directives produce `go-toolchain` rows. Version ranges compare complete
  locked module versions by semver and toolchain versions in Go's release
  order; a declared `go` minimum stays unknown instead of counting as
  affected (#9047).
- The new RQL step `build-configuration-of` reports the build configuration a
  file is analyzed under and the file's own build constraint. Go files report
  the selected `GOOS` and `GOARCH` and where each came from, whether the
  `//go:build` line and filename suffix include the file, and the platforms
  the constraint admits. Rust files report Cargo `build.target` and
  toolchain-file targets; their own `#[cfg]` gating stays unknown
  (#9048, #9049).
- Rust code rows relate to their owning Cargo package, so a policy can join a
  call site through `target-of` to the dependency evidence that package
  declares, including transitive lockfile dependencies. Rust toolchain files
  and `rust-version` produce `rust-toolchain` rows that version ranges compare
  when a release is pinned. A Cargo-only workspace is no longer incomplete for
  lacking a Maven build model (#9055, #9049).
- `dependency-evidence :ecosystem cargo` accepts `:features` to select
  dependencies by requested feature. Enabled default features, forwarding
  member features and feature implications that the manifest cannot settle
  make the answer incomplete instead of a non-match (#9051).
- Package-scoped semantic models activate from exact crates.io entries in
  `Cargo.lock` without Cargo metadata, and go-module models activate from a
  validated `vendor/modules.txt` without a Go toolchain. Git, path and
  alternate-registry sources activate nothing, and members that lock several
  versions of one package report `rust.lockfile.ambiguous_activation`
  (#9056, #9052).
- Semantic-model schema 22 lets a Rust struct, enum or union model declare
  `value_semantics.drop_glue: "inert"`, so owned locals and parameters of that
  type no longer make a procedure's analysis unknown. Packs must declare
  schema 22 to use the field; packs at earlier schemas load unchanged (#9057).

### Changed

- The engine no longer falls back to built-in semantic packs. When open-pack
  acquisition selects no release (offline, with `BIFROST_OPEN_PACKS_DISABLE=1`,
  or after a failed download), runs continue without semantic packs and the
  CLI warning says so. To run offline, download and verify a `packs/vX.Y.Z`
  release of `bifrost-packs`, then set `BIFROST_OPEN_SEMANTIC_PACK_BUNDLE` to
  the extracted bundle or install it with `bifrost install-semantic-packs`.
  Rust embedders that call `install_bifrost_semantic_model_packs()` get no
  packs without that variable, and `open_pack_engine_profile()` reports the
  digest of an empty model set (#4438).
- Go packages under a vendor tree are named by their import path, as the go
  command names them, instead of `<main module>/vendor/<path>`. Policies and
  queries that name a vendored package by the old path must use the import
  path. When vendored source and an active model define the same API, a
  qualified-call locator reports ambiguity instead of no match (#9052).
- RQL `value_flow` reached rows carry IDs that do not depend on the analysis
  engine or the checkout location, so IDs recorded with earlier versions change
  once. Rust endpoint-only value-flow queries run on the shared composition
  search (#8386, #9127).
- Incremental policy runs reuse unchanged files' results for policies rooted at
  an intersect of declaration or occurrence rows. Such cached results from
  earlier versions are recomputed once (#8389).
- `js/misspelled-identifier` reports a misspelled identifier part only when the
  identifier with the corrected part also occurs in the file, removing reports
  such as `fromLink` in a file that uses `form`. A slip whose correct spelling
  appears only inside other names is no longer reported (#9134).

### Fixed

- Semantic-pack activation prefers exact-artifact extraction over fully covered
  coordinate-matched extraction, preventing conflicting JDK declarations from
  leaving calls unbound while preserving curated model facts (#9480).
- Go analysis improves interface and method-signature comparisons, promoted
  receiver lookup, and calls through function values and fields. Unknown
  signatures and unproven built-in assumptions retain open coverage
  (#8852, #8888, #8891, #8901, #8916, #8973, #8990, #9000, #9011). A promoted
  method that is ambiguous at its shallowest depth is excluded from the method
  set, as the Go specification requires, instead of leaving interface
  satisfaction inconclusive (#9063).
- Go calls through model-declared interfaces, such as `Close` on a `net.Conn`
  or `Accept` on a `net.Listener`, bind to the model member and can act as
  taint sources instead of leaving the enclosing procedure's analysis
  unknown. Dispatch stays open unless the model's summary covers every
  override (#9053, #9101).
- Java/JVM resolution preserves uncertainty from imported package providers,
  requires a proven wildcard-import match before shadowing default imports,
  and improves parameterized JDK member and inner-class type-parameter lookup
  (#7728, #8849, #8915, #8979). Kotlin definitions no longer depend on the
  order in which a class's implicit `Any` superclass edge is published
  (#8741).
- C# analysis respects file-scoped namespaces and destination conversions for
  constructed values and string concatenation. Incomplete package inventories
  preserve resolved calls without falsely proving complete coverage
  (#8924, #8953).
- Rust method lookup preserves receiver types through `?`, `unwrap` and
  `expect`. Overwriting a field in a by-value struct copy now clears the
  earlier field taint while preserving separate storage (#8899, #9016).
- Rust `member-targets` resolves field accesses on types that an active
  semantic model declares, and `field-write-value` now selects Rust
  assignments, which it previously never matched (#9050).
- Rust branch-conditioned sanitizers apply when the condition is a direct
  call, as in `if check(path) { sink(path) }`. A guard that composition cannot
  witness is reported as an advisory diagnostic naming the sanitizer
  (#9013, #8870).
- Cold policy scans repeat less work: procedures in one query share call
  transfers and non-return analysis, `contradictory-condition` checks its
  per-procedure memo before redispatching receiver calls, and Go resolves a
  file's call targets in one operation with repeated context reads reused
  (#9015).
- MCP checks cancellation before analyzer admission, trims oversized compact
  outlines, and truncates text at UTF-8 character boundaries (#8825).
- Procedure-openness queries report cancellation as interruption instead of
  returning a complete result (#8932).
- Policy evaluation charges reused units against the cumulative budget and
  preserves per-seed union filtering. Diff-base reuse handles compatible
  budget changes and excludes never-run policies from reliability checks
  (#8876, #8945, #8970, #8999).
- A match finding that selects a whole declaration, such as a declaration
  result or a Python class-hierarchy fact, keeps its finding ID when the
  declaration's body or the code above it changes. The ID now follows the
  declaration's identity and, for hierarchy facts, the base the fact is about.
  This rotates the IDs of these findings once: ignores, suppressions and
  baselines recorded against the old IDs, including finding ignores stored in
  bifrost-service, stop matching and must be recorded again (#9084).
- Rejecting a duplicate resource path while building a CSMI logical pack keeps
  the resource already stored, so later reads pass digest verification
  (#8993).

## [0.15.0] - 2026-11-01

### Added

- RQL return profiles now cover non-Python procedures through shared semantic
  analysis, reporting constant returns and explicit uncertainty (#8551).
- C# RQL can query `typeof` operands, local and parameter reference bindings,
  and call program points; flow analysis also recognizes supported string
  equality guards (#8567, #8568, #8570).
- MCP `run_policy` supports per-policy deadlines and optional streaming of
  individual runs as they finish. A policy timeout leaves the rest running;
  streamed runs are best-effort, unreviewed results, and the final report
  remains authoritative (#8284, #8292).
- `bifrost --policy` takes `--policy-deadlines-ms <path>`, a JSON object from
  policy id to milliseconds, the CLI form of MCP `run_policy`'s
  `policy_deadlines_ms`. A listed policy that reaches its deadline ends
  `inconclusive` with reason `rule_deadline_exceeded` while the other policies
  keep running (#7557).
- C# RQL queries expose NuGet dependency evidence from project, central-version,
  lock and restore files, including version-range checks against complete
  locked or installed versions (#8358).
- C# RQL supports parameter selection and attribute-type identity queries.
  Plain parameters can serve as taint sources; attribute-filtered taint sources
  remain incomplete pending semantic binding support (#8359).
- Semantic-pack authoring supports rule-only and runtime-value-only models.
  New release bundles use index schema 4, while the engine continues to accept
  schema-3 bundles (#8336).
- The engine advertises the `configuration-absence`, `configuration-code`,
  `field-write-value` and `resolved-value` policy capabilities, so packs can
  require these RQL operators by name. `configuration-facts` covers every
  supported configuration format, including XML and `.properties` (#8117).

### Fixed

- Taint analysis preserves values across `await` in C#, JavaScript/TypeScript,
  Python and Rust, while retaining uncertainty for unsupported await behavior
  (#8556).
- Policies matching writes to source-declared fields no longer fail validation
  with an internal-invariant error (#8569).
- C# analysis selects preprocessor branches using owning project configurations;
  definition lookup and policy evaluation report incompleteness when undecided
  branches leave relevant text unparsed (#8444, #8684).
- C# flow analysis records `foreach` iteration assignments and handles array and
  string iteration without spurious enumerator gaps. Collection expressions
  retain element flow and uncertainty for user-defined construction (#8671, #8683).
- PHP import analysis follows Composer PSR-4 lookup order and handles include
  paths and shadowed `dirname` calls without inventing import edges (#8595).
- PHP usage analysis respects static-scope overrides, supported case-insensitive
  member lookup and rebound closures, reducing incorrect targets and member
  diagnostics (#8597).
- Java guarded and default-only switches retain their semantic analysis, and
  method references model receiver null checks without opening every relation
  in the procedure (#8589, #8682, #8650).
- Kotlin flow analysis treats captured mutable locals as shared closure cells,
  preventing false overwritten-unread findings (#8724).
- Query sessions warn when workspace semantic models exist but were not loaded
  by default; explicitly disabling those models remains quiet (#8552).
- Summary tools report cancellation and unavailable source as incomplete, and
  symbol search finds C# nested types written with `+` (#8706).
- Dead-code, maintainability and missing-tests reports point to the correct
  declaration lines instead of the following line (#8660).
- Hierarchy queries report unavailable descendant reads as incomplete instead
  of panicking or treating them as empty. RQL semantic-model hierarchy queries
  also retain incompleteness when a relation reaches an unmodeled type
  (#8150, #8327).
- RQL configuration queries report unread HOCON files as incomplete instead of
  treating them as absent configuration; HOCON ingestion remains unsupported
  (#8354).
- C# analysis respects file-local preprocessor assignments and literal
  conditions when selecting `#if` branches, avoiding analysis of code that
  those directives exclude (#8322).

## [0.14.4] - 2026-10-30

### Changed

- `bifrost policy`, `bifrost scan` and MCP `run_policy` treat a run whose
  completion is Bifrost's own `inconclusive` verdict as advisory. With no
  finding at or above `--fail-on`, such a batch now exits `0` instead of `2`;
  a gating finding from an inconclusive run exits `1` instead of `2`. Exit `2`
  now means no verdict: the evaluation terminated, an error-severity or
  truncated report diagnostic, or a run that failed, was unsupported, was an
  explicitly requested `not_run`, or was a `proven_subset` with nothing to
  gate. Inconclusive runs are still reported in human output, JSON and SARIF,
  where SARIF keeps `executionSuccessful: true` and a warning
  `BIFROST_POLICY_INCONCLUSIVE` notification. This matches how SlopCop reads
  the same report. `--on-inconclusive unreliable` restores the previous exit
  `2`; a policy's own `(on-unknown :verdict warn-unreliable)` or
  `(on-unknown :verdict fail-closed)` still outranks the flag. The policy-scan
  action gains a matching `on-inconclusive` input and lists inconclusive
  policies as warnings and in the job summary (#8111).
- Release binaries are built with symbol tables stripped, cutting the
  native wheels and the npm `darwin-universal` package by about 20 MB each.
  v0.14.3's `brokk-bifrost-searchtools` Linux aarch64 wheel and its npm
  packages exceeded the PyPI and npm upload limits and were not published;
  0.14.4 publishes all of them. Release qualification now fails any artifact
  over its registry's limit and warns above 90% of it (#8078, #8077).

- Native Python and JVM query answers report the environment assumptions
  behind a binding separately from certainty about its target (#8023).
- The npm package installs a per-CPU macOS package,
  `@brokkai/bifrost-darwin-arm64` or `@brokkai/bifrost-darwin-x64`, instead of
  `@brokkai/bifrost-darwin-universal`, which grew past npm's upload limit.
  Releases also publish per-CPU macOS archives beside the universal one.
- The `brokk-bifrost` PyPI wheel ships the `bifrost` executable
  xz-compressed, at about 55 MB instead of 98 MB. The first run unpacks and
  verifies it in a few seconds; the `bifrost` and `brokk-bifrost` commands are
  unchanged.

### Changed

- The `brokk-bifrost-searchtools` PyPI wheels ship the native extension module
  xz-compressed, at about 57 MB instead of up to 94 MB, to stay well under
  PyPI's upload limit. The first import unpacks and verifies it, which takes a
  few seconds; the unpacked copy sits beside the package, or in the user cache
  directory when the installation is read-only. Builds from the sdist and the
  `library_path` argument are unchanged (#8288).

### Fixed

- Bounded declaration lookups, symbol search and hierarchy queries honor
  unsaved editor buffers instead of returning declarations from saved files
  (#7831).
- Composed taint analysis requires one proven, complete path before
  claiming certainty; it no longer combines proof from one alternative with
  completeness from another. RQL witnesses also distinguish exceptional
  returns from normal returns (#7956).
- C# usage scans retain request caches across membership-scoped lookups,
  restoring warm-scan performance without changing usage results (#7825).
- C# type lookup respects the reference's enclosing namespace, avoiding
  incorrect bindings to types in sibling namespaces (#7582).
- Go binding navigation recognizes pointer-receiver methods through addressable
  fields and promoted fields. Flow analysis also honors modeled non-returning
  methods called using method-expression syntax (#7925, #7912).
- JavaScript and TypeScript incremental checks track module-resolution inputs
  more precisely, retaining reusable analysis across unrelated edits while
  invalidating previously missing imports when their targets appear (#7902).
- Self-assignment checks can prove that declaration-backed static or constant
  values differ from the assigned local in Java, C# and Go, reducing unnecessary
  incomplete results (#7824).
- Python policy runs backed by reviewed standard-library summaries stay
  conclusive when a test passes `sys.modules` to pytest's
  `monkeypatch.setitem`/`delitem` or `unittest.mock.patch.dict`. These calls
  are now read as edits of the module table, so storing `None` or an unrelated
  module no longer makes every summarized call inconclusive (#8107).
  The receiver of `with pytest.MonkeyPatch.context() as mp` counts as a
  `MonkeyPatch` too (#8114). `mock.patch.dict("sys.modules", ...)` and the
  `in_dict=` form are read the same way, so a string-named table update that
  may store the queried module now refuses the summary instead of passing
  unchecked (#8115).
- External-command handling avoids spurious pipe-closure failures after a
  process tree has exited, improving Go environment and JVM build-tool
  discovery under load (#7983).
- Go interface satisfaction no longer reports a decided mismatch while a
  shallower member search is still open (#7968). A selector qualified by a
  duplicate import alias stays ambiguous instead of binding an exact external
  callee (#7969), and relative imports such as `import "./store"` resolve in
  workspaces without `go.mod` (#7976).
- C# flow analysis attaches an unresolved operator's abort route after its
  operands are evaluated, removing a spurious exceptional path that skipped
  operand reads, writes and calls (#8019).
- Java qualified paths into nested types of external owners without sources
  no longer fail with a store closure error (#7868), and exact owner-declared
  external calls such as `File.getName()` no longer stay incomplete (#7779).
- Taint analysis drops carriers for dead procedure-local values, so long
  methods keep every finding's source origin instead of losing them when the
  witness budget ran out (#7755).
- A query no longer inherits read incompleteness from unrelated requests
  running in parallel, which made resource-lifecycle results vary between
  runs, and shared caches no longer keep a build that failed (#7876).
- A nested function's cleanup no longer makes its enclosing procedure's
  pending-cleanup analysis incomplete.
- Scala collection contracts apply to packs generated from the real
  `scala-library`, not only to complete packs (#3130).

- JavaScript and TypeScript method calls on instances of uniquely imported
  classes can now resolve to their declarations (#7240).
- Go navigation and usage searches resolve methods on type assertion results,
  including generic pointers and comma-ok assignments (#7391).
- C++ field navigation respects translation-unit preprocessor guards and retains
  uncertain header candidates without claiming a proven definition (#7153).
- Preserve Python module identities during import and declaration hydration when
  the analyzer uses its single-connection memory store.
- Python star imports resolve explicitly exported child modules and their members
  when the selected package has no binding of the same name (#6945).
- C# diagnostics resolve value-rooted member chains before namespace paths,
  reporting missing members on the actual receiver type (#7330).
- Java enum-switch queries examine enums declared in other workspace files
  and report incomplete results when exhaustiveness cannot be established
  (#7424).
- Scala call analysis uses the written target type of `asInstanceOf` casts
  when assessing overloads (#7577).
- Call relations and RQL no longer treat ambiguous overloads as proven call
  targets, avoiding false recursion findings while retaining possible callers
  (#8197).
- C# flow analysis records writes from compound assignments and increment or
  decrement operations even when the operator is unresolved, retaining the
  operator's uncertainty without losing the write (#8161).
- C# rethrow queries identify the individual throw statement and its owning
  catch, including parenthesized and verbatim catch-variable references.
  Static-array checks also handle zero-length multidimensional arrays and
  assignments in static constructors (#8195, #8178).
- JVM on-demand and default imports resolve uniquely indexed external types
  while respecting language-specific precedence and retaining uncertainty
  when a higher-priority provider is unavailable (#8128).
- RQL Boolean patterns evaluate targets without a normalized structural kind,
  and negation withholds rows when its child cannot be decided (#8146).
- Go conditional-wrapper result contracts no longer depend on traversal order
  when the same wrapper is reached at different nesting depths; the existing
  depth limit still applies (#8219).
- Typestate policies sharing an endpoint selector reuse its staged result
  instead of panicking during evaluation (#8236).
- Kotlin and Scala resolution returns structured uncertainty instead of
  panicking on recovered identifiers or missing function-type results;
  Kotlin function types with `dynamic` results remain explicitly unsupported
  (#8228).
- Native Go resolves modeled callable result types without falling back to
  legacy receiver inference (#8082).

- Kotlin bare value references now check implicit receiver properties before
  top-level and imported properties, while preserving local and parameter priority
  and falling through when a closed receiver inventory has no value member (#6234).

### Performance

- Bounded Git subprocesses spawn without forking the analyzer and wake on
  completion instead of polling, roughly halving `dead_code_smells` latency on
  small repositories (#7002).
- A clean full scan is recorded as a base evaluation even when the commit
  contains a file that source admission refuses, so later `check --diff-base`
  runs no longer re-evaluate the base.

## [0.14.3] - 2026-10-28

### Changed

- TypeScript, TSX and JSX files that contain a raw NUL byte inside a string,
  comment, template text or JSX text are now analyzed with their exact bytes,
  because the parser proves each NUL is payload. A NUL anywhere else, or in a
  plain `.js` file, still refuses the file as binary. String and template literals without
  substitutions, such as an inlined SVG path, are now excluded from the
  16000-byte line limit, as Python strings already were.
  `BIFROST_ADMIT_NUL_BYTES` is removed (#4479).
- Go rooted and whole-workspace usage graphs now use the native engine by
  default; `BIFROST_TRIAL_NATIVE_GO_GRAPH` is removed. Ambiguous Go and Rust
  graph sites are reported as withheld references instead of speculative
  edges. Large OTel whole graphs can still exceed the interactive time budget
  (#6643).
- Go dead-code analysis now uses the native engine, including interface and
  promoted-member usage checks. References outside the selected build keep a
  candidate inconclusive rather than classifying it as dead (#6567).
- Taint reports expose certainty for each source origin in CLI, SARIF and MCP
  output. A grouped finding can be definite when one origin has a proven,
  complete path; uncertainty in other origins and run completeness remain
  separately reported (#7480).
- Incremental policy checks reuse sliced units that report diagnostics about
  the code itself, such as an unsupported construct. Only a diagnostic that can
  depend on the state of the run, such as cancellation, an exhausted budget or
  a provider failure, still makes a policy evaluate whole. Policy units stored
  by earlier versions are not reused. RQL results report identical diagnostics
  once, and receiver-analysis diagnostics no longer state a row count (#7278).
- Ruby member calls into workspace classes and modules can now conclude. A
  call on a constant path, a `Const.new(...)` receiver, or a local that only
  holds one class's construction closes its dispatch gap. The class and its
  ancestry must be declared once, resolve fully, and define no
  `method_missing` or other dispatch hook. The caller's and declaring files
  must not rewrite methods at run time. Constant-path calls previously
  concluded without those checks; a class that rewrites the called method now
  keeps the run open. Calls on `self`, parameters and instance variables stay
  open (#3494).

### Added

- Taint policies support branch-conditioned sanitizers for direct Go guard
  conditions, with operand requirements and label-specific sanitization.
  Unsupported guards retain findings with an explicit decline reason; Java
  support remains separate (#7624).
- Go native type queries expose structured slice, map and array shapes instead
  of requiring consumers to interpret type spellings. Unsupported type shapes
  retain explicit uncertainty (#7626).
- Rule packs can ship taint catalogs and select registered catalogs by category,
  with matched catalog identities and provenance retained in policy results
  (#7223).
- Incremental policy reports include `widen_detail` and `base_widen_detail`,
  naming the query-plan construct that requires whole-workspace evaluation
  without changing the slicing decision (#7161).
- Rust rustdoc pack generation preserves associated-type projections in member
  signatures instead of replacing them with wildcards. Dispatcher support for
  those projections remains separate (#7257).
- Release tooling generates JDK 21 procedure-summary packs and taint source,
  sink and barrier catalogs from CodeQL's Java models-as-data
  (`codeql-jdk-summaries`, `codeql-jvm-catalogs`), with reports of the rows
  translated, collapsed and skipped (#7199, #7385).
- The CodeQL catalog generator also reads library JARs alongside the JDK, keeps
  `path-injection[read]` sinks as their own category, and reports the exact
  CodeQL rows each catalog translated, so recall comparisons can scope to them
  (#7529).
- Taint selectors that pick a library argument by index bind when the callee
  has no recorded parameter names, as in JDK class files compiled without
  `-parameters`. A name-based selector on such a formal reports an incomplete
  diagnostic that suggests `:formal-index` (#7195, #7473).
- Java parameter annotations resolve to qualified names through single-type
  imports and written qualified names, with or without the annotation's jar,
  and record the route and any declaring artifact. RQL
  `decorator-bindings :annotation-type` selects them by resolved type (#3734).

### Fixed

- Taint findings retain their source origins when the witness collection budget
  is exhausted, truncating evidence instead of silently losing findings. Any
  candidates still dropped because attribution cannot complete are counted in
  diagnostics and make discovery incomplete (#7685).
- Go function literals retain callable signatures, allowing native analysis to
  resolve member calls through locals initialized with closures (#7709).
- Java value-flow analysis handles compound assignments with correct unboxing
  and evaluation order, and unifies bare and qualified writes to source static
  fields. Java and C# navigation respects pattern-variable bindings instead
  of selecting same-named fields (#7565).
- C# structural policies preserve uncertainty for unresolved conditional
  compilation in block emptiness, catch handlers and useless-if checks, rather
  than reporting complete answers from an assumed branch (#7540).
- An external call's result takes the receiver's object identity only from a
  summary transfer classified as an identity conversion. Taint-only transfers
  such as `toString` or `substring` no longer alias the result to the receiver
  (#7202).
- Java member families no longer report `proven` for methods that override
  unread library or JDK supertypes, including the implicit `java.lang.Object`,
  `Enum` and `Record` roots. Completeness is reported separately for ancestors
  and descendants (#7179).
- Java JARs with more than 1,024 classes, such as `javax:javaee-api`, produce
  declarations instead of being refused as incompletely classified Kotlin
  (#7473).
- Policy runs no longer abort intermittently with a semantic-budget assertion
  (`work <= used`) when a cached semantic result is revived while the budget
  refunds expired artifacts (#7425).
- Configuration facts, and the configuration side of `correlate` results and
  policy findings, report the authored line and column range instead of
  `1:1..1:1`. Byte offsets were already exact. The fix was merged before the
  v0.14.2 release but was not in its release candidate (#7067, #7538).
- Go native usage graphs account for unsaved source edits that change imports
  or package membership, including new unsaved files. Unsaved module/workspace
  configuration edits and deletions still require a save (#7236).
- Go analysis retains generic interface embeddings and decoded import paths,
  corrects literal types and discarded call results, and respects initializer
  and closure scopes when checking names (#7317).
- Rust wrapper analysis proves standard-library identity instead of treating
  every `Box`, `Option` or `Result` spelling as a standard wrapper. Local
  aliases, generic parameters and disabled preludes no longer supply false
  standard-type evidence (#7020, #7201).
- Rust member-family queries retain trait and impl members under inert builtin
  attributes such as `must_use` and `inline`; conditional, unknown and malformed
  attribute wrappers keep their uncertainty (#7251).
- JavaScript and TypeScript imports refresh when an inherited tsconfig changes
  or a previously missing inherited config appears, without invalidating warm
  caches for unrelated JSON edits (#7145).
- JavaScript and TypeScript analysis preserves lexical receiver ownership,
  decoded imports and generic inheritance, and keeps conditional receiver
  writes and ambiguous imports uncertain. Deep binding-pattern and hierarchy
  walks no longer rely on recursive traversal (#7218).
- C# usage graphs include calls imported by file-level and global `using
  static`, while respecting enclosing-type precedence and excluding extension
  methods from bare-call imports (#7157).
- PHP analysis respects case-insensitive aliases and method names, retains
  ambiguous PHPDoc union arms, and corrects receiver reassignment and field
  ownership. Static include expressions preserve path separators and numeric
  base semantics (#7228).
- Ruby navigation and usage graphs respect lexical constants, class reopenings
  and local-scope boundaries, avoid nested factory-cache panics, and preserve
  uncertainty for dynamic sends and unsupported factory chains. Require-order
  and persisted lexical-context gaps remain separate (#7290).

## [0.14.2] - 2026-10-26

### Changed

- C and C++ count a declaration in another file as proven visible only when
  the reference's effective preprocessor context implies the declaration's
  guards. That context is the reference's own guards, the
  `compile_commands.json` defines and the translation unit's `__cplusplus`
  state. A declaration whose guards are only compatible stays an unproven
  candidate, so definitions and usages behind platform or feature guards can
  now report incomplete results until the configuration is stated (#6902).
- Rust workspace excludes name literal directories, as in Cargo. Persisted
  module placement uses the feature set that
  `cargo build --workspace --all-targets` selects. When the retained manifests
  cannot establish that set, absent features stay unknown rather than
  inactive (#6846).

### Added

- Go usage-graph responses report the platform, architecture, cgo setting and
  build tags used by graph exclusion. Environment-only platform overrides can
  still differ from discovery; that discrepancy remains tracked (#6978, #6977).
- RQL `callable_applicability` rows can report a `less_specific` verdict for an
  applicable overload that a more specific one beats (JLS 15.12.2.5), plus
  optional `phase`, `failing_argument` and `failing_conversion` fields that
  name the invocation phase and the first argument that keeps a candidate from
  applying. Native Java resolution produces them, so Java selections there
  resolve to a unique or ambiguous overload instead of `unknown_shape`; legacy
  Java output is unchanged. The Python `CodeQueryCallableApplicability` model
  decodes the new fields (#6491).

### Fixed

- Java exception-catch taint policies report definite findings and complete
  nonflow results again. Since v0.14.0, release builds could not prove that a
  thrown exception type reaches a `java.lang` root such as `Exception`, so no
  catch binding was refuted and the run stayed inconclusive. Simple names such
  as `Object`, `String` and `RuntimeException` now resolve to their `java.lang`
  identity through the implicit import in every build (#7006).
- Native Go navigation resolves a member of a receiver whose type is known
  from that type's own method set, so a same-name method on an unrelated type
  elsewhere in the workspace no longer withholds the reference. Method values
  on named types that are not structs, such as `m.Iter` on a named slice, now
  resolve as well (#6924, #6926).
- Rust analysis no longer panics on reference- or pointer-typed generic
  defaults, or on macro-replayed trait methods that use `Self` (#6953).
- Rust macro navigation recovers definitions inside certified macro input and
  usages of uniquely exported literal-argument calls. Ambiguous duplicate
  exports retain uncertainty instead of manufacturing proven references
  (#6909).
- Native Go usage graphs resolve a call on the result of a sibling-file method
  even when the declaring file is outside the caller set, in chunked and
  rooted requests alike (#6927).
- Go analysis handles named types over generic instantiations and keeps struct
  fields and interface members out of lexical name lookup, so they cannot hide
  package constants or types (#6916, #6956, #6984).
- Kotlin arithmetic operators type their results through numeric promotion,
  and an inferred local keeps its initializer's type across self-referential
  writes. Sink calls on `object` members after arithmetic or loop-carried
  writes now resolve, so taint policies prove those flows instead of reporting
  them inconclusive (#7007).
- C++ declaration inventories recover class-body K&R prototype macros, keep
  aliases inside classes fragmented by a namespace sentinel, own out-of-line
  members through a `using` declaration, resolve types qualified through a
  namespace alias, and link out-of-line class-template members to their
  in-class declarations (#6902).
- Java reverse usage scans attribute a `return` in a local or anonymous
  class's method to that innermost method, so its anonymous return type no
  longer becomes a wrong proven call target (#6910).
- Rust macro replay binds an attributed item to a `$i:item` fragment, and
  each `derive(...)` path, including one reached through `cfg_attr`, publishes
  a macro reference (#6912).
- Python test detection reads the parsed tree, so it finds `async def test_`
  functions and ignores test-like text in strings and comments (#6961).
  Regular-expression analysis handles verbose-mode comments, quantified and
  comment groups, repeated quantifiers and scoped flag groups, removing
  several false risk reports (#6999).
- C++ test-assertion smell reports reuse the analyzer's prepared syntax trees
  instead of reparsing every test file on each request. An unreadable test
  file now makes the report incomplete instead of silently empty (#7001).
- C definition lookup in a C translation unit no longer selects a declaration
  from a `#ifdef __cplusplus` arm, and an arm that a build-proven define rules
  out is no longer selected either (#1465).
- JS/TS test detection follows the syntax tree: `test.only`, `it.skip` and
  curried `it.each(table)(name, fn)` count as tests, and a RegExp
  `pattern.test(s)` call no longer does. Tap-style `t.test(...)` is no longer
  recognized, for the same reason. The assertion-smell report reads
  `expect(...)`, `node:assert` and chai assertions from the tree, so tests
  whose `expect` argument contains parentheses or spans lines are no longer
  reported as having no assertions (#7079).
- Python call bindings report the same receiver dispatch outcome in policy
  runs and `--query-file` runs whatever the cache holds, and a call inside a
  `finally` body that is lowered once per exit path no longer makes its
  procedure's dispatch reads unbounded (#6638).
- C/C++ resolution and usage graphs preserve recovered member calls, local
  alias shadowing and include-chain ownership. Declaration and source-fact
  handling respects grammar structure, and grammar 0.24.6 accepts anonymous
  enums with an underlying type (#6891, #6936).
- Kotlin integer analysis handles hexadecimal, binary and suffixed literals
  consistently while respecting signedness and width; Long literals no longer
  supply invalid Int comparisons or offsets (#6952).
- Python assertion-smell detection uses parsed syntax, avoiding string
  lookalikes, nested-helper assertions and duplicate decorated tests. Semantic
  diagnostics also bind exception aliases from the handler declaration
  (#6960).
- Python source listings and legacy definition lookup retain the first
  declaration of a reassigned module constant, matching class-attribute
  behavior, while module export precedence still follows the last writer
  (#6987).
- The policy-scan action's default pack source pins public rules 0.5.1 with
  packs 0.6.0 instead of the incompatible rules 0.1.1, and each release requires
  its engine to admit that pin. Public pack acquisition downloads release assets
  outside GitHub's API rate limit, the action authenticates the remaining API
  reads with the job token, including on pull requests, and failed acquisitions
  print the receipt's message with the failure class. `bifrost pack-admission`
  without `--request-path` checks the `PACK_SOURCE` request (#6617).
- Go navigation resolves promoted methods through embedded interfaces in
  locally replaced modules, keeps imports separate across build contexts, and
  finds methods declared in a different file from their receiver type.
  Unknown build participation still leaves results incomplete
  (#6726, #6831, #6835).
- Rust analysis respects lexical scope for macro replay and function-local
  imports around `include!`, recognizes structured test configuration, and
  refreshes Cargo dependency routes after package-version changes. Workspace
  excludes also recognize a leading `./` (#6853).
- Rust cfg evaluation treats disabled features as false when the Cargo feature
  inventory is complete, while detached inventories retain uncertainty.
  Cached unit summaries refresh when their crate topology changes (#6822).
- C++ class analysis recognizes rvalue-reference move parameters and non-const
  copy constructors and assignments instead of misclassifying them. Clone
  detection no longer discards ordinary calls just because a string argument
  contains a logging name (#6849, #6850).
- Definition, type and RQL call-binding diagnostics use stable declaration or
  source identities instead of runtime numeric aliases, keeping messages
  consistent across worker counts and fresh caches (#6783).
- Kotlin definition lookup recognizes simple and destructured `for`-loop
  bindings within loop bodies. Element-type inference and same-name parameter
  shadowing remain separately limited (#6655).
- Rust parsing accepts prefix inclusive ranges such as `..=end` instead of
  marking valid syntax incomplete (#6605).
- Native Go navigation resolves locally replaced sibling modules and keeps
  reverse callers in their owning build context. Usage graphs retain targeted
  declarations from skipped caller files without admitting their outgoing
  edges (#6621, #6689).
- Java reference casts preserve operand value flow for policy findings.
  Shared JVM lookup clears stale unsupported-traversal diagnostics after a
  completed-empty inherited-member search (#6694).
- Policy reports deduplicate diagnostics before applying retention limits,
  so repeated messages no longer consume the cap and hide distinct reasons
  for incomplete analysis (#6657).
- Maven project discovery decodes XML entity and character references and
  keeps unresolved dependency scopes unknown instead of treating them as
  compile scope (#6719).
- C# definition lookup and usage scans resolve the parameter type behind a
  call-argument `new() { ... }` where the callee declares it. A visible global
  type now outranks a `using` import, and a global type whose compilation
  membership is unproven leaves the answer incomplete instead of resolving the
  initializer member on the imported type. Overload refinement shares the
  resolution (#6472).
- Python calls on a module field that a semantic pack types, such as
  `os.environ.get(key)` with `os.environ` declared as `os._Environ`, resolve to
  the pack's declared member, so a policy can select them with a declared
  `resolved-call`. A workspace write to the field, or a module object that
  escapes, withholds the declared class. The shipped process-input policy is
  unchanged; its `get` source ships with the pack repository (#3488).
- Rust reverse queries such as usages and incoming calls no longer hang when
  the analyzer falls back to its single in-memory store connection, which
  happens when a temporary cache file cannot be created. A request waiting for
  that connection now stops when it is cancelled or reaches its deadline
  (#6018).
- Rust call-site callee provenance follows a local alias such as
  `let f = init;`, so `f(0)` reports the same origin as `init(0)`. A `mut`
  alias or source that the code might write, borrow mutably, call a method on
  or pass to a macro stays `unknown`, and callable fields are unchanged
  (#6235).
- `call_bindings` rows for a modeled external call, such as a Rust
  `std::io::stdout().lock().write(..)` bound to its standard-library model,
  report an exact selector (`selector_exact` true, `selector_proof` `derived`,
  no `call_binding_dispatch_partial` diagnostic) when dispatch is resolved,
  exhaustive, proven and complete on that one target. Model authors need not
  declare `covers_overrides`, and authored-summary selectors keep their tier.
  Policies that select calls with `call_proof: exact` can now match these
  rows (#5224).
- Go analysis no longer loses canonical package identities and usage graphs
  for the whole workspace when one source file is refused, such as a file with
  a line longer than 16,000 bytes. The refused file is recorded with its
  reason, packages that compile it and graphs that reach it report it as
  partial coverage, and every other package keeps its Go tool identities
  and edges (#6650).
- Java semantic lowering no longer drops the value of an expression result.
  Narrowing and unboxing casts, value-position `&&` and `||`, switch
  expressions and `yield`, `instanceof`, array creation and initializers, and
  string templates now carry a value flow from their operands, or an explicit
  gap, so a tainted value cannot vanish inside one of them while the run still
  reports complete evidence. A reference to an `instanceof` pattern variable
  and a string-template processor call stay open (#6523).

### Performance

- A full policy scan reuses the verified policy units of an earlier scan of
  the same tree, so a repeated `bifrost --policy` run no longer costs as much
  as a cold one. Match policies in one policy batch whose selectors are
  byte-identical run the selector once and share its result, in incremental,
  widened and `--no-incremental` scans (#7004).
- Rust semantic packs load indexed catalog rows on demand instead of decoding
  entire shards during activation. Shared cached composition and search data
  reduce repeat work, and search reads single-contributor groups directly from
  matching catalog rows instead of composing them. Mixed and generated groups
  still require composition; other languages retain their existing loading
  path (#6874, #6886).
- Analyzer-store caches share a configurable byte budget, defaulting to
  256 MiB, instead of independent entry limits. Oversized entries remain usable
  by the current request without being retained across requests (#6754).
- CLI and MCP incremental policy scans reuse eligible committed full-scan
  results as diff bases. File-local set-difference policies can reuse unchanged
  units instead of repeating whole-workspace evaluation; missing proof still
  widens the scan (#6645, #6649).
- Analyzer-store publication batches resolution writes and reduces repeated
  change-stamp reads. Go context queries reuse per-operation membership and
  definition evidence, reducing repeated database work (#6661, #6666, #6695,
  #6705).

## [0.14.1] - 2026-10-24

### Changed

- Semantic-pack installation accepts compatible bundles made by other engine
  versions. Generation from pinned artifacts writes the lowest schema the
  content needs; generated runtime productions remain engine-bound (#6270).
- Rust library users import JVM analysis from `brokk-bifrost-jvm-analysis`
  and store and resolution APIs from `brokk-bifrost-store`. The top-level
  `brokk-bifrost` facade retains its analyzer exports (#6253, #6282).
- Unpinned Rust projects can use the newest installed compatible standard-library
  pack, explicitly marked approximate with an advisory rather than exact
  toolchain evidence. Rust pack generation preserves authored activation
  selectors; pinned projects need regenerated packs to benefit (#6538).
- Policy pipeline and selector row budgets scale with workspace source volume,
  up to a fixed hard cap, and multi-language queries no longer reserve rows for
  language arms with no applicable files (#6424, #6430).
- The engine no longer advertises the eleven synonym policy capability names
  it accepted for earlier open rule releases: `control-flow`,
  `type-hierarchy`, `exception-hierarchy`, `binding-resolution`,
  `literal-value-matching`, `expression-kind-facts`, `member-resolution`,
  `local-value-flow`, `python-syntax-diagnostics`, `exact-value-identity` and
  `generic-type-facts`. Open rules 0.5.1 require the canonical names instead.
  With rules 0.5.0 or older, the 27 policies that require a synonym report
  that they did not run and name it; the rest of the release still runs
  (#4709).

### Added

- The CLI and MCP `list_function_sources` tool lists indexed functions and
  methods with their source text, declaration ranges and Git blob identities,
  with optional file and test filters (#6277).
- Rust usage graphs expose proven-edge status, withheld-reference evidence and
  implicit trait callers for test-selection consumers. Optional same-owner
  edges preserve receiver reachability without changing default ranking
  (#6246, #6255).
- Rust RQL queries expose call-site callee provenance and unsafe context, plus
  unsafe `Send`/`Sync` implementation parameters and marker bounds for policy
  authors. These are query capabilities, not newly bundled rules
  (#6237, #6239).
- `bifrost pack-admission --cache-dir DIR --request-path FILE` reports whether
  this engine admits a published release of a requested pack stream and its
  dependencies, using the same selection as open-pack acquisition, without
  downloading or installing anything. Release qualification now requires an
  admitted public packs release and an admitted public rules release (#4709).
- The engine advertises the `callable-metrics`, `literal-occurrences` and
  `pending-cleanup-flow` policy capabilities, so the open rules 0.5.1
  excessive-nesting, oversized-function span and complexity, repeated-literal
  and pending-cleanup-flow policies run instead of reporting that they did
  not. Every rules 0.5.1 policy is now admitted (#4709).

### Fixed

- Kotlin structural points-to queries resolve constructor-call arguments instead
  of reporting their canonical facts as unavailable.
- Kotlin extension-receiver lookup uses closed standard-library member
  inventories and selected external type bindings to resolve calls that
  previously stayed incomplete. Callable receiver properties retain precedence
  over imported constructors, and unknown receiver hierarchies remain open
  (#6225, #6287, #6337).
- C# attribute and receiver lookup respects the namespace and imports at each
  reference, so a later namespace cannot silently hide obsolete-method findings
  (#6207).
- C# dependency discovery reads framework targeting-pack references from .NET
  restore output instead of treating them as an empty external surface. Missing
  or ambiguous packs and unsupported metadata remain incomplete (#6208).
- JavaScript and TypeScript overwritten-property rules recognize computed
  string keys and report unknown computed keys as incomplete while retaining
  proven findings (#6205).
- C/C++ analysis supports macro-decorated declarations in grammar 0.24.4,
  preserving class and constructor ownership, template parameters, access and
  conditional-branch boundaries, scalar types and return-alias precedence
  (#6309, #6391).
- Rust cfg-gated imports no longer discard usable glob alternatives when the
  named import is inactive or undecided; undecided routes retain incomplete
  evidence (#6250).
- Rust macro analysis handles invocations inside item attributes without
  panicking and binds re-exported procedural macros without treating them as
  textual `macro_rules` expansions (#6256, #6340).
- Rust and Go usage-graph call edges use call-target completion rather than
  unrelated type-projection gaps (#6241).
- Native Go navigation stays available after source edits in a live MCP session
  and covers nested modules using each file's own module context. Failed or
  superseded discovery still reports incomplete or stale results
  (#6519, #6536, #6550).
- Go find-usages for a struct field includes the keys of keyed composite
  literals such as `T{Key: v}`, generic or not, so native dead-code analysis no
  longer reports those fields unused. A literal whose type does not resolve
  keeps the result incomplete (#6582).
- Go definition and type lookup handles interface-signature shadowing,
  anonymous interface owners and parenthesized pointer conversions (#6559).
- C# definition and usage lookup respects compilation membership, so types and
  partial declarations in unrelated projects cannot supply invisible members
  or change a reference's binding. Unsupported project configuration remains
  incomplete (#6342).
- Rust type-member enumeration includes resolved impl methods, associated
  constants and associated types declared in other files (#6457).
- Native dead-code analysis counts uses from constant and static initializers
  whose callers are not graph nodes, avoiding false unused reports (#6558).
- Rust parsing accepts turbofish type paths in casts, annotations, fields and
  nested type arguments instead of marking valid syntax incomplete (#6406).
- Rust scalar, initialization and assignment analysis checks whether a gap can
  affect the particular proof instead of rejecting an entire procedure.
  Self-assignment and swap checks use binding identities, unresolved proofs
  retain their source diagnostics, and compound and dereference writes are
  accounted for. Alias-ownership proofs also survive sibling items that carry
  built-in attributes such as `#[test]` (#6409, #6423, #6431, #6483, #6533,
  #6553, #6563).
- Rust standard-library pack generation skips rustdoc's per-type presentation
  copies of blanket implementations, which produced malformed rules and false
  implementation facts, and shards the generated pack by owning crate within
  the existing size limits (#6542).

### Performance

- Rust cold workspace builds reduce repeated crate-derivation work on large
  workspaces (#6378).
- C++ analysis reuses deterministic incomplete file reads while retaining their
  reasons and retrying transient failures (#6380).
- RQL intersections and differences stop early for complete-empty operands
  without discarding incomplete diagnostics (#6363).
- Semantic partial-flow analysis bounds frontier memory and traversal work for
  large generated procedures while preserving explicit budget-exhaustion
  outcomes (#6439).

## [0.14.0] - 2026-10-21

### Changed

- The Rust library registers each language through `LanguageSupport` trait
  objects and one linked language table. Language-specific methods on shared
  analyzer types are now extension traits, and static language knowledge
  lives in `brokk-bifrost-core`. Rust library users may need to import those
  traits; the CLI, MCP and LSP surfaces are unchanged.

- Open rule releases are admitted per policy instead of per release. A policy
  whose required engine capabilities are not available reports that it did not
  run and names the missing capabilities; the rest of the release still runs.
  The engine advertises the capabilities that its tests exercise through
  released policies, and every policy in the public `rules/v0.3.1` release is
  now admitted. The advertised names include result obligations for C#,
  JavaScript, TypeScript, PHP, Ruby, Python and libc, callable signatures for
  C++, statement, attribute, configuration, literal-value and expression-kind
  facts, Python import, syntax and call facts, and language-rule, Javadoc and
  generic-type facts. Admission is not a clean result: a policy whose analysis
  is incomplete still reports inconclusive (#5951, #5959, #5966, #5967, #6032).

- Java, C# and C++ language rules report a site they cannot decide, such as an
  unresolved type or an unclassified exception, as incomplete instead of
  returning a clean result. Java generic-type rules resolve names in Java's
  scope order and read the finality of workspace classes from their declaring
  file. C++ header-guard and SAL rules report files whose source is unavailable
  or does not parse (#6030).

- Native Go analysis is the default for definition, type, call-target, rename,
  selected inverse-reference and targeted-usage queries. Usage graphs and
  dead-code analysis keep the previous engine. A declaration's references to
  itself are no longer counted as external usages, and an owner behind an
  unavailable imported dependency is reported as incomplete instead of absent
  (#5989).

- Semantic analysis budgets bound the memory currently held instead of all work
  performed, so large Python workspaces are no longer refused before any root is
  solved. Performed work is still reported but never refuses. Explain profiles
  and policy work reports publish cumulative work, resident peaks and the
  largest per-root work under `work.semantic` (`cumulative`, `resident_peaks`,
  `root_work_peaks`, `resident_nested_entries_peak` and
  `resident_retained_bytes_peak`) and as `query.semantic_*` metrics (#5902,
  #5934, #5941, #5945, #5985, #5991).

- Incomplete effect-derivation diagnostics name the open callees with their
  source locations and dispatch or modeling reasons (#6009).

- Rust library code must import the moved tool modules from
  `brokk-bifrost-tools` and the Ruby, C#, PHP, JavaScript and TypeScript,
  C and C++, Python, Go and Rust analyzer modules from their new language
  crates.
  `brokk-bifrost-analysis` no longer declares or re-exports them. The
  `brokk-bifrost` crate keeps its top-level re-exports, such as the language
  analyzers and `summarize_inputs` (#5929, #5996, #6087, #6089, #6093, #6100,
  #6105, #6135, #6144).

- Native Kotlin analysis is the default for definition and type navigation.
  A name is reported absent only when every relevant provider has a complete
  inventory or a stronger binding discharges it; a missing classpath or a
  compiler-dependent route keeps a named obligation and a partial result.
  Intrinsic default-import inventories, same-module visibility and dispatch
  `this` arguments remove obligations the source already settles (#6039).

- Rust import resolution keeps every target the facts determine, ordered by
  rustc's precedence, instead of whichever row SQLite emitted first. Named
  imports and declarations shadow globs at every intermediate module, equal
  precedence glob conflicts report both endpoints, a private glob binding is
  no longer reachable from outside its module, and named and visibility
  chains are no longer cut off at 64 steps. Cycles, macro inputs and
  unindexed external crates stay incomplete with a named reason (#5898,
  #6074).

- MCP workspace-build progress notifications are sent at most once a second
  per request; completion, failure and cancellation are still sent at once
  (#6044).

- Building Bifrost from source requires Rust 1.99; the pinned toolchain is
  1.99.1 (#5940).

- The engine acquires published rules releases that carry a source snapshot
  beside their smoke evidence, accepts semantic-pack releases with pinned
  shard activations, and exposes `bifrost policy-source-identity` for pack
  producers.

### Added

- Ten new crates are published as `brokk-bifrost-analysis` is split up.
  `brokk-bifrost-semantic` holds the semantic vocabulary, algorithms and
  semantic-model contracts that do not need the analysis engine, below
  `brokk-bifrost-analysis` (#5948). `brokk-bifrost-tools` holds the
  product-surface modules above the engine, such as `summary`,
  `searchtools`, `code_quality`, `diff_analysis`, `blast_radius`,
  `relevance`, `file_tools` and `symbol_rename`, and supplies the linked
  language table (#5929). `brokk-bifrost-ruby-analysis` (#5996),
  `brokk-bifrost-csharp-analysis` (#6087), `brokk-bifrost-php-analysis`
  (#6089), `brokk-bifrost-js-ts-analysis` (#6093),
  `brokk-bifrost-cpp-analysis` (#6100), `brokk-bifrost-python-analysis`
  (#6105), `brokk-bifrost-go-analysis` (#6135) and
  `brokk-bifrost-rust-analysis` (#6144) hold each language's analyzer, usage-graph, definition and type
  code. `brokk-bifrost-analysis` re-exports the semantic items at their
  `analyzer::semantic` and `analyzer::semantic_model` paths, so those imports
  keep resolving; the other moves change import paths, as described under
  Changed.

- Effect-boundary policies can import the protected declarations from a
  `declaration-selection-document`, read through
  `(declaration-selection-file ...)` and `(procedure-effects-of ...)`, so a
  host runs the released `selected-boundary-no-network-io` policies under
  their own IDs. A missing, empty or malformed selection fails activation
  with a named `policy-validation-failed` diagnostic instead of passing
  vacuously, and the engine advertises the `declaration-selection-imports`
  capability (#5946).

- `BIFROST_ADMIT_NUL_BYTES=1` parses source files that contain NUL bytes,
  reading each NUL as a space, for harnesses that analyze real repositories.

### Fixed

- Semantic models accept Kotlin varargs that precede named-only parameters,
  so the current public packs install.
- Python class bases are proven through bounded local imports and module-level
  class-object aliases. Runtime class ancestry no longer treats replaced
  module bindings as the original class; ambiguous aliases and unsupported
  mutation effects remain incomplete. Refused Python sources no longer fail
  field-slot indexing.
- Go analysis treats a `go.mod` without a `module` directive as an excluded
  module boundary, follows the `go` command in not treating nested vendor
  directories as providers in module mode, reports an unavailable build
  selection instead of a complete graph, matches tool-reported paths on
  Windows, and lowers index and slice expressions. Native Go analysis resolves
  package-qualified calls and type conversions without losing their receiver
  facts (#5732).
- Java dotted constructor-reference receivers resolve as types. Kotlin
  companion members are admitted only through type qualifiers. Scala
  repeated-parameter-list signatures that cannot be represented are withheld
  instead of misreported, and parenthesized curried calls no longer produce a
  duplicate callee obligation.
- Native Kotlin analysis makes primary-constructor parameters visible in
  property initializers and `init` blocks, preserves source navigation for
  `when`-subject bindings, and gives overload filtering evidence from class
  literals, smart casts and conversion return types. JVM annotations such as
  `@JvmName` are recognized by their bound identity, so `@file:Suppress` no
  longer removes the file facade (#5889, #5925, #5930).
- Native Kotlin analysis no longer aborts indexing on a local class with
  primary-constructor parameters, and a bare constructor call on a
  pack-modeled JVM type such as `URL(address)` keeps its external type
  boundary, so Kotlin network-effect policies complete (#6091, #6116).
- Java lookup of a nested type through a compilation-unit type no longer
  waits on an unresolved on-demand import (#6043).
- Native Java find-usages projects Kotlin and Scala callers through their own
  language instead of failing with a false source-change error (#5905).
- Scala operator-named case classes keep their declaration and constructor, and
  method-local and initializer-local companions no longer acquire global JVM
  aliases (#6021).
- An unlowered call or unknown JVM facade in an unrelated file no longer makes
  a correct definition incomplete (#5890).
- Rust reverse usages name qualified expression macros such as `log::warn!`
  and `serde_json::json!`, so these macros no longer leave every type target
  incomplete. Empty `use` groups and `use *;` no longer panic during
  resolution, and tuple-destructuring `let` bindings establish the
  initialization of each component (#5887, #5936, #5983).
- Rust dead-code reports complete on repositories with textual macros
  invoked inside function bodies, and no longer publish one function with
  conflicting completion through its re-export (#6069, #6124).
- Rust usages keep an explicitly imported type alias complete beside an
  open macro inventory, and a glob import from an external crate root such
  as `std::sync::atomic::Ordering::*` reports an open external boundary
  instead of a cyclic expansion (#6142).
- Resolution reason messages render JSON evidence with sorted keys, so their
  text and order no longer depend on which `serde_json` features a build
  unifies (#6122).
- Python RQL equality selectors give complete results over ordering-only
  comparison chains such as `a < b < c` that cannot match the requested
  operator (#5995).
- C++ parser recovery keeps a `namespace` head, so out-of-line definitions
  share the owner of their header declarations, and receiver and
  explicit-global type lookup no longer pool unrelated same-named types. RQL
  `inside-decl` matches an out-of-line C++ member to its class (#5910, #5942,
  #6016).
- TypeScript, JSX and C/C++ class-set surfaces keep their exact source dialect,
  so a TypeScript class set no longer reports its owner as absent (#6027).
- PHP source-syntax warnings stay bound to their source entry.
- Taint analysis lets a proven-empty endpoint side outrank other selector
  gaps, and policy assertions recognize values established by loop targets.
- Semantic-pack lease expiry rounds up from the absolute deadline.

### Performance

- JVM import context is prepared once per file, and invariant JVM project
  proofs and package planning are reused within an operation. Complete
  retained C++ source facts are reused from the existing cache.
- Semantic analysis passes file references between query steps instead of
  holding whole artifacts, which roughly halves peak memory on a large Python
  policy run. Complete artifacts and prepared dispatch sessions each have a
  2 GiB cache cap (#5902).
- Rust import closure indexes its bindings by module, which cut that cold
  build phase from 528 s to 134 s on a large Rust workspace (#6044). Rust
  dead-code reports project only the callers whose crates can reach a
  candidate's crate, which more than halved a large report's run time; an
  unresolved reference in an unrelated crate no longer makes a candidate
  inconclusive (#6085).
- Rust usages read macro tokens only when a query needs them, decoding about
  84% fewer token rows on a large request (#5886).

## [0.13.1] - 2026-10-18

### Added

- Python flow and taint analysis includes executable module-level statements.
  Class-body execution and import execution remain unsupported.

- RQL unions can combine rows of different kinds when subsequent filters and projections
  use fields shared by those rows. Selected-property reads, static Cargo dependency
  queries, and explicit code/configuration relations add queryable evidence while
  keeping unsupported or ambiguous matches open.

- Flow and taint `why-not` queries explain named candidates. Public SARIF scans can
  acquire pinned external rule releases with their semantic dependencies.

- Rust analysis reads Cargo configuration for target settings and dependency routes. PHP
  import queries follow supported workspace-local `include` and `require` paths, and
  Python local-read analysis attributes failures only to matching exception handlers.

- Code-smell policies recognize more discarded-result cases, including native must-use
  results in C++ and Rust.

### Changed

- Independent policies can run with bounded parallelism.

- Inconclusive policy reports identify affected files when their missing findings
  can be attributed safely; other uncertainty remains scoped to the whole run.

- The engine no longer ships the Go data-race analyzer or its associated policy.

- Some latency scenarios were slower than the previous measured baseline; this trade-off
  was accepted for v0.13.1.

### Fixed

- Python analysis admits bounded generated string and bytes literal lines, such
  as protobuf descriptors, while retaining limits for executable structure.
- Scala navigation respects qualified `private[X]` and `protected[X]` access
  regions and distinguishes class visibility from primary-constructor visibility.
- JavaScript and TypeScript member assignments keep consistent structural owners,
  including bundled code and shadowed local bindings.
- Rust analysis no longer fails on computed receiver calls inside macros in
  conditional arms, while retaining incomplete-resolution diagnostics.
- Policy evaluation loads rule-pack category metadata only for scopes that select categories.
- Python packs generated from seed stubs include locally imported declarations
  and record their exact transitive inputs for reproducible generation.
- Cold Rust indexing avoids rescanning unrelated identifiers for resolution gaps.
- Rust re-exports through dependency facades retain their targets and update when
  forwarded public items change. Tuple constructors now respect field visibility,
  including attributed public fields.
- Cold Python indexing avoids repeated metadata scans in modules with many functions.
- JavaScript and TypeScript bundled wrappers keep distinct export declarations
  and navigate to their own returned members, while proved UMD exports retain
  their module identity.
- Go reference queries no longer lose analysis summaries when dependency discovery activates a new context.
- Java static imports resolve Kotlin file-facade functions and `@JvmStatic`
  methods, with explicit incomplete diagnostics for unsupported JVM aliases.
- Go analysis resolves receiver chains through anonymous test-table structs and
  local named types. Interface method families compare struct field types and
  tags structurally, including equivalent tag escapes and formatting.
- Python source-root naming and lookups honor unsaved packaging and package-marker
  changes while preserving retained analyzer snapshots after disk edits.
- Rust resolves ordinary modules, items and imports in the selected `cfg_if!`
  arm using Cargo cfg evidence, while retaining uncertainty for unresolved
  conditions and unsupported nested macros.
- Python calls retain saved default arguments when a dynamic attribute write
  cannot reach their function objects, including writes in settings helpers.
- Native local-variable typing preserves initializer and reassignment alternatives
  in Go, Rust, Java, Kotlin and Scala, including uncertainty from unsupported
  writes. Explicitly declared types retain their member-lookup precedence.

- Fresh Rust crate consumers can resolve the supported ZIP dependency; existing
  compression-backend behavior is preserved.

- Schema-2 pack acquisition permits verified integrity with pending behavior
  qualification, retaining compatibility receipts without claiming behavioral
  qualification.

- JavaScript/TypeScript object keys are decoded before indexing. Python loop locals
  remain visible to after-loop reads and captures.

- TypeScript preserves calls named `using` instead of parsing them as resource
  declarations. PHP clone-with expressions and direct JavaScript/TypeScript re-export
  dependencies are handled correctly.

- Secret-like-code reports redact Unicode samples safely and no longer treat public
  Firebase web configuration keys as leaked Google API keys.

- Cache upgrades serialize their probe and clean up staged copies left by interrupted
  upgrades.

- Java explicit superclass calls resolve to the nearest supported superclass
  implementation. Scala resolution follows supported inherited import members,
  scoped extensions, and companion and enum-case ownership.

- Python call binding expands literal argument packs, preserves explicit tuple
  arity when element values are unknown, and locates open hierarchy diagnostics
  at the affected source declaration.

- C and C++ analysis admits bounded generated numeric initializer tables at the
  default setting while retaining physical-line limits for the remaining source.

### Known limitations

- This release qualifies the core engine without bundled product rules. The
  engine's pack profile does not yet advertise the capabilities that current
  host-acquired `bifrost-packs` rule releases require, so strict acquisition
  reports no compatible release; release readiness does not qualify
  host-acquired rules for 0.13.1. See issue #4709.

## [0.13.0] - 2026-10-06

### Added

- Correctness policy coverage now extends overwritten-unread-value checks to Go,
  C#, and Kotlin, and extends unreachable-statement and non-repeating-loop checks
  across Go, Rust, Kotlin, C#, and PHP while preserving explicit incomplete
  boundaries.

- Rust correctness policies now detect supported self-assignment, failed-swap,
  and overwritten-unread cases. C# and Kotlin branch comparisons use lexical
  binding evidence, with unsupported operators and scopes remaining incomplete.

- Conditional absent-member queries now expose a conditional proof tier with
  its remaining uncertainty reasons, and a correctness policy can
  report these supported conditional cases without treating them as proven
  findings.

- Go navigation resolves method expressions and discovers incoming references
  through selected package routes. Java import and rename queries now preserve
  nested static-import and binding identity.

- C and C++ now have branch checks for identical branches, repeated
  conditions, and redundant Boolean returns, using lexical scope and binding
  evidence while leaving unsupported cases inconclusive.

- Python dependency summaries now bind to exact artifacts and callable
  applicability under a declared filesystem-resolver environment; unsupported
  launch behavior and incomplete applicability remain Unknown or Inconclusive.

- Java annotation queries now expose source-declaration provenance when
  structured type lookup is complete; ambiguous and unsupported paths remain
  explicit, and framework identity is not inferred.

### Changed

- The v0.13 engine ships without product rules. LSP, MCP, and other hosts
  acquire compatible rules from Bifrost-packs through a versioned, verified
  cache. Without active host rules, scans explicitly report that no rules
  were evaluated; parser assets and semantic-model tooling remain available.

- Warm structural queries with an explicit language and unrestricted scope now
  verify only files selected by the existing index. They retain the full matcher
  and result diagnostics while avoiding reads of unrelated files.

- Native semantic-model schema 8 uses explicit reader schema admission while
  preserving legacy engine-version ranges, toolchain and exact-artifact checks.
  Catalog upgrades retain existing models and reject mixed compatibility shapes.

- Open semantic-pack generation and publication move to
  [Bifrost-packs](https://github.com/BrokkAi/bifrost-packs), the home for open
  semantic models and policy rules. Plugins cache verified releases selected
  by supported schemas, RQL versions, and required semantic capabilities.
  Engine release qualification retains pack tooling while content releases
  advance independently.

- Policy evaluation now retains independently proven taint findings and
  per-policy evidence when selector discovery or a mixed policy batch is
  incomplete, instead of discarding reliable results with the unresolved work.

- Rust usage and reference queries now return already-proven partial results at
  request budgets and preserve computed-receiver and shared-member evidence
  across the bounded lookup paths.

### Fixed

- TypeScript declaration packs now preserve supported local default exports
  and report unresolved or unsupported defaults and export-import aliases as
  Partial; bounded diagnostics no longer drop a pack with a recoverable
  unsupported shape.

## [0.12.0] - 2026-09-30

### Added

- Java analyzer and policy surfaces now carry exact selected-JDK artifact evidence
  through external calls and result-use obligations. Same-version JDK homes remain
  distinct, reviewed obligations retain their result predicates, and unsupported
  dispatch or incomplete applicability stays typed rather than becoming a clean
  result.

- Java semantic analysis now qualifies lambda value captures, assertion control,
  and bounded loop repetition across native and transported policy paths, while
  deferred, unsupported, and unresolved cases remain explicit.

- Dependency behavior generation now has a Python CSMI distribution and
  correspondence foundation plus versioned semantic-pack cache inputs and
  reusable production epochs. Relevant artifact, resolver, model, and budget
  changes invalidate generated behavior, while failed preparation reasons remain
  visible to policy reports.

- New correctness policies detect identical branch bodies, stable repeated
  conditions, local self-assignment, likely failed swaps, proven fixed
  conditional outcomes, and redundant Boolean-return branches in supported
  Java, JavaScript, TypeScript, and Python cases. Findings use structured
  binding and control-flow evidence; unsupported conversions, dynamic lookup,
  and incomplete flow remain inconclusive. These policies offer no autofixes.

- Java correctness policies now report ordinary local values overwritten before
  any modeled read and reachable loop bodies that cannot reach their next
  iteration. A separate policy flags structurally empty Java catch bodies,
  retaining malformed syntax as incomplete. Branch comparison recognizes field/receiver identities
  and corresponding arm-local bindings; scalar checks support qualified
  short-circuit predicates and signed decimal integer bounds. Unresolved
  effects and unsupported forms retain incomplete results, and no automatic
  removal or rewrite is offered.

- Ruby locals and chained calls now retain the result type declared by an
  activated external constructor or factory model. The reviewed `Net::HTTP`
  model covers instance `request` calls at one and two arguments and ordinary
  client construction without opening a connection. Receiver mode, argument
  applicability, workspace shadowing, and uncertain writes remain proof guards.

- C# resolution now reads an external declaration surface with two halves: the
  decoded assembly index it always had, plus the declaration facts the
  activated semantic packs publish, the same split the JVM realm uses. When a
  member call on an external receiver finds no workspace declaration and that
  surface declares exactly one candidate owner type and the member on it, the
  boundary is published under the canonical `<owner>.<member>` identity instead
  of the receiver variable spelling, so a reviewed summary can bind the exact
  member. The candidate owners come from the resolver's own `using` tier walk,
  and a surface that names no candidate or several publishes nothing.
- The network-effect boundary policy family ships its reviewed C# row:
  `bifrost.effects.csharp.selected-boundary-no-network-io` with the reviewed
  `System.Net.Http.HttpClient.SendAsync` model at written arity one. The route
  is async, so an awaited chain reports the declared effect with its witness
  chain, while a send handed to a callback the analyzer cannot expand, and a
  call written at another arity, are each left open rather than certified
  clean. Like every specialization in the pack, it ships with an empty
  declaration selection and carries no obligation until a repository configures
  one.
- The network-effect boundary pack ships its Ruby row,
  `bifrost.effects.ruby.selected-boundary-no-network-io`. The built-in
  `bifrost.effects` pack is 1.4.0 and the specialization ships with an empty
  declaration selection, so an unconfigured Ruby repository carries no
  obligation. Its reviewed model,
  `semantic-packs/web-network/ruby/bifrost.web-network-ruby.json`, publishes
  the `Net::HTTP` class and declares `bifrost.network_io` on its `get`
  singleton method at written arity one, so `Net::HTTP.get(address)` binds the
  reviewed declaration identity rather than the member spelling. A workspace
  class also spelled `Net::HTTP` with its own `get` resolves inside the
  workspace instead and carries no effect, and an unresolved helper leaves the
  absence claim unmet rather than clean.
- Ruby writes a receiver route as a constant path, and the resolver now
  publishes the exact external call proof for it: `Net::HTTP.get(uri)` binds
  the member the activated model declares under that exact owner at the written
  arity, the reference records the canonical callee instead of the local
  spelling, and Ruby joins the batch fast path that retains that identity. A
  call on a receiver the source itself fixes -- a constant path -- discharges
  the adapter's blanket dynamic-dispatch gap, because the path names the
  receiver object rather than a class only known at run time; every other Ruby
  receiver keeps that gap. Constant paths lower as constant values rather than
  the payload-free temporary fallback, and the Ruby extraction epoch rotates so
  a warm analyzer cache re-extracts declarations once.
- The first Python security policy,
  `bifrost.security.python.process-input-to-os-system`, ships in the built-in
  `bifrost.security` pack, backed by three reviewed Python semantic packs:
  `os.environ` and `sys.argv` keyed reads as process-input sources, and the
  exact `os.system(command)` member with its complete procedure summary as the
  command sink. `bifrost scan` decides the DataFlowBench tool-native
  template-1 and template-5 pairs with zero configuration. A shadowed module
  name, a local `environ` or `argv` name, and an unrelated `system` method are
  excluded by the import binder and the exact member identity rather than by
  spelling; a dynamic key, a written container, and a replaced `os.system`
  each keep the run typed incomplete instead of reading as a clean negative.
- Runtime keyed-read values are no longer JavaScript and TypeScript only. The
  `keyed-read-value` RQL vocabulary accepts the reviewed `(runtime, root,
  container)` triples from one declarative registry, and a reviewed runtime
  record may state a contract its language's standard library guarantees
  rather than one tied to a pinned distribution.
- The network-effect boundary pack now ships its Rust specialization,
  `bifrost.effects.rust.selected-boundary-no-network-io`, with a reviewed model
  that declares `bifrost.network_io` on `std::net::TcpStream::connect` at its
  written arity one. The Rust path resolver binds that identity from the
  verbatim scoped path and from a `use std::net::TcpStream;` binder, so a
  selected declaration reaching it through workspace helpers reports one
  finding with the whole witness chain. A workspace type also spelled
  `TcpStream` with an associated function also spelled `connect` binds the
  workspace declaration instead, and an unresolved helper leaves the absence
  claim unmet rather than clean. The pack ships with an empty declaration
  selection, so an unconfigured Cargo repository carries no obligation.

- The network-effect boundary policy family gained its Go row,
  `bifrost.effects.go.selected-boundary-no-network-io`. The built-in
  `bifrost.effects` pack is 1.4.0 and the specialization ships with an empty
  declaration selection, so an unconfigured Go repository carries no
  obligation. Its reviewed model extends the packs Bifrost already ships:
  `bifrost.go.stdlib.net-http` (1.2.0) declares `bifrost.network_io` on
  `net/http.Get` at its written arity one, and
  `bifrost.go.stdlib.net-http-declarations` (1.2.0) publishes that exact
  package function so the Go import binder can bind the identity rather than
  the spelling. A workspace package function also named `Get`, called in the
  same source shape, is not the reviewed API and leaves the boundary clean.
- Go declarations now record callable modifier metadata. A package-level
  function binds no receiver, a method states one in its `receiver` field, an
  interface method is dispatched on the interface value, and visibility comes
  from Go's exported-identifier rule. A Go workspace callable therefore has a
  canonical procedure key, so a reviewed procedure summary can name it and an
  effect or taint walk that reaches it no longer reports an unkeyable callee.
  The Go extraction epoch rotates, so a warm analyzer cache re-extracts Go
  declarations once.
- C and C++ declarations now record callable modifier metadata. A class-body
  member binds the object it is selected on unless it writes the `static`
  storage class, its declared visibility is the access the body's specifier
  ladder is under, and a function at namespace or file scope binds nothing and
  has unknown declared visibility; linkage remains separate metadata. C reaches only that last case: it
  has no member functions, and the `static` a C function writes is internal
  linkage rather than a receiver fact. Supported C and C++ workspace callables
  therefore have canonical procedure keys, so reviewed procedure summaries can
  name them and effect or taint walks no longer reject them solely because
  modifier metadata was absent. The C and C++ extraction epoch rotates, so a warm analyzer cache
  re-extracts C and C++ declarations once. Out-of-line C++ member definitions
  recover static and access facts from exact include-visible class declarations,
  with overloads kept distinct and missing declarations left uncertain.

- A C call to a function that a system or library header declares at file
  scope, such as POSIX `connect` or libcurl `curl_easy_perform`, can now bind a
  reviewed procedure summary. The generated C/C++ header pack publishes each
  file-scope declaration under its declaring header instead of dropping it, and
  a bare call in a `.c` file binds the one such function that its
  compile-database include closure declares at the written arity. The key is
  the header's include path without its extension, the name, the written arity
  and no receiver, so a reviewed summary names it as `path: sys/socket.h`,
  `symbol: connect`. A second reached declaration of the name, a same-named
  macro, a workspace function of that name, an unprovable written arity, or a
  header that needed parse recovery leaves the call open rather than bound.
  Calls from C++ files stay open, and generated header packs are rebuilt once
  (#3535).

- The network-effect policy ships its reviewed Kotlin row, reading the shared
  Java/JVM JDK model one-way instead of a second JDK model. A Kotlin call site
  that reaches `java.net.URL.openConnection()` through a concrete receiver
  binds that exact endpoint; a same-name local function never borrows the JDK
  identity, and an unresolved helper keeps the run open instead of clean.
- The network-effect policy ships its reviewed Scala row, reading the same
  shared Java/JVM JDK model one-way instead of a second JDK model. A Scala
  call site whose receiver the analyzer typed as `java.net.URL` binds
  `java.net.URL.openConnection()` at its written arity through the JVM
  external declaration route; a workspace method that only shares the JDK
  name binds its own declaration, and an unresolved helper keeps the run open
  instead of clean.

### Changed

- Semantic-model catalog and policy evaluation surfaces now preserve generated
  cache generations, live incomplete-scan diagnostics, and exact dependency
  coverage instead of silently discarding rejected or superseded results.

- Ruby modeled receiver types now propagate through completed conditionals,
  instance variables, factory returns, and method parameters, while preserving
  workspace shadows, conflicting callers, unknown writes, and bounded
  incompleteness.
- Release qualification now requires complete benchmark evidence and exact
  verified artifact identity before open-core projection or publication.

### Fixed

- Scala forward navigation now reads a method reference against the expected
  function type the callable's declaration states, and the Scala usage scan
  derives that same expectation for a member method value wherever the
  reference stands: handed to a call, written into a function-typed `val`, or
  eta-expanded with `_`. A reference such as `byteStrFormat.map(this.apply)`
  was already a proven usage hit, but forward lookup measured the site as a
  call with no written argument list and accepted a parameterized callable
  only when a single overload existed, so an overloaded `apply` was refused.
  The two surfaces now agree. An ordinary call keeps its arity filter, a
  member the receiver does not declare stays unresolved and is not attributed
  to another member, and a site whose expected type lies outside the
  workspace reports the whole candidate family as ambiguous instead of
  claiming one overload (#3512).

- Java external-member calls now publish a structured call identity, not only
  the canonical `owner.member` name, so an activated model's declared effect,
  result contract or summary can bind such a call. A call receives that
  identity only when the class-file declaration surface proves the declaring
  owner, the member, the receiver shape, and exactly one applicable
  non-variadic signature at the written argument count: `values.size()` on a
  jar that declares `List.size()` now binds the modeled identity, while a
  wrong argument count, an ambiguous overload family, a variadic method, a
  workspace declaration of the same member, and an unknown receiver keep the
  canonical name without any identity. A chained receiver whose inner call
  has no applicable declaration stays unproved as well. The evidence is
  produced at query time, so no extraction epoch changes (#3522).

- C++ exact-name definition lookup now answers for nested terminal types whose
  canonical identity joins a class to its nested struct with `$`, such as
  `Top$Only` and `ns.Outer$Inner`. The identifier index always held these
  declarations and the owner and member lookups around them worked, but the
  exact-name request built its owner and terminal segments with the shared
  client-path splitter, which does not know the `$` nested-class join, so the
  store was asked for one `Top$Only` terminal that never matched the persisted
  `Type` + `Nested` pair. The C++ adapter now splits rendered names on the same
  `$` boundary extraction emits, and every rendered-name question in definition
  lookup routes through the language's own provider, so exact, normalized, and
  prefetch lookups all ask with the persisted owner and terminal boundary
  (#3520).

- C++ exact-name definition lookup now answers a nested type's source
  spelling, not only its canonical `$` identity. `struct Top { struct Only {
  int b; }; };` is stored as `Top$Only`, and `definitions("Top$Only")` already
  returned it, but `definitions("Top::Only")` returned nothing: the client
  path split both names into untyped segments, those re-rendered as
  `Top.Only`, and the exact-name comparison dropped `Top$Only`. A `::`-only
  query now also asks for the namespace, nested-type, and member identities
  extraction stores, so `Top::Only`, `Top::Mid::Only`, `Top::Only::b`,
  `ns::Outer::Inner`, and `ns::Outer::method` resolve to `Top$Only`,
  `Top$Mid$Only`, `Top$Only.b`, `ns.Outer$Inner`, and `ns.Outer.method`. When
  a namespace and a class share the spelling, both rows come back. The C++
  provider supplies these names through the definition-lookup hook, so
  `definitions`, the multi-language lookup's `fqn`, its batched prefetches,
  and `get_symbol_locations` give the same answer. Canonical `.` and `$`
  spellings are unchanged, and no extraction epoch changes (#3631).

- In a damaged C++ file, a namespace whose head parse recovery collapsed now
  stops owning declarations at its own closing brace. When recovery placed
  that brace inside a larger damaged construct, such as a preprocessor
  `#else` branch that runs on to the end of the file, every namespace and
  function written after the close was published under the collapsed
  namespace, for example `type_tests::validate_tests` instead of
  `validate_tests`. Only a close that the file's brace pairing proves ends
  the namespace; when pairing cannot be proven, the recovered namespace keeps
  its best-effort scope as before. A parsed namespace whose own opening and
  closing braces survived also keeps its declarations when recovery reports
  an empty namespace path over them. The C and C++ extraction epoch rotates,
  so a warm analyzer cache re-extracts C and C++ declarations once (#3633).

- `usage_graph` no longer drops the outbound edges of a C++ function or member
  that is declared in a header and defined in a source file. Such a node's
  primary declaration is the header prototype, and a reference inside the
  definition's body was not joined to the node, so its edge was omitted with
  an `ambiguous_reference_target` reason. At `depth` above 1, a node reached
  this way also scans every file that declares it, so its definition's edges
  are found instead of silently missing from a complete result (#3671).

- A C# method that reads a property or an element can again be a complete
  callee on its exceptional return. The uncertainty that such an access can
  run accessor, indexer, or type-initializer code is now published as a call
  gap, not as an unlowered exceptional route that left every caller's
  exceptional return unproven. The C# semantic adapter version changes, so
  persisted C# procedure semantics are rebuilt once (#3679).

- Java taint analysis again follows a value stored in an exception object
  that is thrown and read back in its `catch` clause. Since the lowering
  started binding each call's thrown exception to the catch parameter, calls
  in the `try` block that cannot throw the caught type made the parameter's
  origin ambiguous, so the read through the parameter lost the thrown object
  and the flow was missed. A call's binding is now dropped when Java proves
  the call cannot deliver the caught type: the catch type is a checked
  exception class, and every resolved callee, including an implicit default
  constructor, declares no `throws` clause. Broad or unchecked catch types,
  callees with a `throws` clause, and unresolved calls keep the binding (#2192).

- RQL declaration rows now identify the declaration itself -- the code unit and
  the covered range -- rather than also keying on the optional structural leaf
  kind a projection proved. Intersecting a member projection with an
  enclosing-declaration selection therefore keeps the shared declaration in
  either branch order, distinct declarations stay distinct, and a declaration
  publishes one stable row key. The leaf kind is presentation evidence the
  executor merges into the surviving row, so an inexact projection cannot
  erase the leaf kind an exact projection proved (#3513).

- Taint runs through recursive call cycles are now decisive in C#,
  JavaScript, Python, and TypeScript when the only open coverage was the
  unlowered implicit exceptions of operators. A gap whose abrupt throw can
  only unwind out of its procedure -- no handler frame and no cleanup region
  on the route -- now carries the non-rejoining exceptional-exit discharge
  the value-flow plan already trusts, so the matched exceptional return and
  the exceptional-exit boundary no longer keep the run inconclusive (#3528).
  A throw route that can enter a catch, finally, or unresolved dynamic target
  keeps its discharge closed and the run stays honestly inconclusive with any
  retained finding.

  Those same four adapters now also lower an implicit abort as a real route
  from the operation to its enclosing handler, cleanup region, or exceptional
  exit, so the route rather than a discharge answers whether the abort can
  carry a store and whether a caller may keep a proven exceptional return. A
  handler-guarded operator whose catch arm carries the operator's operand
  reaches the sink as a complete result in JavaScript and TypeScript, while
  Python and C# keep their separate unresolved procedure-semantics family and
  an unresolved target or access effect keeps its typed uncertainty (#3528).

- Python resolves an absolute import written against a source root below the
  project root, instead of reporting it as an import that leaves the indexed
  workspace (#3506). A module name is path-derived and relative to a `sys.path`
  entry, so one file has one valid name per ancestor directory on that path
  while the index holds only one of them: a shared distribution under
  `dependency/` that `PYTHONPATH` adds is written as `core.lib.common` and
  indexed as `dependency.core.lib.common`, and a distribution directory holding
  a same-named package is written as `rtdetr_pose.config` and indexed as
  `rtdetr_pose.rtdetr_pose.config`. A specifier no indexed name spells is now
  matched against the end of every workspace module's project-root name, and it
  resolves when the workspace's own structure establishes the root that
  spelling implies. A packaging manifest (`tool.setuptools.packages.find.where`,
  `package_dir`) establishes the root it declares, and it is authoritative:
  `where = ["."]` declares the project root exactly as `where = ["source"]`
  declares `source/`, so a shorter spelling below a declared root names a
  different arrangement of the same directories and does not bind. The
  double-nested distribution directory is the one shape a declaration leaves
  open, because there the specifier writes the implied root's own name again
  before the module's path -- `rtdetr_pose.config` from `rtdetr_pose/` names the
  module in the same-named package that directory holds -- and the repeated
  name is still not that evidence. The import works only when the package the
  specifier starts from states the nested directory is on its search path, the
  way the pinned YOLOZU `rtdetr_pose/__init__.py` appends
  `os.path.join(os.path.dirname(__file__), "rtdetr_pose")` to `__path__`; that
  statement is read from the marker as structure, is required before the
  declaration admits the spelling, and has to be one the interpreter runs and
  keeps -- an append behind `if False:`, or one a later `__path__ = ...`
  replaces, is not that statement, and the membership guard it hangs under has
  to be module-level itself, so a guard another branch holds states nothing
  either -- and an empty marker above a directory whose name merely repeats
  leaves the candidate in the resolution gap.
  Without a declaration the evidence has to be the package chain itself: a
  complete `__init__.py` chain from the implied root down to that one module.
  A tail match alone is not a root: it proves the file *could* carry the name
  if its implied root were on the path, so a candidate that no
  declaration or package chain establishes keeps the module unresolved and
  appears in the diagnostic as the spelling the workspace indexes instead, as
  do two modules that share the written tail. Module identity is unchanged;
  only the lookup learned the other spellings. A specifier that names several
  modules, and one whose member the resolved module does not declare, report a
  resolution gap naming those indexed spellings rather than a boundary claim,
  because the module is inside the workspace either way. A single-component
  specifier is unaffected -- every top-level workspace module is already named
  from the project root -- so a stdlib `typing` import keeps its boundary claim.

- Rust `inside-decl` selectors can qualify an associated function by the exact
  workspace declaration owning its `impl`, including generic trait impls,
  imported aliases, and owners declared in another file. Lexical `inside`
  remains lexical, external owners do not bind workspace namesakes, and scan
  and posting execution return the same selection (#3490).

- Nested symbol lookup preserves same-named declarations from different files
  and returns complete ambiguity candidates instead of silently choosing one
  (#3504). File anchors, unique answers, and C++ declaration/definition families
  retain their existing selection behavior.

- Scala package-object references retain enclosing imports and companion `apply`
  calls. Unbound JVM names no longer navigate to unrelated semantic-model types
  with the same simple name; external model identities follow the JVM import
  and boundary resolver.

- Rust definition lookup now resolves imported enum variants through their
  lexical owner, including direct and grouped imports, aliases, and inline
  modules. External import diagnostics retain qualified identities such as
  `std.fmt` and `std.ops.Range`, so unrelated workspace declarations with the
  same name do not contradict the reported boundary.

- Scala navigation resolves imports through indexed enclosing owners and typed
  values while keeping inherited type aliases distinct from imported terms.
  Abstract val/var fields and package-object members retain their declarations,
  and Scala 2 calls named `export` preserve their enclosing class.

- A call-target batch now carries whatever its language resolver proved about
  the call, for every language. The batch route used to send only the
  languages on a hand-kept list -- JavaScript, TypeScript, PHP, Python and
  Ruby -- through the branch that retains a resolver's exact external call
  proof and its resolver-owned external callee identity, and flattened both to
  absent for every other language one layer above the resolver that produced
  them. Ruby's boundary proof was discarded that way until Ruby was added to
  the list, and Java, Rust, C#, Scala, Kotlin and C/C++ were still on the
  discarding route, so the next resolver proof in any of them would have been
  lost the same silent way. The list is gone: one general route answers every
  language that is not Go or C/C++, the C/C++ navigation route carries the
  same evidence instead of discarding it, and a resolver that proved nothing
  reports that itself rather than having it decided for it. A call-target
  batch for Java, Rust, C#, Scala or Kotlin also stops publishing its
  declarations' fact digests in place of its file reads, so an edited callee
  invalidates a caller's cached unit by the callee's file rather than by
  workspace scope. No language's resolved answers change; the route can no
  longer lose one.

- The shipped JDK, Kotlin and Scala standard-library packs are selectable
  again on hosts that do not run the one build each pack was extracted from.
  Each pack now declares the compatible range its extracted API surface
  serves - `>=21.0.0, <22.0.0` for `bifrost.jdk`, `>=2.2.0, <2.3.0` for
  `bifrost.kotlin-stdlib`, and `>=2.13.0, <2.14.0` for
  `bifrost.scala-library` - instead of pinning the exact build as the
  requirement. A Temurin 21+35 host, which reports `21.0.0`, was previously
  rejected with `workspace toolchain jdk 21.0.0 does not satisfy the pack
  requirement =21.0.8`. The exact build stays recorded as the pack version,
  its pinned artifact digests, and its upstream provenance revision; a
  version outside the range is still rejected with a reason naming the
  workspace version and the requirement; and `validate` now refuses a pinned
  spec whose version requirement has no upper bound. A selected pack's
  decision in a policy report's `packs.decisions` names the requirement that
  admitted the workspace.

- A Python absolute import now resolves its module in the source root that
  owns the importing file. A snapshot that vendors two distributions side by
  side spells the same module twice -- Feathr's
  `registry/purview-registry/registry/models.py` and
  `registry/sql-registry/registry/models.py` are both `registry.models` --
  and the analyzer previously had no unique identity for that name, so a
  by-name import of a class in it resolved to nothing and every value the
  class produced became an `unresolved_call` remainder. Module resolution now
  prefers the candidate whose own import root contains the importing file, and
  the nearest such root when more than one does. A module that no containing
  root owns keeps every candidate, so a cross-root import still resolves and a
  genuinely ambiguous one is still reported as ambiguous rather than decided
  by path order. A Python class member is also matched by its owner's own file
  rather than by the owner's qualified name alone, so two same-named classes no
  longer lend each other their members and report each other's fields as
  absent. The persisted Python type-flow adapter semantics move from v50 to
  v51 because stored class-set facts change.

- Printed definition selectors now round-trip from `get_summaries` to
  `get_symbol_sources` for declarations whose own name ends in `$`. A Scala
  `object Foo$` next to `object Foo` prints both spellings and each selector
  reaches its own declaration, because the display name is read from the
  structured name: only Bifrost's companion decoration comes off, never a `$`
  the source wrote. C# nested types that share one arity-free display name
  with their generic sibling now print distinct selectors instead of one
  ambiguous spelling, and a lookup prefers the candidate whose recorded name
  segments match the query exactly, so `run` and `run$` stay distinct. Query
  time only: no stored fact or extraction epoch changes (#3505).

- A summary target that names an existing workspace file is now read as that
  whole file before any `#` in it is taken as a selector anchor. A file whose
  name contains `#` is chosen by the repository, not by Bifrost, so
  `targets: ["src/Outer.Part#one.cs"]` lists that file instead of looking for
  a symbol inside `src/Outer.Part`, and `src/Outer.Part#one.cs#Demo.Outer.Inner`
  still resolves the symbol in it by the longest real-file anchor. Plain
  `path#symbol` selectors, raw identifiers such as `src/lib.rs#r#type`, and
  the whole-file reading of every ordinary path are unchanged (#3505).

## [0.11.5] - 2026-09-16

### Added

- Go concurrency analysis now models `testing.T.Run` subtests and
  `sync.Cond` synchronization, preserving joins, parallel-sibling behavior,
  cleanup ordering, and explicit unsupported boundaries through reviewed
  semantic packs.
- Go data-race analysis now resolves the `http.Handler` interface
  registration forms (`http.Handle`, `(*http.ServeMux).Handle`, `http.Serve`,
  and `http.ListenAndServe`) against the handler argument's exact dynamic
  type, so a registered workspace handler struct is a spawned `ServeHTTP`
  task with the argument bound as its receiver and an
  `http.HandlerFunc(f)` conversion spawns the resolved `f`. An
  interface-typed variable, an unresolved constructor, and a middleware
  wrapper whose result type stays open keep the reviewed
  `unsupported_synchronization:net/http.Handler` boundary. The
  `bifrost.go.stdlib.net-http` and `bifrost.go.stdlib.net-http-declarations`
  packs are 1.1.0, and the built-in `bifrost.code-smells` pack is 2.15.0 so
  the public Go data-race policy also seeds roots that call `Handle`,
  `Serve`, and `ListenAndServe`.
- The JavaScript and TypeScript value-flow engine now consumes the reviewed
  `child_process.execSync` procedure summaries for dispatch. A require-bound
  receiver whose exact external member is modeled by an activated, complete,
  override-covering summary closes its residual dynamic-dispatch arm and its
  dispatch coverage, so a runtime-values source reaches the exact
  `execSync(command)` sink on a conclusive `ProvenBySummary` run with definite
  findings. A visible member write or module-object escape refuses the
  closure, and an unmodeled external callee keeps the run inconclusive.

### Changed

- Zero-configuration JDK pack production is cheaper and reusable. A process
  that finds a production already recorded for the same installed JDK (its
  `release` digest plus every selected JMOD's relative path, length, and
  modification time) answers from the semantic-pack catalog without reading a
  single archive: on a JDK 25 box a warm zero-configuration scan fell from
  23.4 s to 17.1 s at `BIFROST_PARALLELISM=1` and from 23.4 s to 17.5 s at the
  default, and a fresh session on a warm zero-configuration Java workspace
  settles in about 18 s instead of about 25 s. The per-module JMOD read and
  class-table walk now run under the process's parallelism, which cut the
  producer itself from 13.4 s to 4.7 s at the default parallelism. A first
  production at `BIFROST_PARALLELISM=1` is unchanged, and the produced pack is
  byte-identical to the previous producer's.
- Policy CI and incremental type-flow evaluation now reuse prepared workspace
  and analyzer-cache state across policy units while retaining timing,
  cancellation, and incomplete-run evidence in CLI/SARIF reports.
- Semantic-pack acquisition records a bounded machine-local negative cache for
  verified-but-unusable generated productions, avoiding repeated downloads and
  extraction while preserving curated-pack installation and typed diagnostics.
- The analyzer's forward fact-resolution engine restores unbudgeted lexical and
  typed preload sessions with cancellation and explicit incompleteness.
- Python type-flow guard reconvergence now preserves classes proven by a
  narrowing arm across multi-arm joins, while retaining explicit unknown and
  unmodeled remainders.
- Class-set summaries now name a guard-seeded source by its content (program
  point, arm classification, class, and binding) instead of by its position in
  the plan's seeding order, and a persisted summary whose event the live plan
  does not seed is an attributed cache miss instead of an analyzer store error.
  The Python absent-member policy previously aborted on Dramatiq with
  `persisted class-set source event does not map uniquely to the live plan`.
- Go concurrency analysis now carries exact bound receivers for method-value
  callbacks into modeled task spawns, preserving race evidence for
  `http.HandleFunc`, `WaitGroup.Go`, and equivalent function-value paths.
- The JavaScript and TypeScript runtime-values packs now activate from reviewed
  workspace Node declarations, and runtime-effect hazards are ordered against
  the read they can actually precede.
- The Java security policy now completes environment-to-`Runtime.exec` flows
  through chained JDK static factories, while the network-effect policy ships
  its reviewed Java/JVM endpoint row.


### Fixed

- JavaScript and TypeScript runtime keyed reads prove the pristine-input claim
  across the whole workspace instead of only the reading module. Every other
  JavaScript or TypeScript module is inspected for a write to the Node runtime
  root, including the reflective `globalThis.process` and `global.process`
  routes, so a multi-module workspace whose siblings are readable, parseable,
  and write-free now publishes the exact reviewed `process.env`/`process.argv`
  endpoint. A sibling write keeps the read `mutation-incomplete`, and an
  unreadable, unparseable, or budget-uncovered sibling keeps it
  `coverage-limited`. A declaration export such as `export function f() {}` or
  `export const x = ...` no longer counts as an unknown effect on its own
  module, so a module-scope read beside one keeps its exact endpoint;
  re-exports and `export default <expression>` still do not.
- JavaScript and TypeScript runtime keyed reads through computed containers
  (`process['env']['KEY']`) publish the structural identity of the binding
  their access chain starts from, so one such read no longer makes every
  endpoint of its procedure incomplete.
- A JavaScript or TypeScript module that replaces a member of a bound external
  module object no longer publishes that member's exact external identity. A
  member write, a computed-key write, an `Object.assign`, a `delete`, or any
  other module-object escape refuses the mint through the same structural proof
  the summary closure already used, so call bindings, dispatch rows, and
  navigation stop asserting an exactness the module replaced. The reference
  resolves instead to the binding the write introduces where the workspace makes
  one visible, and otherwise to an open boundary that names the write site. A
  write to a sibling member, and a module whose specifier resolves inside the
  workspace, are unaffected.
- The resource-lifecycle policy now discharges a close that a workspace helper
  performs on the resource it is handed. A caller whose helper provably closes
  the passed resource on every normal and exceptional exit path is reported
  clean, including a helper reached through another helper inside the
  interprocedural bound. A helper that closes on only some paths, closes a
  different object, closes a resource no caller argument binds to, or depends
  on itself keeps the finding, and the finding's reason names the helper and
  the exit path that stayed open.
- MCP request admission and execution now share one resolved request budget,
  so fallback-ladder timeouts return typed diagnostics instead of panicking.
- Cross-language I4 claim checks now restrict identity contradictions to the
  claim's resolution ecosystem, avoiding false contradictions from unrelated
  language declarations.
- Release smoke tests now pass the resolved release tag when verifying the
  published DeepSeek Harness checksum.
- The release flow now ships an offline semantic-pack installer with verified
  Linux artifacts, and CI shares one exact release-binary bundle between
  policy and quick-performance consumers.
- Python type flow now resolves bare imported base classes through the import
  binder, preserving modeled hierarchy and absent-member evidence.
- The LSP documentation now covers Vim, Neovim, coc.nvim, and ALE setup from
  the same Bifrost stdio server contract.
- JavaScript and TypeScript receiver queries now preserve explicit competing
  or truncated import ambiguity under neutral semantic gates instead of
  rewriting that boundary as an unknown result.

## [0.11.4] - 2026-09-15

### Added

- Shipped reviewed Node runtime-values packs for JavaScript and TypeScript
  plus `child_process.execSync` procedure summaries, so exact
  `process.env` and `process.argv` values can flow into the exact
  `execSync(command)` sink through the production scan and policy route.
  Activation stays review-gated behind explicit enable controls with exact
  Node artifact evidence; shadowed, mutated, and dynamic reads remain
  excluded or typed incomplete.
- TypeScript transparent wrapper expressions (`as`, `satisfies`, `!`,
  angle-bracket assertions, and generic instantiations) now propagate
  their operand's value through dataflow instead of severing the chain.

- Persistence taint policies distinguish complete finite string-key sets
  through bounded Java local copies and reaching definitions. Unknown origins
  and exhausted analysis bounds retain whole-store joins.

- Runtime keyed-read queries support arbitrary static properties and inclusive
  index ranges while preserving unresolved-key and activation limitations.
- CSMI runtime-values 0.2 portable contracts retain separate target, review,
  binding, and observation evidence through native semantic packs. Consumer
  activation requires independent review acceptance; executable source joins
  and automatic Node target discovery remain unsupported.
- The built-in Java security pack now reports environment-derived command text
  reaching the exact `Runtime.exec(String)` operand, backed by generated JDK
  declaration identity and zero-configuration activation.
- Go data-race analysis now composes witnessed task and join effects for
  errgroup and WaitGroup patterns from source summaries.
- Go data-race analysis now models `sync.Once`: the callback runs at most once
  per object, and the completion of that single execution is published before
  the return of every `Do` on the same object. A write made before a `Do` in
  another goroutine, a goroutine that never calls `Do`, and a callback bound to
  a different object stay unordered, while a `Do` whose callback cannot be
  resolved remains an explicit open boundary.
- Go data-race analysis now models `errgroup.Group.TryGo` as a conditional
  spawn: the callable starts exactly when the call's boolean result reports
  that it did, so a parent access only the failed branch can reach is never
  concurrent with the callback, a `Wait` on the same group orders whatever the
  group started, and a result no structured guard consumes keeps an explicit
  `unsupported_synchronization` boundary instead of a guessed task. The
  reviewed `bifrost.go.concurrency` pack is 1.2.0, and the built-in
  `bifrost.code-smells` pack is 2.12.0 so the public Go data-race policy also
  seeds roots that call `TryGo`.
- Go data-race analysis now models the `time.AfterFunc` timer protocol: the
  spawn names its timer, a `Timer.Stop` that reports true proves the callback
  did not and will not run so the guarded arm is never compared against it,
  and a `Timer.Reset` on the same timer re-arms the callback. A stop on
  another timer, the false arm, a callback shared with a running timer, and
  an unresolved callable keep the ordinary answer, and the returned timer
  joins nothing. The public Go data-race policy already seeds `AfterFunc`
  roots, so it consumes the model with no policy change.
- Go data-race analysis now models `testing.T.Run` subtests: `Run` spawns its
  callback and joins it exactly when no execution of the callback calls
  `Parallel` on its own parameter, parallel siblings of one parent may run in
  parallel with each other and with nothing else of the parent body, and
  `Cleanup` callbacks stay ordered after the subtest tree. A conditional
  `Parallel` keeps an explicit `unsupported_synchronization` boundary instead
  of a guessed task. The reviewed `bifrost.go.concurrency` pack is 1.4.0
  (reconciling the timer and subtest models), the `bifrost.go.stdlib.testing`
  declarations are 1.1.0, and the built-in `bifrost.code-smells` pack is
  2.13.0 so the public Go data-race policy also seeds roots that call `Run`.
- Go data-race analysis now models `sync.Cond` through its associated locker.
  `Wait` unlocks, suspends, and reacquires that locker; `Signal` and `Broadcast`
  remain notifications rather than unconditional joins, so a missed signal or
  a different waiter does not invent ordering.
- Go data-race analysis now applies `Mutex.TryLock`, `RWMutex.TryLock`, and
  `RWMutex.TryRLock` protection only on paths where the returned boolean is
  proven true, retaining the correct reader or writer mode. The false branch
  holds no lock, and unresolved result flow remains an open boundary.
- Go data-race analysis now models `net/http` handler registration as an
  unbounded task source: a handler registered with `http.HandleFunc` or
  `(*http.ServeMux).HandleFunc` runs concurrently with every other handler
  and with the code after the registration, and no `net/http` API joins it,
  so two handlers writing a shared variable and a handler racing the
  registering function's later write are proven races. The new reviewed
  `bifrost.go.stdlib.net-http` pack binds the spawn through exact
  declarations in the new `bifrost.go.stdlib.net-http-declarations` pack;
  the `http.Handler` interface forms (`Handle`, `Serve`, `ListenAndServe`)
  keep a reviewed `unsupported_synchronization:net/http.Handler` boundary,
  and gRPC service-method registration is the named follow-up. The built-in
  `bifrost.code-smells` pack is 2.14.0 so the public Go data-race policy
  also seeds roots that call `HandleFunc`.
- Python conditional type refinements now survive semantic-pack and CSMI
  wire round trips, with exact binding and preserved provenance.
- Configuration facts are now exposed through canonical CodeQuery and RQL.
  JSON, XML, TOML, and Java `.properties` documents ingest through
  structured parsers with exact byte provenance; a `.properties` placeholder
  such as `${host}` is recorded as unresolved interpolation, never expanded.
- Scala semantic-model packs now record contextual declaration roles.
- Reusable procedure summaries now publish typed dimension coverage, making
  the dimensions each reusable artifact proves explicit.
- RQL relational policies now support set-equal and subset aggregates with
  per-operator cancellation.
- Flow, taint, typestate and type-flow rows now publish a coverage envelope
  beside their evidence: what the analysis that produced a row proved about the
  rows of the same partition it did not return, and which partition that is.
  Relational policy evaluation reads those values through the same coverage
  lattice that already governs the executed query's row set, so an anti-join,
  a zero count or any other absence verdict over an unfinished, abstained or
  truncated solve is reported as an unmet obligation instead of a clean pass.
  Each unmet obligation in the canonical report now carries the analysis
  partitions the blocked claim is about, in the new `obligations[].partitions`
  array (`{family, root}`, with `partitions_truncated` when the bounded list
  dropped a name). No existing report field changed spelling or meaning.
- Policies now support a treat-may-as-finding verdict on unknown evidence,
  reporting may-findings as findings when requested.
- C++ value flow proves `std::string` by-value dependence from the standard
  library's own declarations. Construction from character data, copy and move
  construction, copy and move assignment including explicit `std::move`,
  return by value, `assign`, `append` and `operator+=`, and the `c_str` and
  `data` read projections all carry a string's value. Copies keep a storage
  identity distinct from their source, a move takes the value away from the
  object it came from, an extension adds to what the receiver already held
  while an assignment replaces it, a read projection reads the string's own
  character storage, and references and pointers stay aliases. An operation
  the declarations do not prove stays an explicit decline rather than an
  assumed flow, so a same-named class of your own gets none of this.

### Changed

- Semantic-pack candidate selection and shard loading decode each stored
  manifest once per catalog and validate its record-id inventory once, instead
  of re-decoding and re-validating the same multi-megabyte manifest for every
  selector row and every loaded shard. Fresh policy processes that activate a
  released dependency pack spend materially less time before evaluation, with
  unchanged activation decisions and provenance.
- Cold-retention benchmark comparisons now judge the first request against a
  monotonic absolute ceiling as well as its warm median, and expose the reason
  structurally instead of inferring it from rendered detail text.
- Python type-flow queries reuse semantic artifacts prepared by field-slot
  surveys. Binding and correlation refinement share their copy, open-binding,
  and relevant-event inventories, allowing more fixed-budget analyses to
  complete without weakening correlated guard results.
- Local literal tuple index reads retain element classes through aliases.
  Proven tuple mutations evaluate their operands and then follow exceptional
  control flow, preserving handlers and cleanup without impossible stores.
- Conditional value-flow sources share one key index for trigger validation
  and binding, avoiding repeated full-locator searches.

- Heap escape proofs reuse exact caller syntax across nonpublishing calls,
  discarding preparation when the proof ends or is interrupted.

- Python call-target lookup reuses completed local binding facts within each
  exact-source query context.

- Python type flow propagates selected values through conditional expressions
  and nested short-circuit `and`/`or` expressions.

- Missing-member findings now require value evidence beyond class membership
  inferred only by guarding an unmodeled load or call.

- Python type flow closes indexed values for fully initialized local lists
  whose aliases never escape, preserving modeled overwrites and avoiding
  impossible guarded missing-member findings for those loads.

- Python type flow reuses completed class lookups within a query while
  preserving dependency reads and cancellation. Dynamic-write surveys avoid
  constructing type-flow plans when completed discovery contains no pending write
  or already has a failure that prevents the survey from using its result.
- Diff-tool requests now report their execution phases to the client while
  running, and analyzer cache build-lock waits are cancellable and
  self-naming.
- MCP clients can negotiate the stable 2026-07-28 protocol revision. Discovery
  advertises only the revisions covered by Bifrost's wire and conformance
  gates, and unadvertised prompt and resource-template methods fail explicitly.
- Analyzer cache collection stays out of the way of interactive work and
  paces itself per new store.
- Kotlin overload selection now resolves through the shared call_binding
  relation.

### Fixed

- MCP `run_policy` is bounded by default: a synchronous policy request carries
  a four-minute budget and its analyzer stops five seconds earlier, so a
  diff-scoped or full-pack run that cannot finish returns the canonical report
  with `deadline_exceeded` termination, the phase that spent the budget, and
  the policy ids still pending, instead of outliving the client's own tool
  deadline with no result. The diff-base phase is attributed as its own
  `diff_base` stage and a budget that expires there no longer degrades gating to
  a full run. MCP Tasks keep their ten-minute window.

- Semantic-pack acquisition now rejects incompatible generated productions
  from bundle index metadata before reading their assets, skips decoding stale
  productions that will not be installed, and avoids re-verifying the same
  cache-miss bytes after a publish race.
- A Python guard whose arm calls the builtin `exit` or `quit` now ends that
  arm. The generated stdlib pack projects the `__call__` contract of the
  `_sitebuiltins.Quitter` values those names bind, so the class the guard
  excluded no longer reaches the code after the `if` and no longer produces
  false absent-member findings.

- CLI SARIF reports include the policy exit code and its meaning, so GitHub
  code scanning can identify unreliable scans. Report notifications expose
  their specific diagnostic codes for troubleshooting and automation.

- `query_code` advertises schema versions as strings, avoiding Gemini tool-list
  rejection of numeric enums. Canonical CodeQuery JSON emits `"1"`; existing
  numeric version inputs remain readable.

- The DeepSeek Harness npm plugin is now promoted from the same immutable
  qualification bundle as the release binaries. Its launcher metadata is
  checked after publication against the macOS archive sidecar, preventing a
  stale `archiveSha256` pin from making every managed binary preparation fail.

- Java receiver lookup now infers `var` locals from uniquely resolved factory
  return declarations, preserving separate runtime-dispatch proof and incomplete
  analysis diagnostics.
- JavaScript files with embedded JSX preserve reserved-word attributes such as
  `class`, `for`, and `in`, along with the surrounding element and later
  declarations, through the Brokk-maintained JavaScript grammar.
- Closing a persisted workspace now completes the analyzer cache collection
  its build scheduled instead of cancelling one that had not started, so a
  short watched session advances the store's collection cadence and no
  maintenance write follows a close.
- Go value flow now tracks address-taken cell values again, restoring flows
  lost to the address-cell regression.
- Go data-race analysis now infers captured channel receive types from
  structured channel payloads and restricts channel escape checks to
  reachable invocation effects.
- Go analysis preserves exact nonreturning control for empty selects and
  collects reference result identities through invocation control.
- Python semantic analysis now follows synchronous comprehension loops and
  filters, preserves comprehension-local targets and enclosing walrus writes,
  and keeps unmodeled collection contents and mutable captures explicit.
- Go data-race analysis no longer invents joins through copied errgroup or
  WaitGroup values, recognizes channel payloads as binding-address escapes,
  retains send endpoints when transport identity is unknown, and lets census
  membership descend parser recovery.
- Python type flow now preserves tuple identity and exact native member
  closure.
- Windows filesystem watchers no longer rearm a closed handle during
  shutdown, preventing intermittent workspace cleanup hangs.
- Type flow: an instance guard's true arm now replaces the Unknown remainder
  instead of widening results.
- `search_symbols` declaration-name fallback is now bounded to the hit's own
  lines, removing the whole-file walk that timed out on large headers.
- C/C++: anonymous aggregate members are indexed and range-honest,
  unterminated macro invocations no longer publish as fields, constructor
  usages count only by-value members, and tagged qualifier segments resolve
  as themselves.
- C++ navigation resolves same-header declarations the index already
  contains, and include-boundary failures no longer disown names the file
  declares.
- C# attribute names resolve through the full type-name ladder, one segment
  at a time.
- Go 1.26 `new(expr)` now parses: the conversion or call it allocates is an
  ordinary reference again, and the statement following a `new(expr)`
  assignment is no longer swallowed by parser recovery. `new(Type)` and
  `make` are unchanged, and a `make` call with an expression argument stays
  an explicit parse error.
- Python usage seeding now covers classes and functions passed by reference
  and import-bound declarations, skips namespace imports, and no longer
  counts a star re-export as making a bare module read a usage.
- Scala: companion-apply locations resolve instead of refusing,
  qualified-path extraction rejects call and infix spines, recovery owners
  grow with the members they adopt, and type headers follow the 1-based line
  convention.

## [0.11.3] - 2026-09-11

### Fixed

- Release qualification now excludes its generated `dist/` artifacts from the
  facade crate and rejects any crate archive above crates.io's upload limit
  before a release is tagged.
- Kotlin parameter-default extraction now uses the registered language-support
  capability, preserving the framework boundary enforced by cross-language CI.
- MCP discovery metadata validation now distinguishes generated query-step
  entries from ordinary prose that happens to contain a step label.

## [0.11.2] - 2026-09-10

### Added

- Call bindings now expose structured conversion evidence for Rust, Java, and
  TypeScript. Exact argument binding remains separate from conversion proof,
  unknown conversions stay explicitly unknown, and only supported identity and
  reference adjustments participate in value flow. Rust call arguments carry
  their exact proven conversion and coercion facts.
- Rust value flow now models `Copy`, move, borrow, and coercion transfers, and
  Go value flow preserves slice backing identity through parameters, `append`,
  subslices, and callbacks.
- CSMI runtime-value packs can describe runtime globals and keyed-read
  observations. Code Query and the Python client expose activation-aware
  `keyed_read_value` results with proof, completeness, and typed limitations.
- CSMI collection-flow packs can carry typed collection behavior contracts.
  The bundled Scala producer applies the new 0.1 profile to generic
  `scala.collection.mutable.Map` identity, indexed reads and updates, and
  Map-entry-to-tuple projection. Callback execution and the remaining
  iteration and control-flow protocol stay explicitly incomplete.
- Python type flow now refines values through ordered writes, receiver fields,
  guards, reassignment, and reviewed small-workspace helper summaries. Unmodeled
  guards remain explicit remainders, and resolved dispatch closes a remainder
  only when receiver and target evidence are complete.
- JavaScript and TypeScript value flow lowers exact declaration-style
  `Object.entries` loops into allocation-rooted member loads and binder flow.
  Shadowed, escaped, dynamic, and unmatched forms stay explicitly incomplete.

### Changed

- RQLP row-local `filter`, `project`, `call`, `call-argument`, and binding
  expansion records are now typed RQL pipeline steps. RQL gains `filter` with
  the existing typed row-predicate semantics and `project` with column
  renaming; cross-binding joins, grouping, aggregation, and assertions remain
  in RQLP. The `bifrost.correctness.go-data-race` semantic hash rotates from
  `1a32c1957d1e55260e9506c216f0b0cbdd854b8264436d7d06005a08dcd2c800` to
  `eb5432400ec0b5edecfb9a1f6485f6a29bb5ce8fb67a878c92c27e127cb22ed5`, and
  `bifrost.correctness.go-nil-dereference` rotates from
  `1ba11d2cee5c025a03683f037e07509ab70752b058710bcba350d050a7ba78a0` to
  `e933fbff9821bbcc4883af11a2532440d2de04d75ab7784ff1b51d73e2184896`.
  The already-migrated Python absent-member and Go wrong-error policies, and
  the P0 reference-policy pins, retain their existing semantic hashes.
- RQL semantic rows now publish one `evidence` object with typed `proof`,
  `completeness`, and an optional `reason`; the composite quality label and
  separate proof/completeness reason fields are removed. Value-flow endpoints
  now publish one typed `status` plus an optional `reason` instead of
  `semantic_status`, `completion`, `solver_termination`, and the placeholder
  `must` field. Witness rows likewise use `evidence` instead of `quality`.
  Cached policy-unit products now retain the same evidence object as live CLI,
  MCP, and LSP rows, intentionally rotating the policy substrate epoch and its
  derived opaque unit and evaluation-row hashes. Declaration IDs, site IDs,
  finding IDs, canonical policy semantic hashes, and RQL authoring syntax are
  unchanged.

- RQLP endpoint selectors are now ordinary RQL pipelines. New `resolved-call`
  and `call-argument` steps preserve exact callable and actual-to-formal
  guarantees without the removed `row-selector` sublanguage. A
  `resolved-call` receiver constraint accepts either one exact owner or an
  `(assignable-to ROOT)` workspace family proven by the analyzer's typed
  hierarchy. The
  `bifrost.security.java.servlet-parameter-to-jdbc` semantic hash rotates from
  `3a3c7a9cb58701596dc1cb9d320ce4e00e679d324cd71e2c11c96657bc26bd76` to
  `760d433a7d90e481dbf4636dd82abcd2f22c5291934327133f156a8515fff7df`.
- RQL declaration-valued row fields now share the analyzer's
  `decl:v1:<hex>` identity, and full declaration, `procedure_effect`, and
  `callable_signature` rows publish a declaration `site_id` formed from that
  ID plus the exact byte span. Declaration-backed policy owners now serialize
  `id` without a derivation; canonical-AST and semantic-wire owners retain
  `derivation` and `semantic_key`. This intentionally rotates declaration,
  callable-signature, signature-parameter, decorator-owner, callable-selection,
  receiver-evidence, procedure-effect, policy finding, vulnerability, baseline,
  and suppression opaque IDs. No canonical policy semantic hashes change.

- RQL text is the single query authoring syntax. JSON-shaped `.rql` buffers
  and LSP or REPL query text are no longer accepted. Generated canonical JSON remains
  supported by MCP and saved `.json` query consumers; canonical query and
  policy hashes, row fields, and opaque identities are unchanged.

- Semantic budget failures now report the public lanes `source`, `rows`,
  `retained_bytes`, `steps`, and `files`. Dispatch rows, diagnostics, semantic-IR
  text, and semantic extension results no longer expose internal ledger dimension
  names. Consumers of `dispatch_outcome.exceeded_limit` must use the lane values.
  Canonical answers containing these failures intentionally change; built-in
  policy hashes and declaration and dispatch row identities are unchanged.
- Scoped policy sessions now persist analyzer facts through isolated session
  projections while sharing reusable content facts and honoring cache locks.
- Compatible assertion policies share whole-workspace subject scans within a
  batch while retaining independent work accounting, cancellation, and results.
- Scala usage queries share source-fact parses within a generation instead of
  retaining whole-workspace file facts for every query.
- Analyzer reconciliation and cache garbage collection are serialized so
  collection cannot observe a partially reconciled workspace.
- Type-flow solving derives binding and field refinements once per root solve
  and charges reuse per ledger, reducing repeated semantic-budget consumption
  during plan rebuilds and feedback iterations.
- `CodeUnit::fq_segments_debug` is available in every build profile as a
  diagnostic accessor; extraction and declaration identity are unchanged.

### Fixed

- JavaScript and TypeScript callable identity now includes omitted captures,
  Java implicit receivers bind correctly, and Python class-qualified calls bind
  the first actual argument to their explicit receiver.
- Python class-set and absent-member analysis now preserves uncertainty across
  annotation bounds, async returns, exact-class and truthiness guards, unions,
  typing markers, assignment forms, variadic parameters, and dynamic members.
- C++ lookup prunes empty delegates, reports missing compile-database sources,
  and avoids unsafe parent traversal while building namespace scope indexes.
- PHP collection-element inference no longer promotes incomplete prior writes.
- JavaScript and TypeScript property reads and definitions follow structured
  reaching stores and CFG evidence, including keyed property reads, instead of
  treating source order as execution order. Unproven reaching-store cases
  remain incomplete.
- RQL result-contract provenance scopes completeness to the event axis each
  operand uses, so an unrelated property-event gap no longer invalidates
  otherwise complete binding evidence.
- JavaScript and TypeScript import binding accepts unrecoverable parse roots as
  roots with no imports instead of panicking during workspace usage analysis.

## [0.11.1] - 2026-09-09

### Added

- C analysis now models function-like macro parameters and
  replacement-local declarations, with exact navigation and authoritative
  inverse references for macro formals.
- Python call binding now binds saved default arguments across selected
  call edges.
- Absent-member queries expose bounded, source-backed witnesses with explicit
  unavailable and truncated evidence. The code-smells pack adds a guarded
  Python absent-member rule, supported by reviewed standard-library assertion
  contracts that preserve uncertainty and reject overridden behavior.
- Type-flow `class_set` and `absent_member` queries now cover JavaScript,
  TypeScript, PHP, and Ruby through conservative adapters with tested
  soundness boundaries.
- C++ queries now emit typed declaration-definition peer rows instead of
  merged ranges.
- The LSP now publishes unused-import diagnostics, powered by a dedicated
  code-quality analyzer.
- Reference edges now classify a free function against a type-owned target
  as `external` when the function's module or package owner is provable
  (Rust, Go, PHP, Kotlin, Ruby, JS/TS), where they reported `unknown`; two
  declarations in one unnamed root scope stay `unknown`.
- The built-in `bifrost.security` pack now ships an exact
  Servlet-parameter-to-JDBC rule backed by behavioral models for the shipped
  Java endpoints.

### Changed

- Ruby value-flow snapshots now support assignments, deciding the largest
  Ruby DataFlowBench inconclusive cluster.
- Go analyzer worker startup now caps glibc arenas, bounding memory growth in
  many-threaded workspace builds.
- The Kotlin grammar is upgraded to 0.4.6.
- `score_diff` now classifies hot-symbol references from pre-render usage
  sites.
- Type-flow class-set summaries and their field-slot indexes are now
  persisted, validated, and replayed across runs, with persisted cuts
  selected before discovery and fail-closed behavior on unproven surfaces.
- JVM dependency discovery now certifies exact callable families from JMOD
  artifacts and activates scoped evidence from partial generated packs
  without promoting their completeness.
- On Linux hosts configured above 32 analysis threads, Bifrost now caps glibc
  allocator arenas before starting analyzer workers, substantially reducing
  allocator lock contention during large initial workspace builds. Smaller
  hosts and non-glibc targets are unchanged.

### Fixed

- A one-shot `--tool` call now reports a failure that arises on an analysis
  worker thread: the process exits with the CLI's failure status, prints the
  failure's message on standard error, and prints one `"isError": true` JSON
  result on standard output instead of exiting with nothing to read there.
- Diff tools no longer collect retained diff-revision facts at startup, so
  repeated analyses of the same base keep their caches, and `score_diff`
  now retains one immutable target revision and reuses its reference scan
  across calls.
- JavaScript and TypeScript definition navigation now keeps spread and rest
  operand references focused on the operand, and usage proofs preserve exact
  imported owners through computed member chains and CommonJS re-exports.
- Rust navigation now ignores standalone `_` placeholders as references and
  resolves proc macros brought into scope through `#[macro_use] extern crate`
  and facade re-exports.
- C++ definition lookup now reports typed incompleteness after interrupted
  reads instead of converting an empty result into a confident unresolved
  include boundary, and incomplete results are no longer cached as complete.
- Python package discovery now reads supported `setup.py` packaging shapes to
  establish import roots without executing the file. Decorated callables keep
  their receiver, argument, default, and return bindings explicitly unknown
  when decoration may replace the exposed function, and member guards consult
  complete dynamic-store evidence before proving absence.
- C# and Python qualified-name navigation now resolves the focused path segment
  independently instead of returning a definition for an adjacent segment.
- Go concurrency analysis now distinguishes reference equality from independent
  storage, preserves proven allocation identity through exact synchronous
  results, rejects stale identities after mutable formal reassignment, and
  keeps repeated loop-local capture cells out of singleton alias proofs.
- Unused-import diagnostics now resolve Rust and Scala import targets before
  withholding a proof, and JavaScript/TypeScript treats documentation
  comments as an ambient import use.
- Go data-race analysis now keeps an array copy's storage distinct from its
  source.
- PHP declarations are now scoped by the namespace statement that governs
  them.
- C# call arguments now type an object initializer from the single candidate
  method.
- C/C++ census membership now admits recovered call prefixes and nested
  declarator links, and swallowed C++ declarations partition by their lexical
  container.
- Python lexical-cell carrier identity no longer collides.
- Class-set analysis no longer treats a computation's operand or a container's
  contents as proof of the result's runtime class.
- The Linux installer recognizes glibc hosts with musl also installed instead
  of rejecting them as unsupported musl distributions.
- C definition navigation now binds locals and field receivers in function
  bodies fractured by nested preprocessor conditionals, recovers field-list
  macros truncated at comments, and activates foreign declarations by guard
  compatibility when no build decides the configuration.
- C++ navigation now recovers export-macro class heads with virtual bases,
  resolves calls through file-scope function-pointer variables, and no longer
  admits decided-away type references as unproven inverse hits.
- Go data-race analysis now types field receivers, removing a false positive
  on workerpool-style callbacks.
- Python type-flow no longer lets value bindings participate in class
  hierarchies, keeps unresolved base aliases open, and invalidates caches
  after hierarchy corrections.
- Rust inverse lookup now preserves resolved module prefixes.
- C `goto` references and function-local labels now round-trip through
  definition lookup and authoritative inverse scans.
- Rust definition navigation now resolves receivers typed by trait bounds
  through their bound traits and resolves forward references inside nested
  modules.
- Go data-race analysis no longer treats a write as clean when the model did
  not capture its read, and now follows pointer-field chains across copies and
  single-write cells.
- A typestate finding's subject identity no longer contains a byte span of the
  file or the type that declares what the tracked object was acquired through.
  Every declaration segment of the canonical locator carried an anchor, and the
  outermost one spans the whole file, so any edit anywhere in a file that
  declares an acquisition callee re-keyed every subject acquired through it and
  a `--diff-base` run listed unchanged violations as `fixed` and reported them
  again as `new`. A segment is now named by its kind, its name, and its ordinal
  among its same-kind siblings, which is what identifies the declaration. The
  compiled binding-plan hash folds the same rendering, so a solver root's
  evaluation unit also survives an unrelated edit to a file its bindings name.
  Policy evaluation units and recorded base evaluations from earlier builds are
  not reused, because they carry the identities the previous engine minted.
- A typestate finding's subject identity now addresses the one byte span it
  still carries -- the span of the procedure or call site the locator names --
  from the start of the declaration that contains it, not from the start of the
  file. An edit that made a declaration above that procedure longer moved every
  byte below it, which re-keyed the subjects and the compiled binding-plan hash
  even though nothing about the procedure changed, so a `--diff-base` run again
  listed unchanged violations as `fixed` and reported them as `new`. A locator
  that names a class-level member from inside a method sits outside the
  declaration path it carries; it is tagged and keeps its file-relative offset,
  which is what it had before. Policy evaluation units and recorded base
  evaluations from earlier builds are not reused.
- C definition navigation now resolves ordered, nested, and anonymous
  designated-initializer fields and fields accessed through indexed array
  elements, and macro-field relational lookups stay local to their source
  overlay.
- Rust member scans now derive owner names from structured usage bindings --
  imports, aliases, re-exports, and `Self` -- instead of repository-wide
  bare-name reverse resolution, removing a multi-second scan span and
  same-name false bindings.
- Type-flow reusable summaries now include the concrete class atom in guarded
  entry keys (with a one-time persisted-key rotation), so guard narrowing can
  no longer share one summary across classes with different edge kills.

## [0.11.0] - 2026-09-04

### Breaking

- Existing Codex installs named `brokk@bifrost` must remove that plugin and
  its `bifrost` marketplace, re-add the repository marketplace, and then
  install `bifrost@brokk`.

- Existing Claude Code installs named `brokk@bifrost` must uninstall it at its
  existing scope, remove the `bifrost` marketplace, re-add the repository
  marketplace, and then install `bifrost@brokk`.

- Not affected: Cursor's `bifrost` plugin, the portable Agent Plugins v1
  `bifrost` identity, Pi/npm `@brokk/bifrost-agent`, the VS Code/Open VSX
  extension, Amp skills, and `@brokkai/dsh-plugin-bifrost`.

### Added

- JavaScript, TypeScript, and TSX receiver queries now project the declared
  return type of an exact modeled external call. The shipped Node Buffer
  declaration packs consequently resolve `Buffer.from(...).toString(...)` to
  the precise Buffer instance member while shadowed and unrelated lookalikes
  remain incomplete.
- The stable extension surface now serves typestate. A new experimental
  operation, `experimental.semantic.typestate`, answers one bounded protocol
  question about one procedure: the caller supplies its own automaton and binds
  each observation to a source span, and the result reports every violation with
  its site, certainty, evidence, and witness, under the same completion envelope
  the existing semantic operations use. The surface version is now 1.1, the
  capability report carries a per-language typestate row, and the report's
  per-language semantic rows are derived from the workspace's own execution
  semantics instead of being asserted.

- Semantic call binding now carries exact keyword-argument names across every
  named-call language, so modeled call targets resolve through keyword or
  named arguments instead of positional ambiguity.

- The pinned Python typeshed-stdlib pack grew from 16 to 48 reviewed stub
  modules, and semantic-model presence checks now recognize complete modeled
  overload families on inherited Python receivers and base classes while
  keeping partial packs explicitly incomplete.

- Taint policies can declare persistence boundaries under `:stores`: a
  `store-write` and a `store-read` sharing one store name flow taint
  write-to-read across code the analysis treats as opaque. Optional `:key`
  and `:instance` ports separate proven-distinct string-literal keys and
  proven-distinct store instances, while every unproven dimension joins as
  the whole store; a store declaration also models its selected call, so an
  unresolvable store call no longer blocks a complete verdict, and an
  incompletely analyzed write side keeps store-fed verdicts non-conclusive.

- Taint policies now lower `:external-models` from the standalone policy CLI:
  an `(external-model ...)` entry's declared transfers become the complete
  semantics of the calls its selector identifies. Modeled calls ignore their
  analyzed bodies, transfers move only their declared labels, a transfer
  whose `(sanitize :removes ...)` effect removes everything it moves is an
  explicit no-flow declaration, and the new
  `(field :name "..." :of (argument ...))` write destination gives
  store-through summaries field precision (the named field of the written
  object is tainted; a sibling field stays clean). Declarations satisfy
  `(call-modeling :unmodeled require-model)`, and their failure modes stay
  honest: an unmatched selector, unproven selection, or ambiguous field
  destination keeps the run typed-incomplete instead of silently clean.
  `:transforms` remain a typed compile refusal.

- Taint policies can declare framework entry points under
  `:entry-points`: the analysis synthesizes a root for each selected
  procedure declaration and taints the bound formal parameter on entry, so a
  handler with no analyzed caller is decided instead of silently
  unreachable. The declaration is identity-bound (an undeclared lookalike
  handler stays un-rooted) and load-bearing under `require-model`.

- CodeQuery/RQL now exposes whole-program type-flow through `class_set` and
  `absent_member` steps. The query, CLI, LSP, and Python client report typed
  class-set and missing-member rows with bounded, explicit incomplete outcomes.

- Scala analysis now derives lexical scopes, binding intervals, imports, and
  package clauses, enabling complete lexical-environment and binding queries
  for supported Scala source.

### Changed

- Go concurrency policy packs now model timer callbacks (`time.AfterFunc`)
  and map/slice backing-store flow, so data-race rules can follow accesses a
  timer task performs on shared containers.

- Reusing a verified generated semantic pack now validates catalog metadata
  without re-reading and decoding every shard; shard bytes remain checked when
  loaded and any corrupt artifact is quarantined.

- C++ include-graph indexing and preprocessor macro environments now reuse
  bounded shared state, substantially reducing repeated navigation and usage
  analysis work in large include graphs.

- The MCP `run_policy` report now includes per-policy evaluation timing when
  timing output is requested, making expensive policy checks attributable
  without changing the default report.

- Incremental `--diff-base` reuse now covers every policy family. A completed
  base evaluation also records the finding identities each policy concluded,
  so the taint and flow policies that have no per-file evaluation units are
  served from the reused base instead of forcing a full base evaluation.
  `bifrost --no-incremental` and the `run_policy` MCP parameter
  `incremental: false` still force the full dual-snapshot evaluation, and now
  report the same `incremental` section with every policy evaluated in full.

- A `--diff-base` run now evaluates its base revision through the persisted
  analyzer cache rather than a per-run throwaway store, so a warm base run
  costs only the delta.

### Fixed

- C/C++ definition navigation now resolves guarded typedef uses through the
  same conditional-include environment as the reference site.

- The workspace usage catalog no longer drops Scala and Kotlin methods
  declared inside anonymous classes, restoring the missing graph edges.

- C++ definition navigation now types qualified and subscript receivers, follows
  transitive include closures from declarations to bodies, and retains
  ambiguous overload candidates instead of preferring an unrelated body.

- Java anonymous-class receiver dispatch and Kotlin resolution across Java and
  Scala JVM-realm peers now preserve exact receiver and inherited-type
  identities.

- Taint policies with disconnected source and sink regions now return typed
  incomplete evidence rather than failing evaluation, retaining conservative
  negative results.

- PHP and Ruby callable metadata now records receiver/static modifiers, allowing
  exact procedure-summary keys to bind supported declarations.

- Analyzer queries now report structural-fact persistence failures instead of
  silently dropping cache-write errors.

- The base revision of a `--diff-base` run now activates the same semantic
  models as the head. The base always activated the shipped models, so a head
  supplied by a host that activated none of them was compared against a base
  that modeled calls the head never modeled, and every finding that depended on
  one was reported as fixed plus new.

- Typestate findings no longer depend on where the checkout lives. A typestate
  finding's identity contains the policy's compiled binding plan, and that plan
  folded a hash of the absolute workspace root, so the base of a `--diff-base`
  run -- which is analyzed at a temporary export root -- could never mint the
  head's identities and every typestate finding was reported as both new and
  fixed. The plan now names each bound procedure by its workspace-relative
  path, language, declaration segments, role, and anchor, which identify it
  exactly within one workspace.

- Go data-race findings no longer depend on where the checkout lives. A
  concurrent-access conflict named its procedures by a durable key whose first
  component folds a hash of the absolute workspace root, so under `--diff-base`
  every data-race finding was reported as new and no base finding was ever
  matched as fixed. The conflict id, the site strings folded into it, and the
  procedure ids the query publishes now use the mount-free procedure wire id
  that every other rendered semantic row already carries.

## [0.10.9] - 2026-09-03

### Added

- A `--diff-base` policy run now persists what it evaluated in the
  repository's analyzer cache and reuses it. Each policy's per-file evaluation
  units are stored with the exact inputs they read, and a completed base
  evaluation is stored under the base subtree's git tree id, so a second run
  against the same base neither exports nor builds the base revision and
  recomputes only the units whose recorded inputs can have changed. The report
  gains an additive `incremental` section reporting what was reused, what was
  recomputed, and why any policy was evaluated in full; findings, identities,
  diagnostics, completion tiers and exit status are unchanged. `bifrost
  --no-incremental` and the `run_policy` MCP parameter `incremental: false`
  force the full dual-snapshot evaluation for comparison.

- CodeQuery/RQL gained the `module` normalized kind, a `declaration` subtype
  that matches a module or namespace declaration and encloses everything
  written inside it, so `(not-inside (module :name "tests") ...)` is now
  expressible. Rust `mod`, C# block and file-scoped `namespace`, C++ and PHP
  `namespace`, and Ruby `module` produce the kind; a Ruby `module` is
  therefore no longer reported as a `class`. Languages whose module structure
  is a file-level clause rather than a container keep reporting a capability
  diagnostic.

- The Rust CodeQuery/RQL adapter now answers the `decorators` role. An outer
  attribute is a `decorator` edge on the declaration it annotates, so
  `(function :decorators [(name "test")])` and
  `(class :decorators [(name "derive")])` match instead of returning an
  `unsupported_structural_feature` diagnostic.

- Added the `bifrost scan [PATH]` subcommand: the zero-configuration
  shipped-product entry point. A scan evaluates every built-in policy pack on
  one project path (default: the current directory), witnesses the activated
  pack identities, versions, and catalog SHA-256 on stderr in the same line
  shape `--version` prints, and shares the policy exit contract.
  `bifrost scan --list-builtin-policies` prints the shipped catalog without
  running anything. The subcommand is additive: the flag-based policy
  surface, which benchmark-controlled runs configure explicitly, is
  unchanged, and a build that ships no packs scans to a clean, empty result
  rather than erroring.

- The standalone CLI now activates every built-in policy pack by default: a
  policy invocation with no `--policy-file` and no built-in selector (plainly
  `bifrost --policy`) evaluates the shipped catalog, an explicit selection
  replaces that default, and `--no-builtin-policies` keeps controlled runs
  free of shipped policies. `bifrost --version` now records each shipped
  pack's id, version, and policy count plus a catalog SHA-256, so a
  shipped-catalog change is a visible version event.

- Added CSMI v0.1 logical-pack import, export, offline schema validation, and
  RFC 8785 canonicalization for exact Maven/JVM declaration and procedure-
  summary models. Artifact digests and callable identities remain exact, while
  unsupported effects, locations, identity profiles, and required
  vocabularies fail closed with typed diagnostics. The semantic-pack CLI can
  now check standalone CSMI documents and manifest-relative logical packs with
  stable human or JSON diagnostics.

- Semantic-model call binding now resolves exact Python targets and Kotlin
  external-dispatch identities, while ambiguous or unmodeled routes remain
  explicit.

- Added `bifrost.correctness.go-wrong-error-on-failure-path`, which reports a
  call returned from an exact reviewed Go API failure edge when it consumes a
  different error binding proven to still hold Go's zero value. Correct error
  propagation, deliberate non-nil sentinels, unrelated same-named APIs, and
  incomplete origins remain outside the finding set.

### Changed

- A policy run no longer forwards the CodeQuery `broad_query` advisory as a
  policy diagnostic. The advisory is a measurement of the execution that raised
  it -- its message renders that execution's own scanned-file and scanned-byte
  counters, which the report's `work` section already carries -- and the advice
  it gives, to add an anchor or a language filter, is for an interactive
  `query_code` caller rather than for a policy that audits the whole workspace
  by design. Keeping it also made a report's bytes and its retention boundary
  depend on how a run was executed rather than on what the workspace contains.
  Every other query diagnostic is forwarded unchanged.

- JavaScript and TypeScript now treat Node's `node:` module scheme as spelling
  rather than identity. `import fs from 'node:fs'` and `import fs from 'fs'`
  name one module, so they mint one external owner, one package identity, and
  one discovery evidence entry across import binding, receiver analysis,
  external-callee owners, and semantic diagnostics. A semantic pack authored
  for the bare builtin now binds both spellings, so the shipped JavaScript and
  TypeScript golden summary packs (0.4.0) and the Node child-process
  declaration packs (0.2.0) no longer duplicate every module entry per
  spelling.

- The MCP `query_code` structural search path now reads analyzed source blobs
  without hydrating full file state when the query only needs source text,
  substantially reducing warm whole-workspace query latency.

- The built-in OWASP XSS policy now limits servlet response sinks to exact
  `PrintWriter` calls, avoiding broader same-surface matches.

- Upgraded `bifrost.code-smells` to 2.7.0 for the exact Go failure-path error
  policy. Its initial scope is limited to arguments of calls whose result is
  returned; direct returns and statement-only calls remain available through
  RQL but are not yet built-in findings.

### Fixed

- Extension capability negotiation now derives from the same published
  capability table as the extension workspace report, so clients can require
  every capability the report marks as served.

- C/C++ definition lookup now preserves structured preprocessor-guard context
  across unrelated macro definitions, resolving guarded same-file typedef
  parameters without a spurious include-boundary diagnostic.

- CodeQuery/RQL now enforces every list role. The `elements`, `attributes`,
  and `children` patterns were decoded and documented but never checked, so
  `(collection_literal :elements [(numeric_literal)])` matched a literal of
  strings and a JSX attribute or child list narrowed nothing. All five list
  roles now read the same way, the rule `args` always used: each listed
  pattern must match a distinct edge of that role in source order. That also
  tightens `decorators`, which previously let two patterns match one
  annotation and accepted any order.

- `query_code` full-detail rows now carry their own source columns even when
  an earlier row in the same answer resolved into their file. Rendering
  hydrates a bounded set of sources, and a file that was consulted for a
  nested reference target before its own rows were rendered was recorded as
  having no source at all, so every row of that file reported column 1 for
  both ends of its range while its lines stayed correct. Which rows were
  affected depended on the order the answer happened to render, so the same
  row could report different columns in a workspace-wide query and in a
  path-scoped one.

- When a `--diff-base` run repairs more than 256 base findings, the diff
  review's `fixed` list now deterministically retains the 256 smallest
  `(policy_id, finding_id)` identities in sorted order. Previously the
  retained subset was taken in hash-map iteration order before sorting, so two
  runs of the same build over the same inputs could report different entries
  while agreeing on `fixed_count`.

- The base revision of a `--diff-base` run is now analyzed with the same
  analyzer configuration as the head, including a configuration a host such as
  the MCP server or the LSP session supplied. The base previously built with
  the analyzer defaults, so dependency discovery, dispatch expansion, and
  per-language behavior could differ from the head whose findings it was joined
  with.

- The exported base revision of a `--diff-base` run now honors the
  `.bifrostignore` file that revision commits, so a file the head excludes from
  analysis no longer contributes base findings that the diff reports as fixed.
  Ignored paths stay in the file view on both sides, as they always have.

- Watched workspaces now keep overlays and linked-worktree updates coherent
  across file deletion and other incremental changes, with background reads
  anchored to the selected analyzer generation.

- LSP position conversion and word lookup now handle CRLF and multibyte text
  without offset errors, dropped blank snippet rows, or panics.

- Semantic-pack activation retries transient catalog locks and reports rejected
  source entries instead of silently treating them as usable pack input.

- `bifrost.code-smells` 2.10.0 extends the small-fixed-literal exclusion to
  serialization, regular-expression compilation, sleeps, network and database
  calls, subprocess launches, expensive operations, and nested loops. The
  policies now report as assertion findings, so their finding identities
  changed and existing suppression records for them need re-keying.

## [0.10.8] - 2026-08-31

### Added

- Partial semantic-model declaration packs can now establish the exact callable
  scope they cover, allowing complete modeled call bindings without treating
  unlisted declarations as absent.
- Exact modeled call binding now covers Java static imports and JavaScript/
  TypeScript named imports, so external summaries can bind without source-text
  fallbacks.
- Rust trait resolution now follows workspace-crate exports and inline-module
  imports, enabling exact trait-method dispatch for supported workspace
  implementations.
- Rust trait-method dispatch now resolves exact workspace implementations
  through trait-implementation families, while unresolved, blanket, and
  macro-derived families remain explicitly incomplete.
- Added a core `diff` MCP toolset containing `analyze_diff`, `blast_radius`,
  endpoint-oriented `cyclomatic_complexity`, and `missing_tests`. Complexity
  reports introduced and patch-edited functions with before/after scores and
  signed deltas. Missing-test analysis uses the file graph to bound exact
  reverse usage traversal, and separates incomplete evidence from confident
  negative results. Both tools are available through the typed Python client.
- Added `score_diff` to the `diff` toolset. It returns a deterministic vector of
  raw named features describing how hard a revision range makes future
  maintenance -- change geometry, review coordination load, symbol-level test
  verification, and cognitive-complexity baselines -- and publishes no weights
  and no single score, because no validated weighting exists yet. Unmeasurable
  and unresolved inputs are named rather than dropped, so a consumer can tell a
  zero from an absence.
- Semantic-model-pack hosts can download and verify exact release-hosted
  dependency packs, reusing a compatible prebuilt output while safely falling
  back to local production when no matching asset is available.
- Added typed RQL projections for indexed call results and normalized Go guard
  conditions, enabling policies to correlate paired returns with the exact
  success branch that dominates a later use.
- Added three-state operation preconditions to reviewed result-member
  contracts and the typed `result-contract-operation-uses` RQL relation. A
  policy can now distinguish an unreviewed operation, a reviewed operation
  with no input requirement, and an operation that requires an exact receiver
  or parameter predicate, while retaining the operation's own source location.
- Added reviewed Go standard-library result contracts and a built-in
  correctness policy for dereferencing selected `os` results before their
  paired error establishes success. The same typed RQL relations can validate
  opt-in reviewed contracts such as URL parsers without expanding the default
  rule.
- Added partial exact declaration companion packs for the reviewed Go `os`,
  `net/url`, `errors`, `log`, and Testify `require` behavior packs, plus a
  declarations-only `path/filepath` pack for the exact variadic
  `Join(...string) string` signature. Modeled calls can select these functions,
  concrete result types, and single-result nested arguments without treating
  unlisted package members as absent or changing the behavior packs' own
  completeness claims.
- Added an explicit no-normal-continuation claim to reviewed procedure
  summaries. The Go standard-library `os` pack now models `os.Exit`, and the
  new `log` pack models the receiverless `log.Fatal`, `log.Fatalf`, and
  `log.Fatalln` functions. Exact external error paths that terminate the
  process can participate in ICFG, dominance, and reaching-definition analysis
  without name-based exceptions.
- Added authored variadic procedure targets to semantic-model packs. They match
  every applicable actual arity while keeping semantic claims on the fixed
  parameter prefix until packed-tail flow ports are available. The shallow Go
  Testify model now uses this support so normal return from `require.NoError`,
  including calls with optional message arguments, establishes the exact error
  argument as nil without treating nonfatal assertions as guards.
- Added reviewed boolean-outcome predicate refinements to procedure summaries,
  with bounded composition through exact identity-preserving workspace
  wrappers. The Go standard-library `errors` pack now models the false result
  of `errors.Is` as insufficient to establish that its first argument is nil,
  without inferring the opposite predicate or trusting same-named functions.
- Reviewed result contracts can now express a direct result's own success
  predicate. The Go `encoding/pem` packs use it so unguarded operations on
  nullable decode results are reported without inventing a second condition
  port.
- Procedure summaries can now publish reviewed receiver and parameter entry
  preconditions, and result-contract queries expose exact positional argument
  uses with their formal parameter ordinal. The Go correctness policy uses
  this with `crypto/x509.IsEncryptedPEMBlock`; a declarations-only `bytes`
  pack preserves the exact single-result arity of nested `bytes.TrimSpace`
  calls, so unchecked `pem.Decode` blocks report at the x509 argument without
  admitting same-named or uncertain targets.

### Changed

- The `cli` toolset is no longer part of any `--mcp` composition. `classify_test_files`
  made zero calls across a 40-run BrokkBench sweep against dozens of calls to the symbol
  tools, so it is no longer advertised to MCP agents (`core`, `searchtools`, or any manual
  `|`-composition); `--mcp cli` and a composition such as `symbol|cli` now fail with a
  structured error. `classify_test_files` remains available through
  `bifrost --tool classify_test_files` and the Rust/Python API, unchanged.
- Go concurrency policy packs now model timer callbacks (`time.AfterFunc`)
  and map/slice backing-store flow, so data-race rules can follow accesses a
  timer task performs on shared containers.
- Reusing a verified generated semantic pack now validates catalog metadata
  without re-reading and decoding every shard; shard bytes remain checked when
  loaded and any corrupt artifact is quarantined.
- C++ include-graph indexing and preprocessor macro environments now reuse
  bounded shared state, substantially reducing repeated navigation and usage
  analysis work in large include graphs.
- The MCP `run_policy` report now includes per-policy evaluation timing when
  timing output is requested, making expensive policy checks attributable
  without changing the default report.
- A policy run no longer forwards the CodeQuery `broad_query` advisory as a
  policy diagnostic. The advisory measures the execution that raised it, and
  the report's `work` section already carries those counters, so forwarding it
  made a report's bytes and its retention boundary depend on how the run was
  executed rather than on what the workspace contains. Every other query
  diagnostic is forwarded unchanged.
- JavaScript and TypeScript now treat Node's `node:` module scheme as spelling
  rather than identity. `import fs from 'node:fs'` and `import fs from 'fs'`
  name one module, so they mint one external owner, one package identity, and
  one discovery evidence entry across import binding, receiver analysis,
  external-callee owners, and semantic diagnostics. A semantic pack authored
  for the bare builtin now binds both spellings, so the shipped JavaScript and
  TypeScript golden summary packs (0.4.0) and the Node child-process
  declaration packs (0.2.0) no longer duplicate every module entry per
  spelling.
- The MCP `query_code` structural search path now reads analyzed source blobs
  without hydrating full file state when the query only needs source text,
  substantially reducing warm whole-workspace query latency.
- The built-in OWASP XSS policy now limits servlet response sinks to exact
  `PrintWriter` calls, avoiding broader same-surface matches.
- Upgraded `bifrost.code-smells` to 2.7.0 for the exact Go failure-path error
  policy. Its initial scope is limited to arguments of calls whose result is
  returned; direct returns and statement-only calls remain available through
  RQL but are not yet built-in findings.
- Upgraded `bifrost.code-smells` to 2.5.0. The Go result-contract rule now
  includes exact `net.Listen` acquisitions and reports required operations on
  the returned listener when its paired error has not established success.
- A persisted analyzer build over a project with no persistence identity is now
  a hard error instead of a silent downgrade to a throwaway store. A caller that
  asked for reuse across runs no longer receives a database deleted on drop and
  pays a full re-parse every run with nothing said about it. The error names its
  exits: analyze through a rooted project, put a whole immutable revision on the
  shared revision cache, state a deliberately session-only or partial view with
  the ephemeral footgun constructor, or set `BIFROST_CACHE_ROOT` for a multi-root
  host with no resolvable machine cache directory.
- Diff tools now report a shared revision cache that cannot open instead of
  falling back to an ephemeral store and re-parsing every blob. For a read-only
  checkout, `BIFROST_CACHE_ROOT` relocates the cache to a writable local root.
- LSP sessions with several workspace folders now persist their analyzer facts
  to a machine-local cache keyed by the root set, so reopening the same
  multi-root session reuses what the previous one parsed.
- `policy --diff-base` now evaluates the base revision through the primary
  repository's content-addressed cache rather than a per-run throwaway store, so
  a warm base run costs only the delta.
- Policy runs now reuse the persisted analyzer cache. A run that builds its own
  workspace -- the policy CLI, the MCP workspace-less arm, and policy
  explanations -- reads the content-addressed facts an earlier run parsed
  instead of rebuilding the whole workspace into a throwaway database, so warm
  runs are substantially faster. The policy CLI now writes the same `.bifrost`
  cache every other one-shot tool already writes.
- Official GNU/Linux binaries now target glibc 2.28 or newer and statically
  link zlib. The x86-64 musl archive and npm package are no longer published;
  musl source builds are untested and unsupported.
- Usage scans no longer create or clamp wall-clock deadlines in the analysis
  layer. The MCP and Python scan APIs no longer accept `max_duration_secs`;
  frontends own latency policy and pass cooperative cancellation into analysis.
- Upgraded `bifrost.code-smells` to 2.4.0. The Go result-contract rule now
  includes exact `net.Dial` and `net.DialTimeout` acquisitions, so a required
  operation on their connection result can report when its paired error has
  not established success.
- Upgraded `bifrost.code-smells` to 2.3.0. Its Go result-contract rule now
  selects exact required, unguarded operation rows: ignoring a paired error can
  still report when a success-gated operation uses the result, while reviewed
  nil-tolerant operations such as `(*os.File).Close`, `Read`, `Seek`, and
  `Stat` no longer produce a nil-dereference finding.

### Fixed

- A typestate finding's identity no longer contains the policy's compiled
  binding plan. The plan is a digest of every declaration the policy binds
  anywhere in the workspace, so an edit that added one tracked object re-keyed
  every finding the policy reported and a `--diff-base` run listed unchanged
  violations as `fixed` and reported the same violations again as `new`. The
  identity now hashes only what the finding is: the policy id, the compiled
  protocol, the tracked object's and the violating site's mount-free semantic
  identities, the solver root's semantic identity, and the violated event or
  terminal expectation with its states. Policy evaluation units and recorded
  base evaluations from earlier builds are not reused, because they carry the
  identities and the product shape the previous engine minted.
- C/C++ definition navigation now resolves guarded typedef uses through the
  same conditional-include environment as the reference site.
- The workspace usage catalog no longer drops Scala and Kotlin methods
  declared inside anonymous classes, restoring the missing graph edges.
- C++ definition navigation now types qualified and subscript receivers, follows
  transitive include closures from declarations to bodies, and retains
  ambiguous overload candidates instead of preferring an unrelated body.
- Java anonymous-class receiver dispatch and Kotlin resolution across Java and
  Scala JVM-realm peers now preserve exact receiver and inherited-type
  identities.
- Taint policies with disconnected source and sink regions now return typed
  incomplete evidence rather than failing evaluation, retaining conservative
  negative results.
- PHP and Ruby callable metadata now records receiver/static modifiers, allowing
  exact procedure-summary keys to bind supported declarations.
- Analyzer queries now report structural-fact persistence failures instead of
  silently dropping cache-write errors.
- Extension capability negotiation now derives from the same published
  capability table as the extension workspace report, so clients can require
  every capability the report marks as served.
- C/C++ definition lookup now preserves structured preprocessor-guard context
  across unrelated macro definitions, resolving guarded same-file typedef
  parameters without a spurious include-boundary diagnostic.
- CodeQuery/RQL now enforces every list role. The `elements`, `attributes`,
  and `children` patterns were decoded and documented but never checked, so
  `(collection_literal :elements [(numeric_literal)])` matched a literal of
  strings and a JSX attribute or child list narrowed nothing. All five list
  roles now read the same way, the rule `args` always used: each listed
  pattern must match a distinct edge of that role in source order. That also
  tightens `decorators`, which previously let two patterns match one
  annotation and accepted any order.

- `query_code` full-detail rows now carry their own source columns even when
  an earlier row in the same answer resolved into their file. Rendering
  hydrates a bounded set of sources, and a file that was consulted for a
  nested reference target before its own rows were rendered was recorded as
  having no source at all, so every row of that file reported column 1 for
  both ends of its range while its lines stayed correct. Which rows were
  affected depended on the order the answer happened to render, so the same
  row could report different columns in a workspace-wide query and in a
  path-scoped one.
- When a `--diff-base` run repairs more than 256 base findings, the diff
  review's `fixed` list now deterministically retains the 256 smallest
  `(policy_id, finding_id)` identities in sorted order. Previously the
  retained subset was taken in hash-map iteration order before sorting, so two
  runs of the same build over the same inputs could report different entries
  while agreeing on `fixed_count`.
- The base revision of a `--diff-base` run is now analyzed with the same
  analyzer configuration as the head, including a configuration a host such as
  the MCP server or the LSP session supplied. The base previously built with
  the analyzer defaults, so dependency discovery, dispatch expansion, and
  per-language behavior could differ from the head whose findings it was joined
  with.
- The exported base revision of a `--diff-base` run now honors the
  `.bifrostignore` file that revision commits, so a file the head excludes from
  analysis no longer contributes base findings that the diff reports as fixed.
  Ignored paths stay in the file view on both sides, as they always have.
- The base revision of a `--diff-base` run now activates the same semantic
  models as the head. The base always activated the shipped models, so a head
  supplied by a host that activated none of them was compared against a base
  that modeled calls the head never modeled, and every finding that depended on
  one was reported as fixed plus new.
- Typestate findings no longer depend on where the checkout lives. A typestate
  finding's identity contains the policy's compiled binding plan, and that plan
  folded a hash of the absolute workspace root, so the base of a `--diff-base`
  run -- which is analyzed at a temporary export root -- could never mint the
  head's identities and every typestate finding was reported as both new and
  fixed. The plan now names each bound procedure by its workspace-relative
  path, language, declaration segments, role, and anchor, which identify it
  exactly within one workspace.
- Go data-race findings no longer depend on where the checkout lives. A
  concurrent-access conflict named its procedures by a durable key whose first
  component folds a hash of the absolute workspace root, so under `--diff-base`
  every data-race finding was reported as new and no base finding was ever
  matched as fixed. The conflict id, the site strings folded into it, and the
  procedure ids the query publishes now use the mount-free procedure wire id
  that every other rendered semantic row already carries.
- Watched workspaces now keep overlays and linked-worktree updates coherent
  across file deletion and other incremental changes, with background reads
  anchored to the selected analyzer generation.
- LSP position conversion and word lookup now handle CRLF and multibyte text
  without offset errors, dropped blank snippet rows, or panics.
- Semantic-pack activation retries transient catalog locks and reports rejected
  source entries instead of silently treating them as usable pack input.
- Go result-contract analysis now follows direct modeled results through
  assignments, conversions, conditional switches, deferred cleanup, and early
  exits while retaining explicit boundaries for unsupported paths.
- C# persisted visible-type lookup now shares race-safe in-flight work, and
  large file-graph hydration avoids repeatedly building transient indexes.
- C++ declaration recovery no longer reparses each fragmented class body with
  a whole-file padded prefix, keeping recovery work scoped to the affected
  region.
- Go result-contract analysis now proves success guards relative to each
  acquired result, so unrelated early exits no longer leave locally guarded
  `encoding/pem.Decode` values inconclusive.
- Go result-contract analysis now distinguishes an ignored conditional result
  from real consumers even when later statements, nested field loads, or
  conservative operand-order gaps make the surrounding procedure incomplete.
  This preserves definite unguarded operation findings without treating an
  assigned, guarded, captured, or passed boolean as discarded.
- Let Go value-flow combine canonical literal-index identity with an
  independently proven singleton allocation and no secondary local storage
  owner, so an exact later store can kill an overwritten element while
  dynamic, rebound, copied, or alias-open indexing and the unsupported
  flow-state projection boundary remain explicit.
- Included strong-update behavior in value-flow propagation compatibility
  hashes, preventing semantically distinct policy plans from colliding in one
  batch before the exact compatibility check.
- Definition lookup keeps anchored package searches selective, avoiding severe
  latency on ambiguous Ruby references in large workspaces.
- Kotlin and JavaScript/TypeScript definition navigation now selects the true
  declaration name for positional declarations, including Kotlin function
  headers and anonymous default exports.
- Distinguished Go package-function calls from bound receivers and method
  expressions during modeled-result discovery, preserving aliases and unique
  dot imports while respecting predeclared and package-local names plus
  receiver arity.
- Scoped Go range short-declaration bindings to their containing loops in exact
  reference resolution and semantic diagnostics, so the range expression and
  post-loop references retain their outer bindings while `=` range clauses
  declare none.
- Proved all-path success guards with exact conditional-edge dominance,
  preventing a fall-through error arm that rejoins at a result use from
  falsely certifying that use as safe.
- Kept semantic-model requests and reusable flow caches coherent across model,
  source, configuration, and dependency changes. Active summaries and
  declaration overlays are frozen atomically per request; dispatch-sensitive
  cache identities now include effective matcher behavior, whole-workspace and
  hierarchy behavior, and path-independent JVM external declaration surfaces.
- Preserved caller-owned semantic-model publications when policy batches use a
  supplied analyzer, instead of freezing absent document activation and
  silently hiding reviewed contracts.
- Counted retained external dispatch identities and formal contracts against
  semantic work budgets, so configured entry and byte limits cover modeled
  workspace-boundary results.
- Preserved exact reusable summaries for call-free procedures across unrelated
  workspace edits while keeping solved results and call-bearing summaries keyed
  by complete workspace dispatch behavior.
- Kept composed interprocedural witnesses root-relative by omitting validated
  callee-entry join seeds while retaining every call, body, and return step.
- Kept success-conditioned typestate acquisitions inside their owning analysis
  root while preserving reusable callee summaries, preventing unrelated
  procedures from contaminating lifecycle findings.
- Bounded conditional-result validation by candidate file and switched guard
  checks to the exact dominator tree already derived by flow state, allowing Go
  correctness policies to finish on medium-sized repositories without
  retaining every semantic artifact or enumerating unrelated control
  relations, while preserving honest capability diagnostics.
- Preserved distinct Go multi-result values through explicit callee returns,
  including swapped return expressions and interface-call result identities.
- Preserved Go multi-result assignments into fields and named result bindings,
  allowing guarded resource uses to remain clean without conflating reads that
  occur before or after an assignment.
- Modeled acyclic path-scoped Go defers, including conditional registration,
  registration-time operand capture, LIFO cleanup on return and panic paths,
  and typed unsupported evidence for loop-contained registration.
- Counted direct Go defer receiver invocations in conditional-result checks, so
  registering cleanup before the paired success check is reported while a
  checked registration remains clean.
- Preserved exact immutable Go values across direct function-literal captures,
  allowing deferred resource uses to participate in result-contract checks
  without misclassifying bindings that nested closures mutate.
- Scoped a nested Go procedure's capture uncertainty to values that actually
  cross the procedure boundary, substantially reducing open callback results
  without closing entry-origin, mutable, or indirect captures.
- Retained exact Go result uses that occur before every possible success-guard
  input as violations even when later identity or validator evidence remains
  open; the policy still reports incomplete coverage for the unresolved uses.
- Treated opaque Go scalar call reassignment as a definite overwrite even when
  exact result type identity is unavailable, preventing an earlier result
  definition from incorrectly reaching later guards while preserving ordinary
  data dependence through a non-identity conversion boundary.
- Reused exact source-dispatch answers across result-validation consumers
  within one request, avoiding duplicate bounded semantic work while retaining
  the existing materialization and work-ledger accounting.
- Made result-contract policy discovery follow canonical modeled call identity,
  including import aliases, without claiming unrelated same-named methods.
- Preserved event-local resource identity for direct receiver operations while
  keeping universal identity closure for deferred, captured, and intrinsic
  uses, so one operation cannot borrow another operation's proof.
- Distinguished exact modeled single-result calls used as Go arguments from
  possible multi-result expansion, allowing nested calls such as
  `os.Create(filepath.Join(...))` without weakening tuple, spread, shadowing,
  or ambiguous-call barriers.
- Kept intrinsic semantic-pack activation separate from workspace configuration
  reviews and skipped declaration-wide review evidence when no configured
  review can consume it.

## [0.10.7] - 2026-08-27

### Changed

- Generated dependency semantic-model packs now persist in a versioned,
  repository-scoped catalog, allowing CLI, MCP, LSP, Python, and policy hosts
  to reuse locally built packs across sessions.
- Upgraded the native Python extension to PyO3 0.29.2 and adopted its
  interpreter-detachment API, removing the known upstream soundness defects
  from the shipped binding dependency.
- Removed the optional NLP and embedding-based semantic-search stack, including
  its Cargo feature and crate, MCP toolset, Python API, model sidecars, and
  accelerator controls. Structured semantic analysis, semantic-model packs,
  and seed-based relevant-file ranking remain available.
- Structural queries can now address a for-each loop's iterated expression
  (`iterable` role), collection display literals (`collection_literal`, a
  `literal` subtype), and their entries (`elements` role, counted by the
  `arity` predicate) in JavaScript, TypeScript, Python, Java, and Rust.
- Added the `assert-origin-shape` policy assertion: a review-prompt policy can
  withdraw a finding when the enclosing loop's iterated expression provably
  resolves to a small collection literal, and keeps it in every unproven case.
  `bifrost.code-smells` 2.2.0 applies it to `file-read-in-loop` and
  `parsing-in-loop`, so loops over small fixed literal collections -- the
  dominant accepted-suppression cluster -- stop reporting.
- Demoted the built-in `bifrost.code-smells` loop-containment family (file
  reads, parsing, serialization, regex compilation, subprocess launches,
  network and database calls in a loop, and the nested-loop variant) from
  `warning` to `note` (pack 2.1.0). These policies are review prompts that
  cannot prove per-iteration cost, so they no longer fail a
  `--fail-on warning` gate; `--fail-on note` restores the stricter behavior.
- Semantic-model packs now record which source paths their producer actually
  parsed from a sources artifact, and navigation uses that inventory: a
  dependency source the pack carries stays an authored navigation target, while
  a source path a pack merely names without carrying it resolves to the durable
  `bifrost-model://` identity instead of an unopenable external path. The field
  is additive, so existing packs keep their bytes and digests; packs published
  before it exist fall back to the model URI for out-of-workspace sources.
- Clarified `blast_radius` output as file-graph reachability evidence: graph
  completion and reached-test counts no longer imply exhaustive test impact,
  changed paths outside analyzer coverage are reported explicitly, and Rust
  external-module declarations now connect private implementation files to
  tests importing their enclosing modules. Changed callables now label
  test-tree or structural attribution as `in_test_context`, avoiding any
  implication that they are individually runnable tests. Results also expose
  analyzer-classified changed test files explicitly, so distance-zero evidence
  remains inspectable after directory-scope compaction.
- Removed exact method-call analysis from `blast_radius` callable discovery;
  historical immutable revisions that previously stalled now stop after symbol
  pairing and use exact call graphs only when running `analyze_diff` itself.
- Scoped immutable `blast_radius` graph builds to the changed language
  ecosystems, parallelized complete revision export, and added compact
  graph-only JVM parsing, eliminating cold timeouts on very large source trees
  without dropping graph files or structured dependency facts.
- `analyze_diff` and `blast_radius` now default zero-argument worktree analysis
  to the merge base of `HEAD` and the default branch, so one-shot CLI calls
  include committed feature-branch changes as well as uncommitted edits.
- Scala value-flow and taint analysis now decides the object, field, alias, and
  array strata. Member and element assignments lower into real heap stores and
  loads with resolved member identities, a class's primary constructor
  publishes the stores for the members it initializes, `new Array[T](n)` is an
  allocation rather than an unresolvable call, and a single typed `catch` arm
  binds the thrown value to its parameter. Together with the relay and
  control-transfer repairs in the same series -- proven identity returns,
  language-defined operators, `var` reassignment, and two-armed `if` values --
  Scala reaches the same decided answers on these shapes that Java and Go
  already gave, instead of reporting them as open.
- Scala now folds a constant `if` condition to its taken arm and publishes the
  guard fact, and a `while` loop whose counter is provably below a literal
  bound on entry routes straight into its first iteration. A branch guarded by
  `if (false)` and a value overwritten by a provably entered loop no longer
  report taint that no execution can carry.
- Rust value-flow and taint analysis now decides direct calls and returns,
  constant branches, local assignments, and single-selector field and array
  stores and loads when their targets are structurally known. Array literals
  now carry allocation identities, allowing a later write to one exact element
  to replace the element's prior value instead of conservatively retaining it.
- The shipped Python standard-library semantic pack now activates by default
  when a workspace declares a compatible CPython version in `.python-version`
  or `pyproject.toml`. Unsupported constraints, unavailable packs, and version
  mismatches remain explicit diagnostics rather than guessed activation.
- TypeScript call-target selection now recognizes members of classes with
  private constructors as closed dispatch and refuses conflicting local
  receiver assignments. Supported reference-flow policies can therefore reach
  complete finding and clean outcomes for TypeScript while open or structurally
  unresolved calls remain explicitly incomplete.
- Exact reference scans now retain request-scoped resolution state across the
  whole scan, resolve structural fallback data only for ambiguous sites that
  need it, and process independent files in parallel. Large `scan_usages` and
  `analyze_diff` workloads no longer repeat whole-workspace resolution work per
  file or occurrence.

### Fixed

- Policy-local taint sanitizers now lower their exact selected call identity,
  input operand, output carrier, and removed labels through the shipped CLI.
  Same-named owners, unrelated operands, non-reaching calls, and unresolved or
  ambiguous selections no longer produce false clean conclusions.
- JavaScript and TypeScript taint-policy runs now finish with explicit
  summary-backed completion when a shipped complete semantic summary binds an
  otherwise unavailable external procedure. Missing, partial, unrelated, or
  ambiguous external models remain inconclusive.
- Rust require-model taint runs now complete for resolved same-file flows whose
  sinks discard a value with `let _ = value`, and for values returned through
  reference-typed functions. Wildcard lets no longer masquerade as unsupported
  destructuring or create lexical cleanup obligations; genuinely droppable
  discarded temporaries retain an immediate cleanup frontier.
- C and C++ procedure value-flow snapshots now complete for ordinary scalar
  code instead of reporting a blanket unknown. The C-family adapter treats
  by-value transfers as exact wherever the language guarantees it (all of C,
  and C++ scalar types; C++ class-typed copies keep their conservative gap),
  models taint through arithmetic, unary, and cast expressions, folds constant
  branch conditions and literal-bounded counted-loop entries with published
  guard facts, and publishes evaluation-order and initializer gaps only where
  the order or transfer is genuinely unmodeled. C++ calls that elide a
  defaulted argument now carry an explicit unsupported-binding gap.
- C and C++ data-flow and taint analysis gained a heap stratum on top of that
  scalar repair: member, static, and array-element accesses lower into heap
  reads and writes whose identity is the member's own declaration, and a
  `throw` binds its operand to the handler parameter that observes it. Many C
  and C++ flows that previously stayed inconclusive now resolve. Where the
  analyzer deliberately does not model a construct -- a class-typed by-value
  copy or conversion, a user-defined subscript operator, a write through a
  parameter -- it reports a precise decline scoped to that value or location,
  naming the unsupported capability, instead of an indistinct partial result.
  Constant branch conditions and literal-bounded counted loops also fold for
  the C family, so an infeasible branch and a provably entered loop no longer
  report taint no execution can carry. On the DataFlowBench taint kernels this
  moves decided core assertions from 2 to 41 of 50 for C and from 2 to 30 of 56
  for C++ with no wrong decisions; the remaining incompleteness is
  function-pointer and virtual dispatch and the callable-shaped strata behind
  them.
- Fixed the 0.10.6 `analyze_diff` performance regression on Rust workspaces:
  reference resolution rebuilt a whole-file lexical scope index for every
  occurrence it inspected, so review-sized Rust diffs no longer completed
  within practical time budgets. The index is now memoized per distinct source,
  and both diff endpoints share the memo.
- Extended that per-occurrence rebuild fix across the other languages'
  reference resolution: the per-file enclosing-class index is now built at
  most once per request instead of once per occurrence (previously rebuilt
  inside per-import and per-preceding-binding loops in Scala, and per
  occurrence in C#, PHP, and C++), whole-file re-parses during Java, Kotlin,
  Go, and PHP resolution are memoized per distinct source, Scala's bulk
  call-site fast path now reuses the shared lookup and import context instead
  of rebuilding them per occurrence, and C# memoizes its per-file and
  workspace `using` namespace sets. This addresses the corresponding
  `scan_usages`, `dead_code_smells`, and `analyze_diff` slowdowns on
  non-Rust workspaces.
- A one-shot `--tool` run now detects that its parent process died, cancels
  the in-flight analysis, and exits, instead of surviving as an orphan
  consuming a full core after the caller's timeout kill.
- RMCP response delivery now remains ordered through the transport timing
  barrier, so a later response cannot finish its measured boundary while an
  earlier delivery is still pending. This removes intermittent incomplete
  timing profiles from otherwise successful benchmark runs.
- Bound persisted workspace queries to immutable worktree revisions, preserving
  retained-analyzer results across concurrent worktree publication and avoiding
  large temporary candidate tables during Java reverse-reference analysis.
- Recognized structured JavaScript and TypeScript test declarations, ESLint
  `RuleTester` suites, and Node-style `test-*.js` runners without classifying
  ordinary production calls such as `emit(...)` as tests. `blast_radius` now
  includes those changed and importing tests without fabricating production
  file scopes from test-like source substrings.
- Included Java same-package dependencies and framework-specific `*TestCase`
  subclasses in file-level blast-radius evidence, including type names used as
  structured static/value qualifiers.
- Replaced Scala file-graph definition prefetch with bulk structured import,
  export, and same-package resolution, avoiding cold historical timeouts
  without treating every file in one package as a dependency.
- Python call binding now handles a method invoked on a call result when the
  receiver's return type proves the target, so calls such as
  `make_store().put(key)` bind receiver, positional, and defaulted formals
  without falling back to `receiver_binding_unsupported`. Unresolved and
  spread-argument cases retain their explicit incomplete outcomes.

## [0.10.6] - 2026-08-25

### Added

- Added the `blast_radius` slopcop MCP/CLI and Python-client tool, which maps
  diff endpoints to changed callables and compact affected-test scopes using
  structured file-import evidence with explicit partial-result states.
- Shipped standard-library procedure-summary packs for three new languages:
  Rust (`bifrost.rust-std-golden-summaries`), JavaScript, and TypeScript
  (`bifrost.javascript-golden-summaries`, `bifrost.typescript-golden-summaries`),
  joining the existing JDK and CPython golden packs so every policy-pack
  language carries stdlib taint-flow summaries.
- Rust, JavaScript, and TypeScript call sites now publish bindable external
  identities: Rust `::`-qualified and `use`-imported callees, JS/TS
  module-bound callees (`path.join` after an import or `require`), and JS/TS
  runtime globals (`JSON.parse`, `Buffer.from`) can all bind authored
  procedure summaries under `require-model` taint policies.
- Golden summary packs can activate language-intrinsically for ecosystems
  without toolchain version evidence (cargo, npm).
- Added configurable forward, backward, and automatic direction planning for
  value-flow, taint, and typestate analyses, with selection reasons and work
  estimates.
- Added bounded near-miss ranking to policy explanations in the CLI and MCP,
  helping authors understand why an expected policy match was not produced.
- Made the standalone `bifrost-policy-scan` action publishable through the
  GitHub Actions Marketplace.

### Changed

- Made compatible discovered semantic packs activate by default across CLI,
  MCP, and LSP policy hosts, with one workspace configuration and attributable
  activation state in policy reports; an explicit empty ecosystem list
  disables ambient activation without fabricating external declarations.
- Split flow solvers and RQL execution into dedicated public crates, reducing
  analyzer coupling while preserving the facade query API and wire formats.
- Made reusable flow caches explicitly owned by each logical workspace so MCP,
  LSP, runtime, and policy evaluation retain them across analyzer replacement.
- Accelerated definition navigation and path-scoped Java caller scans with
  targeted, bounded relational queries.
- Made `BIFROST_PARALLELISM` consistently cap analyzer, usage-scan, and
  semantic vector-scan worker pools for batch consumers.
- GitHub Releases now use this curated version entry as their release notes
  instead of generating an incomplete list from projected pull requests.
- Rust `Self` is no longer reported as a textual type reference to its nominal
  owner. It still resolves associated members, return types, and constructors
  inside an `impl`, but rename and reference results list only explicit
  nominal-type tokens.
- Scala find-usages of a base method no longer reports statically concrete
  calls made through a subtype receiver; the overriding declaration is still
  reported, so the family stays reachable in one hop. Case-class `copy` now
  navigates to the case class itself while still carrying the generated-member
  provenance that names the rule which produced it.
- C# references to a `using` alias navigate to the written alias binder,
  matching Roslyn go-to-definition. An alias whose target the workspace does
  not index still reports the unresolvable import boundary rather than
  resolving to a dead end.

### Fixed

- Recovered MCP tool calls from stale analyzer snapshots after workspace
  changes instead of returning a persistent store error.
- Restored bounded Kotlin constructor usage scans by avoiding unnecessary
  polymorphic candidate expansion.
- Fixed `analyze_diff` context expansion so changed symbols retain the
  workspace-qualified names and newly referenced declarations are reported.
- Reduced repeated `go.mod` discovery in large multi-module Go workspaces by
  memoizing nearest-module resolution for sibling files.
- Made every symbol spelling emitted by file summaries resolve back to its
  declaration, including dollar-prefixed JavaScript names, Scala companions,
  and basename-qualified C/C++ selectors.
- Included the sigil in static PHP property usage ranges.
- Rejected a malformed `run_policy` suppression document during request
  preparation, returning one bounded unreliable report instead of spending
  workspace readiness and analyzer admission before failing.
- Reported an orphaned policy suppression as its own structured cause with
  re-key candidates, instead of mislabelling it as a finding at or above the
  `fail-on` threshold. A scan run with `--fail-on never` no longer reports
  threshold findings it did not have.

## [0.10.5] - 2026-08-21

### Added

- Expanded RQL and policy analysis with callable visibility and parameter-type
  predicates, relational effects, call bindings, generic flow obligations, and
  explanations for retained flow and taint evidence.
- Added named argument-port binding for flow and taint endpoints, so policies
  can address formal parameters without depending on argument position.
- Made orphaned suppression records visible, repairable, and enforceable in
  policy gates.

### Changed

- Reduced cold navigation and usage-scan work, coordinated persisted analyzer
  startup, and avoided blocking extension workspace opens on cache rewrites.
- Improved TypeScript inherited and union receiver resolution, C++ qualified
  occurrence and alias identity, C# semantic identity, and structured usage-kind
  classification across language adapters.
- Made release tags self-describing for artifact discovery and stopped shipping
  superseded GPLv3 and LGPLv3 license texts.

## [0.10.4] - 2026-08-19

### Added

- Added the DeepSeek Harness plugin bundle for using Bifrost code intelligence
  from DSH.

### Changed

- Improved Scala resolution for type projections, nested objects, wildcard
  singleton imports, and cross-build replica families.
- Improved C# qualified nested-type lookup, C++ declaration/body identity, PHP
  dynamic receiver handling, and PHP property ranges, including the sigil.
- Automated synchronization of qualified launcher metadata so managed clients
  receive checksums for the artifacts that were actually released.

## [0.10.3] - 2026-08-18

### Added

- Added official MCP conformance and wire-schema validation, including output
  schemas for the first stable tool set and negotiation of the existing
  `value_dependence` capability.
- Shipped the first standard-library procedure-summary packs for the JDK and
  CPython.
- Promoted the refined loop-invariance check into the built-in
  `bifrost.code-smells` policy pack.

### Changed

- Made `scan_usages` duration limits and analyzer store or workspace-listing
  failures explicit instead of silently returning incomplete empty results.
- Improved Java try/catch flow, C and C++ reference resolution, and Rust usage
  ownership and visibility.
- Reworked release qualification and artifact promotion so interrupted releases
  can resume from one immutable, verified bundle.

## [0.10.2] - 2026-08-17

### Added

- Added a native Codex Agent Plugin adapter, Codex marketplace metadata, and a
  post-release consumer smoke test for the published agent bundle.

### Changed

- Tightened the open-core projection to publish only explicitly reviewed paths
  and fixtures, while keeping the projected package, launcher, and release
  recovery flow self-contained.
- Fixed launcher handling when a compatible release series is already open.

## [0.10.1] - 2026-08-15

### Fixed

- Corrected C++ resolution for macro-displaced callable names, template-method
  callable fields, templated fragment aliases, and free-function receiver return
  precedence.

## [0.10.0] - 2026-08-15

### Changed

- Began the public open-core release line under Apache-2.0, with public source,
  crates, Python packages, CLI archives, editor support, and agent integrations
  released from one qualified public tag.
- Added practical Apache-2.0 guidance for research, internal use, redistribution,
  embedding, modification, and proprietary products.
- Made public policy scans and release validation self-contained in projected
  checkouts.

## [0.9.5] - 2026-08-14

### Added

- Added a stable extension SDK boundary with reproducible extension bundles,
  bounded semantic relation snapshots, generic observation mapping, typed
  control dependence, and bounded source-backed value dependence.

### Changed

- Improved Go promoted-method and container-owner resolution; Python nested
  module, annotation, and rebinding lookup; PHP factory receivers; C# aliases
  and default values; and JavaScript and TypeScript lexical identity.
- Restored and optimized Rust usage candidate discovery.
- Fixed VS Code managed-binary background upgrades and removed repeated
  observation-mapping work.

[0.10.6]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.6
[0.10.5]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.5
[0.10.4]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.4
[0.10.3]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.3
[0.10.2]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.2
[0.10.1]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.1
[0.10.0]: https://github.com/BrokkAi/bifrost/releases/tag/v0.10.0
[0.9.5]: https://github.com/BrokkAi/bifrost/releases/tag/v0.9.5
