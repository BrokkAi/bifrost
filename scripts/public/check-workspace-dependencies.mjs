#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const HARNESSES = "brokk-bifrost-harnesses";
const FACADE = "brokk-bifrost";
const CORE = "brokk-bifrost-core";
const CPP = "brokk-bifrost-cpp";
const CSHARP = "brokk-bifrost-csharp";
const GO = "brokk-bifrost-go";
const JS_TS = "brokk-bifrost-js-ts";
const JVM = "brokk-bifrost-jvm";
const PHP = "brokk-bifrost-php";
const PYTHON = "brokk-bifrost-python";
const RUBY = "brokk-bifrost-ruby";
const RUST = "brokk-bifrost-rust";
const SEMANTIC_API = "brokk-bifrost-semantic-api";
const SEMANTIC = "brokk-bifrost-semantic";
const SEMANTIC_MODEL = "brokk-bifrost-semantic-model";
const JVM_ANALYSIS = "brokk-bifrost-jvm-analysis";
const STORE_API = "brokk-bifrost-store-api";
const RESOLUTION_API = "brokk-bifrost-resolution-api";
const RESOLUTION = "brokk-bifrost-resolution";
const STORE = "brokk-bifrost-store";
const ANALYSIS = "brokk-bifrost-analysis";
const RUST_ANALYSIS = "brokk-bifrost-rust-analysis";
const GO_ANALYSIS = "brokk-bifrost-go-analysis";
const PYTHON_ANALYSIS = "brokk-bifrost-python-analysis";
const CSHARP_ANALYSIS = "brokk-bifrost-csharp-analysis";
const PHP_ANALYSIS = "brokk-bifrost-php-analysis";
const CPP_ANALYSIS = "brokk-bifrost-cpp-analysis";
const JS_TS_ANALYSIS = "brokk-bifrost-js-ts-analysis";
const RUBY_ANALYSIS = "brokk-bifrost-ruby-analysis";
const LANGUAGE_REGISTRY = "brokk-bifrost-language-registry";
const TOOLS = "brokk-bifrost-tools";
const FLOW_API = "brokk-bifrost-flow-api";
const FLOW_LIB = "brokk-bifrost-flow-lib";
const FLOW = "brokk-bifrost-flow";
const RQL_API = "brokk-bifrost-rql-api";
const RQL = "brokk-bifrost-rql";
const POLICY_API = "brokk-bifrost-policy-api";
const POLICY = "brokk-bifrost-policy";
const RUNTIME = "brokk-bifrost-runtime";
const MCP = "brokk-bifrost-mcp";
const SEMANTIC_PACKS = "brokk-bifrost-semantic-packs";
const TEST_MACROS = "brokk-bifrost-test-macros";
const WORKSPACE_HACK = "workspace-hack";
const PYTHON_EXT = "brokk-bifrost-python-ext";

const EXPECTED_MEMBERS = new Set([
  HARNESSES,
  PYTHON_EXT,
  FACADE,
  CORE,
  CPP,
  CSHARP,
  GO,
  JS_TS,
  JVM,
  PHP,
  PYTHON,
  RUBY,
  RUST,
  SEMANTIC,
  SEMANTIC_API,
  SEMANTIC_MODEL,
  STORE_API,
  RESOLUTION_API,
  RESOLUTION,
  STORE,
  ANALYSIS,
  JVM_ANALYSIS,
  GO_ANALYSIS,
  RUST_ANALYSIS,
  PYTHON_ANALYSIS,
  CSHARP_ANALYSIS,
  PHP_ANALYSIS,
  CPP_ANALYSIS,
  RUBY_ANALYSIS,
  JS_TS_ANALYSIS,
  LANGUAGE_REGISTRY,
  TOOLS,
  FLOW_API,
  FLOW_LIB,
  RQL_API,
  FLOW,
  RQL,
  POLICY_API,
  POLICY,
  RUNTIME,
  MCP,
  SEMANTIC_PACKS,
  TEST_MACROS,
  WORKSPACE_HACK,
]);
// Core is the bottom of the graph. Language knowledge crates depend on core
// alone; the shared analysis engine sits above those crates. Extracted language
// implementation crates (such as ruby-analysis) sit ABOVE the engine and depend
// on it plus their own knowledge crate. The language registry assembles the implementations.
// Flow owns solvers above analysis; RQL owns query execution above flow; policy
// composes analysis, flow and RQL. JVM and JS/TS each share a knowledge crate
// because their languages share a source realm and analyzer configuration.
const ALLOWED_WORKSPACE_DEPENDENCIES = new Map([
  [HARNESSES, new Set([FACADE, STORE, CPP_ANALYSIS, PYTHON_ANALYSIS, CSHARP_ANALYSIS, TOOLS, ANALYSIS, MCP])],
  [PYTHON_EXT, new Set([FACADE])],
  [LANGUAGE_REGISTRY, new Set([CORE, RESOLUTION, ANALYSIS, CPP_ANALYSIS, CSHARP_ANALYSIS, GO_ANALYSIS, JS_TS_ANALYSIS, JVM_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, RUST_ANALYSIS])],
  // Language implementations own solver applicability; tools assembles its registry.
  [JVM_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, ANALYSIS, RESOLUTION, JVM])],
  [STORE_API, new Set([CORE, SEMANTIC_API])],
  // The resolution engine is a compilation boundary between store-api and both
  // the store and analysis: it holds the storage-independent engine, so it may
  // consume the language crates' intrinsic tables but never SQL or the store.
  [RESOLUTION_API, new Set([CORE, SEMANTIC, SEMANTIC_MODEL, STORE_API, GO, JVM, PYTHON, RUST])],
  [RESOLUTION, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, STORE_API, RESOLUTION_API, GO, JVM, PYTHON, RUST])],
  [STORE, new Set([
    SEMANTIC_MODEL,
    CORE,
    SEMANTIC,
    STORE_API,
    RESOLUTION_API,
    RESOLUTION,
    "brokk-bifrost-cpp",
    "brokk-bifrost-csharp",
    "brokk-bifrost-go",
    "brokk-bifrost-js-ts",
    "brokk-bifrost-jvm",
    "brokk-bifrost-php",
    "brokk-bifrost-python",
    "brokk-bifrost-ruby",
    "brokk-bifrost-rust",
  ])],
  [CORE, new Set()],
  [CPP, new Set([CORE])],
  [CSHARP, new Set([CORE])],
  [GO, new Set([CORE])],
  [JS_TS, new Set([CORE])],
  [JVM, new Set([CORE])],
  [PHP, new Set([CORE])],
  [PYTHON, new Set([CORE])],
  [RUBY, new Set([CORE])],
  [RUST, new Set([CORE])],
  [SEMANTIC_API, new Set([CORE])],
  [SEMANTIC, new Set([CORE, SEMANTIC_API])],
  [SEMANTIC_MODEL, new Set([CORE, SEMANTIC_API, STORE_API])],
  [ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, STORE_API, RESOLUTION_API, CPP, CSHARP, GO, JS_TS, JVM, PHP, PYTHON, RUBY, RUST])],
  [GO_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, ANALYSIS, RESOLUTION, GO])],
  [CPP_ANALYSIS, new Set([CORE, ANALYSIS, CPP])],
  [CSHARP_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, ANALYSIS, CSHARP, SEMANTIC])],
  [PYTHON_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, ANALYSIS, RESOLUTION, PYTHON])],
  [PHP_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, ANALYSIS, PHP])],
  [RUBY_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, ANALYSIS, RUBY])],
  [JS_TS_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, ANALYSIS, JS_TS])],
  [TOOLS, new Set([SEMANTIC_MODEL, CORE, ANALYSIS, STORE, CPP, GO, PHP, PYTHON, RUST])],
  [RQL_API, new Set([CORE, ANALYSIS, FLOW_API, FLOW_LIB])],
  [FLOW_API, new Set([CORE, ANALYSIS])],
  [FLOW_LIB, new Set([CORE, ANALYSIS, FLOW_API])],
  [FLOW, new Set([CORE, ANALYSIS, FLOW_API, FLOW_LIB])],
  // Query execution uses the C++, C#, Python, JVM and JS/TS crates' structured
  // grammar hooks. C# XML documentation rules reuse the documentation and
  // syntax hooks; JS/TS property rules reuse the syntax and TypeScript object
  // helpers; these language crates remain below analysis and depend on core.
  // Ecosystem version grammars and constants (npm, NuGet, Go, RubyGems,
  // Composer, Maven, Cargo) come from the Go, PHP, Ruby, Rust, JVM, C# and JS/TS
  // knowledge crates. Query execution depends on no language
  // analysis implementation; those analyzers are development dependencies and
  // reach RQL through shared language-support hooks. Shared query site
  // vocabulary comes from analysis.
  [RQL, new Set([RQL_API, CORE, ANALYSIS, FLOW_API, FLOW_LIB, CPP, CSHARP, GO, PHP, PYTHON, RUBY, RUST, JVM, JS_TS])],
  // Policy findings carry core's shared typed omission count through their
  // report boundary, so policy reads the value directly instead of through a
  // re-export. Git revision inputs come from analysis.
  [POLICY_API, new Set([CORE, ANALYSIS, FLOW_API, FLOW_LIB, RQL_API])],
  [POLICY, new Set([POLICY_API, CORE, ANALYSIS, FLOW_API, FLOW_LIB, RQL_API])],
  [SEMANTIC_PACKS, new Set([RUST_ANALYSIS, GO_ANALYSIS, ANALYSIS, CSHARP_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, JS_TS_ANALYSIS, FLOW, JVM_ANALYSIS])],
  // Runtime links the complete language-support tables from the language registry, and the store
  // that defines the resolution-api store seams, so standalone extension consumers do not fail to
  // link without depending on tools or the facade (#17738).
  [RUNTIME, new Set([ANALYSIS, FLOW_LIB, POLICY_API, RQL_API, LANGUAGE_REGISTRY, STORE])],
  // The MCP service owns the warm process's core retention budget and passes
  // it to every workspace build.
  [MCP, new Set([LANGUAGE_REGISTRY, CORE, TOOLS, ANALYSIS, FLOW_API, FLOW_LIB, POLICY_API, RUNTIME, RQL_API])],
  [FACADE, new Set([STORE, LANGUAGE_REGISTRY, RUST_ANALYSIS, GO_ANALYSIS, TOOLS, ANALYSIS, CPP_ANALYSIS, CSHARP_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, JS_TS_ANALYSIS, FLOW, POLICY, RUNTIME, MCP, SEMANTIC_PACKS, RQL, JVM_ANALYSIS])],
  [RUST_ANALYSIS, new Set([SEMANTIC_MODEL, CORE, SEMANTIC, ANALYSIS, RESOLUTION, RUST])],
]);
// The private facade integration suites exercise parser, identity,
// whole-graph cache and policy-binding contracts directly. These edges are
// permitted only for tests, never production or builds.
const ALLOWED_DEVELOPMENT_DEPENDENCIES = new Map([
  [HARNESSES, new Set([RUST_ANALYSIS, GO_ANALYSIS, CORE, CPP, JVM, CSHARP, RUST, JS_TS, LANGUAGE_REGISTRY, FLOW, POLICY, RQL])],
  [JVM_ANALYSIS, new Set([PYTHON, STORE])],
  [GO_ANALYSIS, new Set([JVM, STORE])],
  [SEMANTIC, new Set([CPP, CSHARP, GO, JS_TS, JVM, PHP, PYTHON, RUBY, RUST])],
  [SEMANTIC_MODEL, new Set([CPP, CSHARP, GO, JS_TS, JVM, PHP, PYTHON, RUBY, RUST])],
  [LANGUAGE_REGISTRY, new Set([CORE])],
  [MCP, new Set([LANGUAGE_REGISTRY, GO_ANALYSIS, FLOW, POLICY, RQL])],
  [TOOLS, new Set([LANGUAGE_REGISTRY, CPP_ANALYSIS, CSHARP_ANALYSIS, GO_ANALYSIS, JS_TS_ANALYSIS, JVM_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, RUST_ANALYSIS, CSHARP, JS_TS, SEMANTIC, RUBY, JVM])],
  [FLOW, new Set([LANGUAGE_REGISTRY, TOOLS])],
  [FLOW_LIB, new Set([TOOLS, LANGUAGE_REGISTRY])],
  [RUNTIME, new Set([LANGUAGE_REGISTRY, TOOLS, FLOW, POLICY, RQL])],
  [SEMANTIC_PACKS, new Set([GO_ANALYSIS, LANGUAGE_REGISTRY, TOOLS, JS_TS_ANALYSIS, JVM_ANALYSIS])],
  // RQL analyzer tests link the host language registry.
  [RQL, new Set([FLOW, RUST_ANALYSIS, CPP_ANALYSIS, CSHARP_ANALYSIS, GO_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, JS_TS_ANALYSIS, JVM_ANALYSIS, LANGUAGE_REGISTRY, TOOLS])],
  // API unit-test binaries link analysis and semantic objects that reference
  // the language-registry seams. MSVC fails on such a reference in any loaded
  // object, so each links the registry that defines them.
  [RQL_API, new Set([LANGUAGE_REGISTRY])],
  [FLOW_API, new Set([LANGUAGE_REGISTRY])],
  [POLICY_API, new Set([LANGUAGE_REGISTRY])],
  // The native Rust read-invalidation regression exercises tool definitions.
  [POLICY, new Set([RQL, FLOW, RUST_ANALYSIS, CPP_ANALYSIS, PYTHON_ANALYSIS, JS_TS_ANALYSIS, JVM_ANALYSIS, LANGUAGE_REGISTRY, TOOLS])],
  [FACADE, new Set([HARNESSES, LANGUAGE_REGISTRY, CORE, CSHARP, JS_TS, JVM, RUST, RESOLUTION, FLOW_API, JS_TS_ANALYSIS, JVM_ANALYSIS])],
  [ANALYSIS, new Set([STORE, RESOLUTION])],
  [RUST_ANALYSIS, new Set([STORE])],
  // Language analysis unit tests build concrete stores directly. The store
  // stays out of their production graph so the analyzer-store alias can move
  // behind dyn contracts without these crates depending on it.
  [CPP_ANALYSIS, new Set([STORE])],
  [CSHARP_ANALYSIS, new Set([STORE])],
  [PYTHON_ANALYSIS, new Set([STORE])],
]);
// Optional production edges for feature-gated binaries. Only the language registry defines the
// complete language table the engine links by symbol, and analysis no longer
// carries the store provider in its non-test graph, so the release-tooling
// `bifrost-semantic-pack` binary needs both; normal library builds must not.
// Offline catalog authoring uses the owning policy registry and RQL canonical
// encoder behind release-tooling, so generated catalogs obey the product schema.
const ALLOWED_OPTIONAL_DEPENDENCIES = new Map([
  // Store is optional behind test-support so normal analysis builds run in parallel.
  [ANALYSIS, new Set([STORE, RESOLUTION])],
  [RUNTIME, new Set([FLOW, POLICY, RQL])],
  [MCP, new Set([FLOW, POLICY, RQL])],
  [SEMANTIC_PACKS, new Set([STORE, LANGUAGE_REGISTRY, POLICY, RQL])],
]);
const REQUIRED_WORKSPACE_DEPENDENCIES = new Map([
  [HARNESSES, new Set([FACADE])],
  [PYTHON_EXT, new Set([FACADE])],
  [LANGUAGE_REGISTRY, new Set([CORE, ANALYSIS, CPP_ANALYSIS, CSHARP_ANALYSIS, GO_ANALYSIS, JS_TS_ANALYSIS, JVM_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, RUST_ANALYSIS])],
  [JVM_ANALYSIS, new Set([CORE, ANALYSIS, JVM])],
  [STORE_API, new Set([CORE, SEMANTIC_API])],
  [RESOLUTION_API, new Set([CORE, SEMANTIC, STORE_API])],
  [RESOLUTION, new Set([CORE, SEMANTIC, STORE_API, RESOLUTION_API])],
  [STORE, new Set([STORE_API, RESOLUTION])],
  [CORE, new Set()],
  [CPP, new Set([CORE])],
  [CSHARP, new Set([CORE])],
  [GO, new Set([CORE])],
  [JS_TS, new Set([CORE])],
  [JVM, new Set([CORE])],
  [PHP, new Set([CORE])],
  [PYTHON, new Set([CORE])],
  [RUBY, new Set([CORE])],
  [RUST, new Set([CORE])],
  [SEMANTIC_API, new Set([CORE])],
  [SEMANTIC, new Set([CORE, SEMANTIC_API])],
  [SEMANTIC_MODEL, new Set([CORE, SEMANTIC_API, STORE_API])],
  [ANALYSIS, new Set([CORE, SEMANTIC, STORE_API, RESOLUTION_API, STORE, CPP, CSHARP, GO, JS_TS, JVM, PHP, PYTHON, RUBY, RUST])],
  [GO_ANALYSIS, new Set([CORE, SEMANTIC, ANALYSIS, RESOLUTION, GO])],
  [CPP_ANALYSIS, new Set([CORE, ANALYSIS, CPP])],
  [CSHARP_ANALYSIS, new Set([CORE, ANALYSIS, CSHARP])],
  [PHP_ANALYSIS, new Set([CORE, SEMANTIC, ANALYSIS, PHP])],
  [PYTHON_ANALYSIS, new Set([CORE, ANALYSIS, RESOLUTION, PYTHON])],
  [RUBY_ANALYSIS, new Set([CORE, ANALYSIS, RUBY])],
  [JS_TS_ANALYSIS, new Set([CORE, SEMANTIC, ANALYSIS, JS_TS])],
  [TOOLS, new Set([ANALYSIS, STORE])],
  [RQL_API, new Set([CORE, ANALYSIS, FLOW_API, FLOW_LIB])],
  [FLOW_API, new Set([CORE, ANALYSIS])],
  [FLOW_LIB, new Set([CORE, ANALYSIS, FLOW_API])],
  [FLOW, new Set([CORE, ANALYSIS, FLOW_API, FLOW_LIB])],
  [RQL, new Set([RQL_API, CORE, ANALYSIS, FLOW_API, FLOW_LIB])],
  [POLICY_API, new Set([CORE, ANALYSIS, FLOW_API, FLOW_LIB, RQL_API])],
  [POLICY, new Set([POLICY_API, ANALYSIS, FLOW_API, FLOW_LIB, RQL_API])],
  [SEMANTIC_PACKS, new Set([RUST_ANALYSIS, GO_ANALYSIS, ANALYSIS, CSHARP_ANALYSIS, PHP_ANALYSIS, PYTHON_ANALYSIS, RUBY_ANALYSIS, JS_TS_ANALYSIS, FLOW, JVM_ANALYSIS])],
  // Runtime links the complete language-support tables from the language registry, and the store
  // that defines the resolution-api store seams, so standalone extension consumers do not fail to
  // link without depending on tools or the facade (#17738).
  [RUNTIME, new Set([ANALYSIS, FLOW_LIB, POLICY_API, RQL_API, LANGUAGE_REGISTRY, STORE])],
  [MCP, new Set([LANGUAGE_REGISTRY, ANALYSIS, FLOW_API, FLOW_LIB, POLICY_API, RUNTIME, RQL_API])],
  [FACADE, new Set()],
  [RUST_ANALYSIS, new Set([CORE, SEMANTIC, ANALYSIS, RESOLUTION, RUST])],
]);
const FORBIDDEN_EXTERNAL_DEPENDENCIES = new Map([
  // Model and tokenizer dependencies remain prohibited in low-level crates.
  // Core inherits the same ban: it is below analysis, so anything forbidden
  // there is worse here.
  [
    CORE,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    RESOLUTION_API,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq", "rusqlite", "git2"]),
  ],
  [
    RESOLUTION,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq", "rusqlite", "git2"]),
  ],
  [
    CPP,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    CSHARP,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    GO,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    JS_TS,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    JVM,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    PHP,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    PYTHON,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    RUBY,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    RUST,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    SEMANTIC,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    ANALYSIS,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    RQL_API,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    FLOW_API,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    FLOW_LIB,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [
    FLOW,
    new Set(["lsp-server", "lsp-types", "pyo3", "hf-hub", "tokenizers", "fastrq"]),
  ],
  [RQL, new Set(["lsp-server", "lsp-types", "pyo3"])],
  [POLICY, new Set(["lsp-server", "lsp-types", "pyo3"])],
  [SEMANTIC_PACKS, new Set(["lsp-server", "lsp-types", "pyo3"])],
  [RUNTIME, new Set(["lsp-server", "lsp-types", "pyo3"])],
  [MCP, new Set(["lsp-server", "lsp-types", "pyo3"])],
  [FACADE, new Set()],
]);

// Production checks seal-time store consistency on a sample of blobs; builds
// with brokk-bifrost-core/test-support check every blob. `cfg(test)` does not
// reach dependencies, so a crate whose tests can write store seals must enable
// that feature through one of its dependencies, or its tests sample silently.
const SEAL_WRITING_DEPENDENCIES = new Set([STORE, ANALYSIS, SEMANTIC]);
const CORE_TEST_SUPPORT = "test-support";

function sorted(values) {
  return [...values].sort();
}

// Follows Cargo feature entries (`feature`, `dependency/feature`,
// `dependency?/feature`; `dep:` only activates the dependency) from one
// workspace package's feature to core's test-support feature. A weak
// `dependency?/feature` entry counts only for a required dependency: deciding
// whether something else enables an optional one needs full feature resolution.
function featureReachesCoreTestSupport(membersByName, packageName, feature, visited = new Set()) {
  if (packageName === CORE) {
    return feature === CORE_TEST_SUPPORT;
  }
  const key = `${packageName}/${feature}`;
  const pkg = membersByName.get(packageName);
  if (visited.has(key) || !pkg) {
    return false;
  }
  visited.add(key);
  for (const entry of pkg.features[feature] ?? []) {
    if (entry.startsWith("dep:")) {
      continue;
    }
    const slash = entry.indexOf("/");
    if (slash < 0) {
      if (featureReachesCoreTestSupport(membersByName, packageName, entry, visited)) {
        return true;
      }
      continue;
    }
    const weak = entry[slash - 1] === "?";
    const local = entry.slice(0, weak ? slash - 1 : slash);
    const target = pkg.dependencies.find((dependency) => (dependency.rename ?? dependency.name) === local);
    if (target && !(weak && target.optional) && featureReachesCoreTestSupport(membersByName, target.name, entry.slice(slash + 1), visited)) {
      return true;
    }
  }
  return false;
}

// Cargo unifies features across normal and development edges, so any edge counts.
function enablesCoreTestSupport(membersByName, pkg) {
  return pkg.dependencies
    .some((dependency) => [
      ...dependency.features,
      ...(dependency.uses_default_features ? ["default"] : []),
    ].some((feature) => featureReachesCoreTestSupport(membersByName, dependency.name, feature)));
}

// The feature names that turn on `target`, including `default` and any feature
// that forwards one of them. A dependency declaration can name these directly,
// and a workspace package's own feature table can forward them to the
// dependency, so both forms need the closure rather than one literal name.
function featuresImplying(features, target) {
  const closure = new Set([target]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const [feature, entries] of Object.entries(features ?? {})) {
      if (closure.has(feature)) {
        continue;
      }
      const enablesClosure = entries.some((entry) =>
        !entry.startsWith("dep:") && !entry.includes("/") && closure.has(entry),
      );
      if (enablesClosure) {
        closure.add(feature);
        changed = true;
      }
    }
  }
  return closure;
}

export function validateWorkspaceGraph(metadata) {
  const packagesById = new Map(metadata.packages.map((pkg) => [pkg.id, pkg]));
  const members = metadata.workspace_members.map((id) => packagesById.get(id)).filter(Boolean);
  const membersByName = new Map(members.map((pkg) => [pkg.name, pkg]));
  const memberNames = new Set(membersByName.keys());
  // MCP's optional backends are a property of its own feature table, not just
  // of a consumer's dependency declaration: `default` and any forwarding
  // feature reach `standalone-backends` the same way (#16581).
  const mcpStandaloneFeatures = featuresImplying(
    membersByName.get(MCP)?.features,
    "standalone-backends",
  );
  const errors = [];

  // Inspect resolved registry dependencies too: the retired upstream host may
  // return transitively even when it is no longer a workspace member.
  for (const pkg of metadata.packages) {
    if (pkg.name === "brokk-bifrost-lsp") {
      errors.push(`engine dependency graph contains retired upstream host ${pkg.id}`);
    }
  }

  for (const missing of sorted([...EXPECTED_MEMBERS].filter((name) => !memberNames.has(name)))) {
    errors.push(`missing workspace package ${missing}`);
  }
  for (const unexpected of sorted([...memberNames].filter((name) => !EXPECTED_MEMBERS.has(name)))) {
    errors.push(`unexpected workspace package ${unexpected}`);
  }

  const facade = members.find((pkg) => pkg.name === FACADE);
  if (!facade) {
    return errors;
  }

  for (const pkg of members) {
    if (pkg.name === WORKSPACE_HACK) {
      if (!Array.isArray(pkg.publish) || pkg.publish.length !== 0) {
        errors.push("workspace-hack must remain unpublished");
      }
      const forbidden = new Set([...FORBIDDEN_EXTERNAL_DEPENDENCIES.values()].flatMap(values => [...values]));
      for (const dependency of pkg.dependencies) {
        if (dependency.source === null || forbidden.has(dependency.name)) {
          errors.push(`workspace-hack must not depend on ${dependency.name}`);
        }
      }
      continue;
    }
    const unpublished = Array.isArray(pkg.publish) && pkg.publish.length === 0;
    if ([PYTHON_EXT, HARNESSES].includes(pkg.name) && !unpublished) {
      errors.push(`${pkg.name} must remain unpublished`);
    }
    if (pkg.version !== facade.version) {
      errors.push(
        `${pkg.name} version ${pkg.version} does not match facade version ${facade.version}`,
      );
    }

    const allowed = ALLOWED_WORKSPACE_DEPENDENCIES.get(pkg.name) ?? new Set();
    const required = REQUIRED_WORKSPACE_DEPENDENCIES.get(pkg.name) ?? new Set();
    const forbiddenExternal = FORBIDDEN_EXTERNAL_DEPENDENCIES.get(pkg.name) ?? new Set();
    const workspaceDependencies = new Set(
      pkg.dependencies
        .filter((dependency) => dependency.name !== POLICY_API || (dependency.kind == null && !dependency.optional))
        .map((dependency) => dependency.name)
        .filter((name) => EXPECTED_MEMBERS.has(name)),
    );
    const missingDependencies = [...required].filter(
      (name) => !workspaceDependencies.has(name),
    );
    for (const missing of sorted(missingDependencies)) {
      errors.push(`${pkg.name} must depend on workspace package ${missing}`);
    }
    if ([RESOLUTION, ANALYSIS].includes(pkg.name) && workspaceDependencies.has(RESOLUTION_API) &&
        !pkg.dependencies.some((dependency) => dependency.name === RESOLUTION_API && dependency.kind == null && !dependency.optional)) {
      errors.push(`${pkg.name} must have a required normal dependency on ${RESOLUTION_API}`);
    }
    const sealWriting = sorted(new Set(pkg.dependencies
      .map((dependency) => dependency.name)
      .filter((name) => SEAL_WRITING_DEPENDENCIES.has(name))));
    if (sealWriting.length > 0 && !enablesCoreTestSupport(membersByName, pkg)) {
      errors.push(
        `${pkg.name} depends on ${sealWriting.join(", ")} but no dependency enables ${CORE}/${CORE_TEST_SUPPORT}; its tests would validate only sampled store seals`,
      );
    }
    // A consumer can reach MCP's backends through its own feature table, not
    // only through the dependency declaration: `mcp/standalone-backends`,
    // `mcp?/default`, or `dep:mcp` on a declaration that already enables one
    // of them. Resolve the local dependency name (which may be renamed) and
    // reject every form.
    for (const [feature, entries] of Object.entries(pkg.features ?? {})) {
      for (const entry of entries) {
        const slash = entry.indexOf("/");
        if (slash >= 0) {
          const weak = entry[slash - 1] === "?";
          const local = entry.slice(0, weak ? slash - 1 : slash);
          const forwarded = entry.slice(slash + 1);
          const target = pkg.dependencies.find(
            (candidate) => candidate.name === MCP && (candidate.rename ?? candidate.name) === local,
          );
          if (target && mcpStandaloneFeatures.has(forwarded)) {
            errors.push(`${pkg.name} feature ${feature} must not enable ${MCP}/${forwarded}`);
          }
          continue;
        }
        if (!entry.startsWith("dep:")) {
          continue;
        }
        const local = entry.slice("dep:".length);
        const target = pkg.dependencies.find(
          (candidate) => candidate.name === MCP && (candidate.rename ?? candidate.name) === local,
        );
        const activatesBackends = target && (
          target.uses_default_features !== false ||
          target.features.some((name) => mcpStandaloneFeatures.has(name))
        );
        if (activatesBackends) {
          errors.push(`${pkg.name} feature ${feature} activates ${MCP} with standalone-backends`);
        }
      }
    }
    for (const dependency of pkg.dependencies) {
      if (dependency.name === WORKSPACE_HACK) {
        if (dependency.kind != null || dependency.optional || dependency.source !== null || dependency.req !== "*") {
          errors.push(`${pkg.name} dependency on workspace-hack must be a required path-only normal dependency`);
        }
        continue;
      }
      if (
        dependency.name === TEST_MACROS &&
        (dependency.kind !== "dev" || dependency.req !== "*" || dependency.source !== null)
      ) {
        errors.push(
          `${pkg.name} dependency on ${TEST_MACROS} must be a path-only development dependency`,
        );
        continue;
      }
      // Unpublished harnesses must be stripped from the published facade manifest.
      if (pkg.name === FACADE && dependency.name === HARNESSES &&
          (dependency.kind !== "dev" || dependency.source !== null || dependency.req !== "*")) {
        errors.push(`${FACADE} dependency on ${HARNESSES} must be a path-only development dependency`);
        continue;
      }
      if (pkg.name === PYTHON_EXT && dependency.name === FACADE) {
        if (dependency.kind != null || dependency.optional || dependency.source !== null ||
            dependency.req !== "*" || dependency.uses_default_features || dependency.features.length > 0) {
          errors.push(`${PYTHON_EXT} must depend on the featureless workspace facade by path`);
        }
        continue;
      }
      // The facade supplies MCP's backends. A workspace consumer that asks for
      // MCP's defaults (or any feature that forwards `standalone-backends`)
      // unifies that feature into the root test graph, so the featureless
      // configuration shipped in the binary is never compiled and a missing
      // optional dependency stays hidden (#16581). Only a standalone host
      // outside this workspace enables them.
      if (pkg.name !== MCP && dependency.name === MCP) {
        if (dependency.uses_default_features !== false) {
          errors.push(`${pkg.name} dependency on ${dependency.name} must disable default features`);
        } else {
          for (const feature of dependency.features) {
            if (mcpStandaloneFeatures.has(feature)) {
              errors.push(`${pkg.name} must not enable ${MCP}/${feature}`);
            }
          }
        }
      }
      if (
        ((pkg.name === FACADE && dependency.name === RUNTIME) ||
          (pkg.name === MCP && dependency.name === RUNTIME)) &&
        dependency.uses_default_features !== false
      ) {
        errors.push(`${pkg.name} dependency on ${dependency.name} must disable default features`);
      }
      const isAllowed = allowed.has(dependency.name) ||
        // The shared test marker is available everywhere, but never at runtime.
        (dependency.name === TEST_MACROS && dependency.kind === "dev") ||
        (dependency.kind === "dev" &&
          ALLOWED_DEVELOPMENT_DEPENDENCIES.get(pkg.name)?.has(dependency.name)) ||
        (dependency.kind == null && dependency.optional === true &&
          ALLOWED_OPTIONAL_DEPENDENCIES.get(pkg.name)?.has(dependency.name));
      if (EXPECTED_MEMBERS.has(dependency.name) && !isAllowed) {
        errors.push(`${pkg.name} must not depend on workspace package ${dependency.name}`);
      }
      // A published crate pins its workspace dependencies exactly, and the
      // release version sync rewrites those pins in RELEASED_CARGO_MANIFESTS,
      // which lists only published crates. An unpublished crate therefore
      // depends on workspace packages by path alone: an exact pin there would
      // be left at the old version by a version bump, so Cargo could no longer
      // resolve the workspace, and the RC verifier would reject the bumped
      // manifest as outside release metadata (#17349).
      if (
        EXPECTED_MEMBERS.has(dependency.name) &&
        isAllowed &&
        dependency.name !== TEST_MACROS &&
        dependency.name !== HARNESSES
      ) {
        if (unpublished && (dependency.req !== "*" || dependency.source !== null)) {
          errors.push(
            `${pkg.name} is unpublished, so its dependency on ${dependency.name} must be path-only without a version requirement, found ${dependency.req} from ${dependency.source ?? "path"}`,
          );
        } else if (!unpublished && dependency.req !== `=${facade.version}`) {
          errors.push(
            `${pkg.name} dependency on ${dependency.name} must require exactly =${facade.version}`,
          );
        }
      }
      if (forbiddenExternal.has(dependency.name)) {
        errors.push(`${pkg.name} must not depend on host-specific package ${dependency.name}`);
      }
    }
  }

  return errors;
}

function readMetadata() {
  // Full resolution exceeds spawnSync's default stdout buffer. Let Cargo write
  // its query result to disk, then parse it once for this validation.
  const temporary = mkdtempSync(join(tmpdir(), "bifrost-workspace-metadata-"));
  try {
    const path = join(temporary, "metadata.json");
    const output = openSync(path, "w");
    let result;
    try {
      result = spawnSync("cargo", ["metadata", "--locked", "--format-version", "1"], {
        stdio: ["ignore", output, "inherit"],
      });
    } finally {
      closeSync(output);
    }
    if (result.error) throw result.error;
    if (result.status !== 0) {
      throw new Error(`cargo metadata exited with status ${result.status ?? "unknown"}`);
    }
    return JSON.parse(readFileSync(path, "utf8"));
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

function main() {
  const errors = validateWorkspaceGraph(readMetadata());
  if (errors.length > 0) {
    for (const error of errors) {
      console.error(`workspace dependency error: ${error}`);
    }
    process.exitCode = 1;
    return;
  }
  console.log("workspace dependency graph is valid");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
