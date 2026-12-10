import assert from "node:assert/strict";
import test from "node:test";

import { validateWorkspaceGraph } from "./check-workspace-dependencies.mjs";

// Each extracted implementation adds one descriptor; its fixture package,
// required edges, consumers and layer checks follow from this entry.
const languageImplementations = [
  { name: "brokk-bifrost-jvm-analysis", knowledge: "brokk-bifrost-jvm", extra: ["brokk-bifrost-semantic", "brokk-bifrost-resolution"], consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"] },
  { name: "brokk-bifrost-rust-analysis", knowledge: "brokk-bifrost-rust", extra: ["brokk-bifrost-semantic", "brokk-bifrost-resolution"], consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"] },
  { name: "brokk-bifrost-go-analysis", knowledge: "brokk-bifrost-go", extra: ["brokk-bifrost-semantic", "brokk-bifrost-resolution"], consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"] },
  { name: "brokk-bifrost-cpp-analysis", knowledge: "brokk-bifrost-cpp", consumers: ["brokk-bifrost-language-registry"] },
  { name: "brokk-bifrost-js-ts-analysis", knowledge: "brokk-bifrost-js-ts", extra: ["brokk-bifrost-semantic"], consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"] },
  {
    name: "brokk-bifrost-csharp-analysis",
    knowledge: "brokk-bifrost-csharp",
    consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"],
  },
  {
    name: "brokk-bifrost-php-analysis",
    knowledge: "brokk-bifrost-php",
    extra: ["brokk-bifrost-semantic"],
    consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"],
  },
  {
    name: "brokk-bifrost-python-analysis",
    extra: ["brokk-bifrost-resolution"],
    knowledge: "brokk-bifrost-python",
    consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"],
  },
  {
    name: "brokk-bifrost-ruby-analysis",
    knowledge: "brokk-bifrost-ruby",
    consumers: ["brokk-bifrost-language-registry", "brokk-bifrost-semantic-packs"],
  },
];

function implementationDependencies(consumer) {
  return languageImplementations
    .filter(({ consumers }) => consumers.includes(consumer))
    .map(({ name }) => dependency(name));
}

const names = [
  "brokk-bifrost-harnesses",
  "brokk-bifrost",
  "brokk-bifrost-python-ext",
  "brokk-bifrost-core",
  "brokk-bifrost-cpp",
  "brokk-bifrost-csharp",
  "brokk-bifrost-go",
  "brokk-bifrost-js-ts",
  "brokk-bifrost-jvm",
  "brokk-bifrost-php",
  "brokk-bifrost-python",
  "brokk-bifrost-ruby",
  "brokk-bifrost-rust",
  "brokk-bifrost-semantic",
  "brokk-bifrost-semantic-api",
  "brokk-bifrost-semantic-model",
  "brokk-bifrost-store-api",
  "brokk-bifrost-resolution-api",
  "brokk-bifrost-resolution",
  "brokk-bifrost-store",
  "brokk-bifrost-analysis",
  ...languageImplementations.map(({ name }) => name),
  "brokk-bifrost-language-registry",
  "brokk-bifrost-tools",
  "brokk-bifrost-flow-api",
  "brokk-bifrost-flow-lib",
  "brokk-bifrost-rql-api",
  "brokk-bifrost-flow",
  "brokk-bifrost-rql",
  "brokk-bifrost-policy-api",
  "brokk-bifrost-policy",
  "brokk-bifrost-runtime",
  "brokk-bifrost-mcp",
  "brokk-bifrost-semantic-packs",
  "brokk-bifrost-test-macros",
  "workspace-hack",
];

function dependency(name, kind = undefined, req = "=0.8.12", features = []) {
  return { name, req, kind, source: null, rename: null, optional: false, features, uses_default_features: true };
}

const sealWritingDependencies = ["brokk-bifrost-store", "brokk-bifrost-analysis", "brokk-bifrost-semantic"];
const features = {
  "brokk-bifrost-store": { "test-support": ["brokk-bifrost-core/test-support"] },
  "brokk-bifrost-semantic": { "test-support": ["brokk-bifrost-core/test-support"] },
  "brokk-bifrost-analysis": { "test-support": ["brokk-bifrost-store/test-support"] },
  "brokk-bifrost-mcp": {
    default: ["standalone-backends"],
    "standalone-backends": ["dep:brokk-bifrost-rql"],
    "combined-backends": ["standalone-backends"],
  },
};

// Crates that can write store seals reach core's test-support through their
// first seal-writing dependency, unless a test removes that chain.
function withTestSupport(dependencies) {
  const index = dependencies.findIndex(({ name }) => sealWritingDependencies.includes(name));
  return index < 0 ? dependencies : dependencies.map((dependency, position) =>
    position === index ? { ...dependency, features: ["test-support"] } : dependency);
}

function metadata(overrides = {}) {
  const dependencies = {
    "brokk-bifrost-harnesses": [
      dependency("brokk-bifrost", undefined, "*"),
      { ...dependency("brokk-bifrost-mcp", undefined, "*"), uses_default_features: false },
    ],
    "brokk-bifrost": [
      { ...dependency("brokk-bifrost-mcp"), uses_default_features: false },
      dependency("brokk-bifrost-store"),
      dependency("brokk-bifrost-core", "dev"),
      dependency("brokk-bifrost-js-ts", "dev"),
      dependency("brokk-bifrost-jvm", "dev"),
    ],
    "brokk-bifrost-python-ext": [{ ...dependency("brokk-bifrost", undefined, "*"), uses_default_features: false }],
    "brokk-bifrost-core": [],
    "brokk-bifrost-cpp": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-csharp": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-go": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-js-ts": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-jvm": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-php": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-python": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-ruby": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-rust": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-semantic-api": [dependency("brokk-bifrost-core")],
    "brokk-bifrost-semantic": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-semantic-api"),
      dependency("brokk-bifrost-cpp", "dev"),
      dependency("brokk-bifrost-csharp", "dev"),
      dependency("brokk-bifrost-go", "dev"),
      dependency("brokk-bifrost-js-ts", "dev"),
      dependency("brokk-bifrost-jvm", "dev"),
      dependency("brokk-bifrost-php", "dev"),
      dependency("brokk-bifrost-python", "dev"),
      dependency("brokk-bifrost-ruby", "dev"),
      dependency("brokk-bifrost-rust", "dev"),
    ],
    "brokk-bifrost-semantic-model": [dependency("brokk-bifrost-core"), dependency("brokk-bifrost-semantic-api"), dependency("brokk-bifrost-store-api")],
    "brokk-bifrost-store-api": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-semantic-api"),
      dependency("brokk-bifrost-core", "dev", "=0.8.12", ["test-support"]),
    ],
    "brokk-bifrost-resolution-api": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-core", "dev", "=0.8.12", ["test-support"]),
      dependency("brokk-bifrost-semantic"),
      dependency("brokk-bifrost-store-api"),
    ],
    "brokk-bifrost-resolution": [
      dependency("brokk-bifrost-resolution-api"),
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-semantic"),
      dependency("brokk-bifrost-store-api"),
      dependency("brokk-bifrost-core", "dev", "=0.8.12", ["test-support"]),
    ],
    "brokk-bifrost-store": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-store-api"),
      dependency("brokk-bifrost-resolution"),
    ],
    "brokk-bifrost-analysis": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-semantic"),
      dependency("brokk-bifrost-store-api"),
      dependency("brokk-bifrost-resolution-api"),
      { ...dependency("brokk-bifrost-resolution"), optional: true },
      dependency("brokk-bifrost-resolution", "dev"),
      { ...dependency("brokk-bifrost-store"), optional: true },
      dependency("brokk-bifrost-store", "dev"),
      dependency("brokk-bifrost-cpp"),
      dependency("brokk-bifrost-csharp"),
      dependency("brokk-bifrost-go"),
      dependency("brokk-bifrost-js-ts"),
      dependency("brokk-bifrost-jvm"),
      dependency("brokk-bifrost-php"),
      dependency("brokk-bifrost-python"),
      dependency("brokk-bifrost-ruby"),
      dependency("brokk-bifrost-rust"),
    ],
    "brokk-bifrost-language-registry": [dependency("brokk-bifrost-core"), dependency("brokk-bifrost-analysis")],
    "brokk-bifrost-tools": [dependency("brokk-bifrost-analysis"), dependency("brokk-bifrost-store")],
    "brokk-bifrost-flow-api": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
    ],
    "brokk-bifrost-flow-lib": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow-api"),
    ],
    "brokk-bifrost-flow": [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow-api"),
      dependency("brokk-bifrost-flow-lib"),
    ],
    "brokk-bifrost-rql-api": [dependency("brokk-bifrost-core"), dependency("brokk-bifrost-analysis"), dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib")],
    "brokk-bifrost-rql": [
      dependency("brokk-bifrost-rql-api"),
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow-api"),
      dependency("brokk-bifrost-flow-lib"),
    ],
    "brokk-bifrost-policy-api": [dependency("brokk-bifrost-core"), dependency("brokk-bifrost-analysis"), dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib"), dependency("brokk-bifrost-rql-api")],
    "brokk-bifrost-policy": [
      dependency("brokk-bifrost-policy-api"),
      dependency("brokk-bifrost-cpp-analysis", "dev"),
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow-api"),
      dependency("brokk-bifrost-flow-lib"),
      dependency("brokk-bifrost-rql-api"),
      dependency("brokk-bifrost-rql", "dev"),
    ],
    "brokk-bifrost-runtime": [
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow-lib"),
      dependency("brokk-bifrost-policy-api"),
      dependency("brokk-bifrost-rql-api"),
      { ...dependency("brokk-bifrost-rql"), optional: true },
      dependency("brokk-bifrost-language-registry"),
      dependency("brokk-bifrost-store"),
    ],
    "brokk-bifrost-mcp": [
      dependency("brokk-bifrost-language-registry"),
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib"),
      dependency("brokk-bifrost-policy-api"),
      { ...dependency("brokk-bifrost-runtime"), uses_default_features: false },
      dependency("brokk-bifrost-rql-api"),
      { ...dependency("brokk-bifrost-rql"), optional: true },
    ],
    "brokk-bifrost-semantic-packs": [
      dependency("brokk-bifrost-analysis"),
      dependency("brokk-bifrost-flow"),
    ],
    ...Object.fromEntries(languageImplementations.map(({ name, knowledge, extra = [] }) => [name, [
      dependency("brokk-bifrost-core"),
      dependency("brokk-bifrost-analysis"),
      dependency(knowledge),
      ...extra.map((name) => dependency(name)),
    ]])),
  };
  for (const name of Object.keys(dependencies)) {
    dependencies[name].push(...implementationDependencies(name));
  }
  Object.assign(dependencies, overrides.dependencies);

  const versions = { ...Object.fromEntries(names.map((name) => [name, "0.8.12"])), ...overrides.versions };
  const packageNames = overrides.names ?? names;
  const packages = packageNames.map((name) => ({
    id: `path+file:///workspace/${name}#${name}@${versions[name] ?? "0.8.12"}`,
    name,
    publish: ["brokk-bifrost-harnesses", "workspace-hack", "brokk-bifrost-python-ext"].includes(name) ? [] : null,
    version: versions[name] ?? "0.8.12",
    features: features[name] ?? {},
    dependencies: name === "workspace-hack" ? (dependencies[name] ?? []) : [
      ...(overrides.withoutTestSupport?.includes(name)
        ? dependencies[name] ?? []
        : withTestSupport(dependencies[name] ?? [])),
      dependency("brokk-bifrost-test-macros", "dev", "*"),
    ],
  }));
  return {
    packages,
    workspace_members: packages.map((pkg) => pkg.id),
  };
}

test("accepts the intended one-way workspace graph", () => {
  assert.deepEqual(validateWorkspaceGraph(metadata()), []);
});

test("the unpublished feature union cannot reverse engine layers or import host stacks", () => {
  const graph = metadata();
  graph.packages.find(pkg => pkg.name === "brokk-bifrost-core").dependencies.push(dependency("workspace-hack", null, "*"));
  assert.deepEqual(validateWorkspaceGraph(graph), []);
  const hack = graph.packages.find(pkg => pkg.name === "workspace-hack");
  hack.publish = null;
  hack.dependencies.push(dependency("brokk-bifrost-analysis"), {
    ...dependency("pyo3"), source: "registry+https://github.com/rust-lang/crates.io-index",
  });
  assert.deepEqual(validateWorkspaceGraph(graph), [
    "workspace-hack must remain unpublished",
    "workspace-hack must not depend on brokk-bifrost-analysis",
    "workspace-hack must not depend on pyo3",
  ]);
});

test("test macros are permitted only as path-only development dependencies", () => {
  for (const invalidDependency of [
    dependency("brokk-bifrost-test-macros"),
    dependency("brokk-bifrost-test-macros", "dev", "=0.8.12"),
  ]) {
    assert.deepEqual(validateWorkspaceGraph(metadata({
      dependencies: { "brokk-bifrost": [invalidDependency] },
    })), [
      "brokk-bifrost dependency on brokk-bifrost-test-macros must be a path-only development dependency",
    ]);
  }
});

test("facade parser and identity dependencies are confined to development", () => {
  const direct = [
    "brokk-bifrost-core",
    "brokk-bifrost-js-ts",
    "brokk-bifrost-jvm",
    "brokk-bifrost-rust",
    "brokk-bifrost-resolution",
    "brokk-bifrost-flow-api",
  ];
  for (const kind of ["dev", null, "build"]) {
    const errors = validateWorkspaceGraph(metadata({
      dependencies: {
        "brokk-bifrost": direct.map((name) => ({ ...dependency(name), kind })),
      },
    }));
    assert.deepEqual(errors, kind === "dev" ? [] : direct.map(
      (name) => `brokk-bifrost must not depend on workspace package ${name}`,
    ));
  }
});

test("facade development exceptions still require exact workspace versions", () => {
  assert.deepEqual(validateWorkspaceGraph(metadata({
    dependencies: {
      "brokk-bifrost": [{ name: "brokk-bifrost-core", req: "^0.8.12", kind: "dev" }],
    },
  })), ["brokk-bifrost dependency on brokk-bifrost-core must require exactly =0.8.12"]);
});

test("development edges do not bypass other workspace boundaries", () => {
  assert.deepEqual(validateWorkspaceGraph(metadata({
    dependencies: {
      "brokk-bifrost-core": [{ ...dependency("brokk-bifrost-analysis"), kind: "dev" }],
      "brokk-bifrost": [{ ...dependency("brokk-bifrost-go"), kind: "dev" }],
    },
  })), [
    "brokk-bifrost must not depend on workspace package brokk-bifrost-go",
    "brokk-bifrost-core must not depend on workspace package brokk-bifrost-analysis",
  ]);
});

test("language analysis crates may reach the store only through development edges", () => {
  for (const name of [
    "brokk-bifrost-cpp-analysis",
    "brokk-bifrost-csharp-analysis",
    "brokk-bifrost-python-analysis",
    "brokk-bifrost-jvm-analysis",
  ]) {
    const development = metadata();
    development.packages.find((pkg) => pkg.name === name).dependencies.push({
      ...dependency("brokk-bifrost-store"),
      kind: "dev",
    });
    assert.deepEqual(validateWorkspaceGraph(development), []);
    assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
      metadata(), name, "brokk-bifrost-store",
    )), [`${name} must not depend on workspace package brokk-bifrost-store`]);
  }
});

test("semantic packs may reach the language registry only through the optional release-tooling edge", () => {
  const optional = metadata();
  optional.packages.find(({ name }) => name === "brokk-bifrost-semantic-packs")
    .dependencies.push({ ...dependency("brokk-bifrost-language-registry"), optional: true });
  assert.deepEqual(validateWorkspaceGraph(optional), []);
  assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
    metadata(), "brokk-bifrost-semantic-packs", "brokk-bifrost-language-registry",
  )), ["brokk-bifrost-semantic-packs must not depend on workspace package brokk-bifrost-language-registry"]);
});

test("semantic packs may reach the store only through the optional release-tooling edge", () => {
  const optional = metadata();
  optional.packages.find(({ name }) => name === "brokk-bifrost-semantic-packs")
    .dependencies.push({ ...dependency("brokk-bifrost-store"), optional: true });
  assert.deepEqual(validateWorkspaceGraph(optional), []);
  assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
    metadata(), "brokk-bifrost-semantic-packs", "brokk-bifrost-store",
  )), ["brokk-bifrost-semantic-packs must not depend on workspace package brokk-bifrost-store"]);
});

test("rejects a runtime dependency on a protocol host", () => {
  const errors = validateWorkspaceGraph(
    metadata({
      dependencies: {
        "brokk-bifrost-runtime": [
          dependency("brokk-bifrost-analysis"),
          dependency("brokk-bifrost-flow-lib"),
          dependency("brokk-bifrost-policy-api"),
          dependency("brokk-bifrost-rql-api"),
          { ...dependency("brokk-bifrost-rql"), optional: true },
          dependency("brokk-bifrost-language-registry"),
          dependency("brokk-bifrost-store"),
          dependency("brokk-bifrost-mcp"),
        ],
      },
    }),
  );
  assert.deepEqual(errors, [
    "brokk-bifrost-runtime dependency on brokk-bifrost-mcp must disable default features",
    "brokk-bifrost-runtime must not depend on workspace package brokk-bifrost-mcp",
  ]);
});

test("rejects an analysis dependency on prebuilt semantic packs", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-analysis": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-semantic"),
            dependency("brokk-bifrost-store-api"),
            dependency("brokk-bifrost-resolution-api"),
            { ...dependency("brokk-bifrost-store"), optional: true },
            dependency("brokk-bifrost-cpp"),
            dependency("brokk-bifrost-csharp"),
            dependency("brokk-bifrost-go"),
            dependency("brokk-bifrost-js-ts"),
            dependency("brokk-bifrost-jvm"),
            dependency("brokk-bifrost-php"),
            dependency("brokk-bifrost-python"),
            dependency("brokk-bifrost-ruby"),
            dependency("brokk-bifrost-rust"),
            dependency("brokk-bifrost-semantic-packs"),
          ],
        },
      }),
    ),
    [
      "brokk-bifrost-analysis must not depend on workspace package brokk-bifrost-semantic-packs",
    ],
  );
});

test("rejects analysis dependencies on flow, RQL, and policy", () => {
  const analysis = metadata().packages.find(
    (pkg) => pkg.name === "brokk-bifrost-analysis",
  ).dependencies;
  const errors = validateWorkspaceGraph(
    metadata({
      dependencies: {
        "brokk-bifrost-analysis": [
          ...analysis,
          dependency("brokk-bifrost-flow"),
          dependency("brokk-bifrost-rql"),
          dependency("brokk-bifrost-policy"),
        ],
      },
    }),
  );
  assert.deepEqual(errors, [
    "brokk-bifrost-analysis must not depend on workspace package brokk-bifrost-flow",
    "brokk-bifrost-analysis must not depend on workspace package brokk-bifrost-rql",
    "brokk-bifrost-analysis must not depend on workspace package brokk-bifrost-policy",
  ]);
});

test("rejects flow dependencies on RQL and policy", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-flow": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
            dependency("brokk-bifrost-flow-api"),
            dependency("brokk-bifrost-flow-lib"),
            dependency("brokk-bifrost-rql"),
            dependency("brokk-bifrost-policy"),
          ],
        },
      }),
    ),
    [
      "brokk-bifrost-flow must not depend on workspace package brokk-bifrost-rql",
      "brokk-bifrost-flow must not depend on workspace package brokk-bifrost-policy",
    ],
  );
});

test("rejects flow API dependencies on flow and language analysis crates", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-flow-api": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
            dependency("brokk-bifrost-flow"),
            dependency("brokk-bifrost-rust-analysis"),
          ],
        },
      }),
    ),
    [
      "brokk-bifrost-flow-api must not depend on workspace package brokk-bifrost-flow",
      "brokk-bifrost-flow-api must not depend on workspace package brokk-bifrost-rust-analysis",
    ],
  );
});

test("requires flow to depend on the flow API and the flow library", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-flow": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
          ],
        },
      }),
    ),
    [
      "brokk-bifrost-flow must depend on workspace package brokk-bifrost-flow-api",
      "brokk-bifrost-flow must depend on workspace package brokk-bifrost-flow-lib",
    ],
  );
});

test("rejects flow library dependencies on flow and language analysis crates", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-flow-lib": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
            dependency("brokk-bifrost-flow-api"),
            dependency("brokk-bifrost-flow"),
            dependency("brokk-bifrost-rust-analysis"),
          ],
        },
      }),
    ),
    [
      "brokk-bifrost-flow-lib must not depend on workspace package brokk-bifrost-flow",
      "brokk-bifrost-flow-lib must not depend on workspace package brokk-bifrost-rust-analysis",
    ],
  );
});

test("rejects a core dependency back on analysis", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-core": [dependency("brokk-bifrost-analysis")],
        },
      }),
    ),
    ["brokk-bifrost-core must not depend on workspace package brokk-bifrost-analysis"],
  );
});

test("accepts RQL grammar hooks below analysis but rejects policy", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-rql": [
            dependency("brokk-bifrost-rql-api"),
            ...implementationDependencies("brokk-bifrost-rql"),
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
            dependency("brokk-bifrost-flow-api"),
            dependency("brokk-bifrost-flow-lib"),
            dependency("brokk-bifrost-cpp"),
            dependency("brokk-bifrost-csharp"),
            dependency("brokk-bifrost-python"),
            dependency("brokk-bifrost-jvm"),
            dependency("brokk-bifrost-js-ts"),
          ],
        },
      }),
    ),
    [],
  );
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-rql": [
            dependency("brokk-bifrost-rql-api"),
            ...implementationDependencies("brokk-bifrost-rql"),
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
            dependency("brokk-bifrost-flow-api"),
            dependency("brokk-bifrost-flow-lib"),
            dependency("brokk-bifrost-policy"),
          ],
        },
      }),
    ),
    ["brokk-bifrost-rql must not depend on workspace package brokk-bifrost-policy"],
  );
});

test("rejects a missing required runtime dependency", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({ dependencies: { "brokk-bifrost-runtime": [] } }),
    ),
    [
      "brokk-bifrost-runtime must depend on workspace package brokk-bifrost-analysis",
      "brokk-bifrost-runtime must depend on workspace package brokk-bifrost-flow-lib",
      "brokk-bifrost-runtime must depend on workspace package brokk-bifrost-language-registry",
      "brokk-bifrost-runtime must depend on workspace package brokk-bifrost-policy-api",
      "brokk-bifrost-runtime must depend on workspace package brokk-bifrost-rql-api",
      "brokk-bifrost-runtime must depend on workspace package brokk-bifrost-store",
    ],
  );
});

test("rejects MCP dependencies on LSP transport packages", () => {
  const errors = validateWorkspaceGraph(
    metadata({
      dependencies: {
        "brokk-bifrost-mcp": [
      dependency("brokk-bifrost-language-registry"),
          dependency("brokk-bifrost-analysis"),
          dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib"),
          dependency("brokk-bifrost-policy-api"),
          { ...dependency("brokk-bifrost-runtime"), uses_default_features: false },
          dependency("brokk-bifrost-rql-api"),
          dependency("lsp-types"),
        ],
      },
    }),
  );
  assert.deepEqual(errors, [
    "brokk-bifrost-mcp must not depend on host-specific package lsp-types",
  ]);
});

test("rejects member version drift", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({ versions: { "brokk-bifrost-runtime": "0.8.13" } }),
    ),
    ["brokk-bifrost-runtime version 0.8.13 does not match facade version 0.8.12"],
  );
});

test("rejects a non-exact implementation dependency version", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-runtime": [
            { name: "brokk-bifrost-analysis", req: "^0.8.12" },
            dependency("brokk-bifrost-flow-lib"),
            dependency("brokk-bifrost-policy-api"),
            dependency("brokk-bifrost-rql-api"),
            { ...dependency("brokk-bifrost-rql"), optional: true },
            dependency("brokk-bifrost-language-registry"),
            dependency("brokk-bifrost-store"),
          ],
        },
      }),
    ),
    [
      "brokk-bifrost-runtime dependency on brokk-bifrost-analysis must require exactly =0.8.12",
    ],
  );
});

// The release version sync rewrites exact workspace pins only in published
// manifests. The unpublished harness crate pinned =0.15.5, so the v0.15.6 bump
// left it stale and Cargo could not resolve the workspace (#17349).
test("unpublished members depend on workspace packages by path only", () => {
  const pinned = metadata();
  pinned.packages
    .find(({ name }) => name === "brokk-bifrost-harnesses")
    .dependencies.find(({ name }) => name === "brokk-bifrost").req = "=0.8.12";
  assert.deepEqual(validateWorkspaceGraph(pinned), [
    "brokk-bifrost-harnesses is unpublished, so its dependency on brokk-bifrost must be path-only without a version requirement, found =0.8.12 from path",
  ]);
  // Cargo reports `version = "*"` from the registry with the same `*` requirement.
  const registry = metadata();
  registry.packages
    .find(({ name }) => name === "brokk-bifrost-harnesses")
    .dependencies.find(({ name }) => name === "brokk-bifrost").source = "registry+https://github.com/rust-lang/crates.io-index";
  assert.deepEqual(validateWorkspaceGraph(registry), [
    "brokk-bifrost-harnesses is unpublished, so its dependency on brokk-bifrost must be path-only without a version requirement, found * from registry+https://github.com/rust-lang/crates.io-index",
  ]);
});

test("crates that can write store seals test with every seal validated", () => {
  assert.deepEqual(validateWorkspaceGraph(metadata({ withoutTestSupport: ["brokk-bifrost-flow"] })), [
    "brokk-bifrost-flow depends on brokk-bifrost-analysis but no dependency enables brokk-bifrost-core/test-support; its tests would validate only sampled store seals",
  ]);
  // Analysis reaches core through semantic. A weak entry on an optional
  // dependency enables nothing unless something else turns that dependency on.
  const graph = metadata();
  const semantic = graph.packages.find(({ name }) => name === "brokk-bifrost-semantic");
  semantic.features = { "test-support": ["brokk-bifrost-core?/test-support"] };
  semantic.dependencies.find(({ name }) => name === "brokk-bifrost-core").optional = true;
  assert.deepEqual(validateWorkspaceGraph(graph), [
    "brokk-bifrost-analysis depends on brokk-bifrost-semantic, brokk-bifrost-store but no dependency enables brokk-bifrost-core/test-support; its tests would validate only sampled store seals",
  ]);
});

test("rejects unexpected workspace members", () => {
  assert.deepEqual(
    validateWorkspaceGraph(metadata({ names: [...names, "surprise-package"] })),
    ["unexpected workspace package surprise-package"],
  );
});

const knowledgeCrates = metadata().packages.find(
  (pkg) => pkg.name === "brokk-bifrost-semantic",
).dependencies.filter(({ kind }) => kind === "dev").map(({ name }) => name).filter(
  (name) => name !== "brokk-bifrost-core" && name !== "brokk-bifrost-test-macros",
);

function withExtraDependency(graph, from, to) {
  const pkg = graph.packages.find(({ name }) => name === from);
  pkg.dependencies = withTestSupport([...pkg.dependencies, dependency(to)]);
  return graph;
}

test("rejects a language knowledge crate reaching back up to analysis", () => {
  for (const name of knowledgeCrates) {
    assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
      metadata(), name, "brokk-bifrost-analysis",
    )), [`${name} must not depend on workspace package brokk-bifrost-analysis`]);
  }
});

test("rejects one language crate depending on another", () => {
  for (const name of knowledgeCrates) {
    for (const other of knowledgeCrates.filter((candidate) => candidate !== name)) {
      assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
        metadata(), name, other,
      )), [`${name} must not depend on workspace package ${other}`]);
    }
  }
  for (const { name, knowledge } of languageImplementations) {
    const peers = [
      ...knowledgeCrates.filter((candidate) => candidate !== knowledge),
      ...languageImplementations.map((entry) => entry.name).filter((candidate) => candidate !== name),
    ];
    for (const other of peers) {
      assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
        metadata(), name, other,
      )), [`${name} must not depend on workspace package ${other}`]);
    }
  }
});

test("language implementations depend on analysis while knowledge stays below it", () => {
  for (const { name, knowledge } of languageImplementations) {
    assert.deepEqual(validateWorkspaceGraph(metadata()), []);
    assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
      metadata(), knowledge, name,
    )), [`${knowledge} must not depend on workspace package ${name}`]);
    assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
      metadata(), "brokk-bifrost-analysis", name,
    )), [`brokk-bifrost-analysis must not depend on workspace package ${name}`]);
  }
});

test("rejects a cpp crate reaching back up to analysis", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-cpp": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
          ],
        },
      }),
    ),
    ["brokk-bifrost-cpp must not depend on workspace package brokk-bifrost-analysis"],
  );
});

test("rejects a jvm crate reaching back up to analysis", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-jvm": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
          ],
        },
      }),
    ),
    ["brokk-bifrost-jvm must not depend on workspace package brokk-bifrost-analysis"],
  );
});

test("rejects a php crate reaching back up to analysis", () => {
  assert.deepEqual(
    validateWorkspaceGraph(
      metadata({
        dependencies: {
          "brokk-bifrost-php": [
            dependency("brokk-bifrost-core"),
            dependency("brokk-bifrost-analysis"),
          ],
        },
      }),
    ),
    ["brokk-bifrost-php must not depend on workspace package brokk-bifrost-analysis"],
  );
});

// A registry package is outside workspace_members, so checking only the
// workspace inventory cannot catch a transitive host dependency.
test("rejects the retired upstream LSP in the resolved registry closure", () => {
  const graph = metadata();
  const retired = {
    id: "registry+https://github.com/rust-lang/crates.io-index#brokk-bifrost-lsp@0.12.0",
    name: "brokk-bifrost-lsp",
    version: "0.12.0",
    dependencies: [],
  };
  graph.packages.push(retired);
  assert.deepEqual(validateWorkspaceGraph(graph), [
    `engine dependency graph contains retired upstream host ${retired.id}`,
  ]);
  graph.packages[graph.packages.length - 1] = {
    ...retired,
    id: "registry+https://github.com/rust-lang/crates.io-index#lsp-types@0.97.0",
    name: "lsp-types",
  };
  assert.deepEqual(validateWorkspaceGraph(graph), []);
});

test("policy keeps language implementations in development dependencies only", () => {
  const policy = metadata().packages.find((pkg) => pkg.name === "brokk-bifrost-policy");
  assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
    "brokk-bifrost-policy": [...policy.dependencies, dependency("brokk-bifrost-rust-analysis", "dev")],
  } })), []);
  assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
    "brokk-bifrost-policy": [...policy.dependencies, dependency("brokk-bifrost-rust-analysis")],
  } })), ["brokk-bifrost-policy must not depend on workspace package brokk-bifrost-rust-analysis"]);
});

test("RQL query execution keeps all nine language analyzers in development dependencies only", () => {
  const rql = metadata().packages.find((pkg) => pkg.name === "brokk-bifrost-rql");
  for (const analysis of [
    "brokk-bifrost-rust-analysis",
    "brokk-bifrost-cpp-analysis",
    "brokk-bifrost-go-analysis",
    "brokk-bifrost-csharp-analysis",
    "brokk-bifrost-jvm-analysis",
    "brokk-bifrost-python-analysis",
    "brokk-bifrost-js-ts-analysis",
    "brokk-bifrost-php-analysis",
    "brokk-bifrost-ruby-analysis",
  ]) {
    assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
      "brokk-bifrost-rql": [...rql.dependencies, dependency(analysis, "dev")],
    } })), []);
    assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
      "brokk-bifrost-rql": [...rql.dependencies, dependency(analysis)],
    } })), [`brokk-bifrost-rql must not depend on workspace package ${analysis}`]);
  }
});

test("RQL and policy reject every language analyzer production edge", () => {
  for (const name of ["brokk-bifrost-rql", "brokk-bifrost-policy"]) {
    const pkg = metadata().packages.find((pkg) => pkg.name === name);
    for (const { name: analysis } of languageImplementations) {
      assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
        [name]: [...pkg.dependencies, dependency(analysis)],
      } })), [`${name} must not depend on workspace package ${analysis}`]);
    }
  }
});

for (const { name } of languageImplementations) {
  test(`tools rejects normal dependency on ${name}`, () => {
    const graph = metadata();
    graph.packages.find(pkg => pkg.name === "brokk-bifrost-tools").dependencies.push(dependency(name));
    assert.ok(validateWorkspaceGraph(graph).some(error => error.includes(`brokk-bifrost-tools must not depend on workspace package ${name}`)));
  });
}

for (const kind of [null, "dev"]) {
  test(`RQL ${kind === "dev" ? "accepts development" : "rejects normal"} flow dependency`, () => {
    const errors = validateWorkspaceGraph(metadata({ dependencies: {
      "brokk-bifrost-rql": [
        dependency("brokk-bifrost-rql-api"),
        dependency("brokk-bifrost-core"), dependency("brokk-bifrost-analysis"),
        dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib"),
        dependency("brokk-bifrost-flow", kind),
      ],
    } }));
    assert.deepEqual(errors, kind === "dev" ? [] : [
      "brokk-bifrost-rql must not depend on workspace package brokk-bifrost-flow",
    ]);
  });
}

for (const kind of [null, "dev"]) {
  test(`policy ${kind === "dev" ? "accepts development" : "rejects normal"} flow dependency`, () => {
    const errors = validateWorkspaceGraph(metadata({ dependencies: {
      "brokk-bifrost-policy": [
        dependency("brokk-bifrost-policy-api"), dependency("brokk-bifrost-core"), dependency("brokk-bifrost-analysis"),
        dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib"),
        dependency("brokk-bifrost-rql-api"), dependency("brokk-bifrost-rql", "dev"), dependency("brokk-bifrost-flow", kind),
      ],
    } }));
    assert.deepEqual(errors, kind === "dev" ? [] : [
      "brokk-bifrost-policy must not depend on workspace package brokk-bifrost-flow",
    ]);
  });
}

test("facade harness dependency must be path-only development tooling", () => {
  for (const [kind, req, source] of [
    ["dev", "*", null],
    ["dev", "=0.8.12", null],
    ["dev", "*", "registry+https://github.com/rust-lang/crates.io-index"],
    [null, "*", null],
  ]) {
    const graph = metadata();
    graph.packages.find(({ name }) => name === "brokk-bifrost").dependencies.push({
      ...dependency("brokk-bifrost-harnesses", kind, req), source,
    });
    assert.deepEqual(validateWorkspaceGraph(graph), kind === "dev" && req === "*" && source === null ? [] : [
      "brokk-bifrost dependency on brokk-bifrost-harnesses must be a path-only development dependency",
    ]);
  }
});

test("semantic knowledge dependencies are development-only", () => {
  assert.deepEqual(validateWorkspaceGraph(metadata()), []);
  assert.deepEqual(validateWorkspaceGraph(withExtraDependency(
    metadata(), "brokk-bifrost-semantic", "brokk-bifrost-rust",
  )), ["brokk-bifrost-semantic must not depend on workspace package brokk-bifrost-rust"]);
});

test("store API rejects the semantic engine as a normal dependency", () => {
  const graph = metadata();
  graph.packages.find(pkg => pkg.name === "brokk-bifrost-store-api").dependencies.push(dependency("brokk-bifrost-semantic"));
  assert.ok(validateWorkspaceGraph(graph).some(message => message.includes("brokk-bifrost-store-api must not depend on workspace package brokk-bifrost-semantic")));
});

test("semantic siblings and store API reject implementation dependencies", () => {
  for (const [from, to] of [
    ["brokk-bifrost-semantic", "brokk-bifrost-semantic-model"],
    ["brokk-bifrost-semantic-model", "brokk-bifrost-semantic"],
    ["brokk-bifrost-store-api", "brokk-bifrost-semantic-model"],
  ]) {
    const graph = metadata();
    graph.packages.find(pkg => pkg.name === from).dependencies.push(dependency(to));
    assert.ok(validateWorkspaceGraph(graph).some(message => message.includes(`${from} must not depend on workspace package ${to}`)));
  }
});

for (const kind of [null, "build", "dev"]) {
  for (const target of ["brokk-bifrost-rql", "brokk-bifrost-policy", "brokk-bifrost-flow", ...languageImplementations.map(({ name }) => name)]) {
    test(`RQL API rejects ${kind ?? "normal"} dependency on ${target}`, () => {
      assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
        "brokk-bifrost-rql-api": [dependency("brokk-bifrost-core"), dependency("brokk-bifrost-analysis"), dependency("brokk-bifrost-flow-api"), dependency("brokk-bifrost-flow-lib"), dependency(target, kind)],
      } })), [`brokk-bifrost-rql-api must not depend on workspace package ${target}`]);
    });
  }
}
for (const [consumer, required] of [["brokk-bifrost-rql-api", "brokk-bifrost-core"], ["brokk-bifrost-rql-api", "brokk-bifrost-analysis"], ["brokk-bifrost-rql-api", "brokk-bifrost-flow-api"], ["brokk-bifrost-rql-api", "brokk-bifrost-flow-lib"], ["brokk-bifrost-rql", "brokk-bifrost-rql-api"]]) {
  test(`${consumer} requires ${required}`, () => {
    const pkg = metadata().packages.find(({ name }) => name === consumer);
    assert.deepEqual(validateWorkspaceGraph(metadata({ dependencies: {
      [consumer]: pkg.dependencies.filter(({ name }) => name !== required),
    } })), [`${consumer} must depend on workspace package ${required}`]);
  });
}

test("analysis accepts optional and development store edges but rejects a required normal edge", () => {
  const graph = metadata();
  assert.deepEqual(validateWorkspaceGraph(graph), []);
  const analysis = graph.packages.find(pkg => pkg.name === "brokk-bifrost-analysis");
  analysis.dependencies.find(dep => dep.name === "brokk-bifrost-store" && dep.kind == null).optional = false;
  assert.ok(validateWorkspaceGraph(graph).includes("brokk-bifrost-analysis must not depend on workspace package brokk-bifrost-store"));
});

for (const consumer of ["brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
 test(`${consumer} requires concrete RQL to be optional`, () => {
  assert.deepEqual(validateWorkspaceGraph(withExtraDependency(metadata(), consumer, "brokk-bifrost-rql")), [`${consumer} must not depend on workspace package brokk-bifrost-rql`]);
 });
}

for (const host of ["brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
  test(`${host} rejects the concrete flow backend as a normal dependency`, () => {
    const errors = validateWorkspaceGraph(metadata({
      dependencies: { [host]: [dependency("brokk-bifrost-flow")] },
    }));
    assert.ok(errors.includes(`${host} must not depend on workspace package brokk-bifrost-flow`));
  });
}

for (const host of ["brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
  test(`${host} permits an optional standalone flow backend`, () => {
    const errors = validateWorkspaceGraph(metadata({
      dependencies: { [host]: [{ ...dependency("brokk-bifrost-flow"), optional: true }] },
    }));
    assert.ok(!errors.includes(`${host} must not depend on workspace package brokk-bifrost-flow`));
  });
}

for (const [consumer, target] of [["brokk-bifrost", "brokk-bifrost-runtime"], ["brokk-bifrost", "brokk-bifrost-mcp"], ["brokk-bifrost-mcp", "brokk-bifrost-runtime"]]) {
 for (const kind of [undefined, "dev"]) {
  test(`${consumer} disables ${target} defaults (${kind ?? "normal"})`, () => {
   const graph = metadata();
   const pkg = graph.packages.find(({ name }) => name === consumer);
   pkg.dependencies.push({ ...dependency(target, kind), uses_default_features: false });
   assert.deepEqual(validateWorkspaceGraph(graph), []);
   pkg.dependencies.at(-1).uses_default_features = true;
   assert.deepEqual(validateWorkspaceGraph(graph), [`${consumer} dependency on ${target} must disable default features`]);
  });
 }
}
test("harnesses keeps the shipped MCP featureless so the featureless build is compiled", () => {
  assert.deepEqual(validateWorkspaceGraph(metadata()), []);
  for (const [enabledFeatures, expected] of [
    [undefined, "brokk-bifrost-harnesses dependency on brokk-bifrost-mcp must disable default features"],
    [["standalone-backends"], "brokk-bifrost-harnesses must not enable brokk-bifrost-mcp/standalone-backends"],
    [["default"], "brokk-bifrost-harnesses must not enable brokk-bifrost-mcp/default"],
    [["combined-backends"], "brokk-bifrost-harnesses must not enable brokk-bifrost-mcp/combined-backends"],
  ]) {
    const graph = metadata();
    const mcpDependency = graph.packages
      .find(({ name }) => name === "brokk-bifrost-harnesses")
      .dependencies.find(({ name }) => name === "brokk-bifrost-mcp");
    if (enabledFeatures === undefined) {
      mcpDependency.uses_default_features = true;
    } else {
      mcpDependency.features = enabledFeatures;
    }
    assert.deepEqual(validateWorkspaceGraph(graph), [expected]);
  }
});

test("a workspace feature must not forward an MCP backend feature", () => {
  for (const entry of [
    "brokk-bifrost-mcp/standalone-backends",
    "brokk-bifrost-mcp?/standalone-backends",
    "brokk-bifrost-mcp/default",
    "brokk-bifrost-mcp/combined-backends",
  ]) {
    const graph = metadata();
    graph.packages.find(({ name }) => name === "brokk-bifrost").features["all-backends"] = [entry];
    const forwarded = entry.slice(entry.indexOf("/") + 1);
    assert.deepEqual(validateWorkspaceGraph(graph), [
      `brokk-bifrost feature all-backends must not enable brokk-bifrost-mcp/${forwarded}`,
    ]);
  }
});

test("a dep: feature cannot activate MCP's backends", () => {
  const clean = metadata();
  const cleanHarnesses = clean.packages.find(({ name }) => name === "brokk-bifrost-harnesses");
  cleanHarnesses.features["all-backends"] = ["dep:brokk-bifrost-mcp"];
  assert.deepEqual(validateWorkspaceGraph(clean), []);

  const graph = metadata();
  const harnesses = graph.packages.find(({ name }) => name === "brokk-bifrost-harnesses");
  harnesses.features["all-backends"] = ["dep:brokk-bifrost-mcp"];
  harnesses.dependencies.find(({ name }) => name === "brokk-bifrost-mcp").uses_default_features = true;
  assert.ok(validateWorkspaceGraph(graph).includes(
    "brokk-bifrost-harnesses feature all-backends activates brokk-bifrost-mcp with standalone-backends",
  ));
});
for (const consumer of ["brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
 test(`${consumer} permits optional RQL backend`, () => {
  const graph = metadata();
  graph.packages.find(({ name }) => name === consumer).dependencies.push({ ...dependency("brokk-bifrost-rql"), optional: true });
  assert.deepEqual(validateWorkspaceGraph(graph), []);
 });
}

for (const consumer of ["brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
 test(`${consumer} permits RQL for tests without default features`, () => {
  const graph = metadata();
  graph.packages.find(({ name }) => name === consumer).dependencies.push(dependency("brokk-bifrost-rql", "dev"));
  assert.deepEqual(validateWorkspaceGraph(graph), []);
 });
}

test("analysis accepts optional and development resolution edges but rejects a required normal edge", () => {
  const graph = metadata();
  assert.deepEqual(validateWorkspaceGraph(graph), []);
  const analysis = graph.packages.find(pkg => pkg.name === "brokk-bifrost-analysis");
  analysis.dependencies.find(dep => dep.name === "brokk-bifrost-resolution" && dep.kind == null).optional = false;
  assert.ok(validateWorkspaceGraph(graph).includes("brokk-bifrost-analysis must not depend on workspace package brokk-bifrost-resolution"));
});

test("the resolution API is a required normal dependency of analysis and the solver", () => {
  for (const name of ["brokk-bifrost-analysis", "brokk-bifrost-resolution"]) {
    const graph = metadata();
    const pkg = graph.packages.find(entry => entry.name === name);
    pkg.dependencies.find(dep => dep.name === "brokk-bifrost-resolution-api").kind = "dev";
    assert.ok(validateWorkspaceGraph(graph).includes(`${name} must have a required normal dependency on brokk-bifrost-resolution-api`));
  }
});

for (const host of ["brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
  test(`${host} rejects unconditional concrete policy`, () => {
    assert.deepEqual(validateWorkspaceGraph(withExtraDependency(metadata(), host, "brokk-bifrost-policy")),
      [`${host} must not depend on workspace package brokk-bifrost-policy`]);
  });
}

for (const consumer of ["brokk-bifrost-policy", "brokk-bifrost-runtime", "brokk-bifrost-mcp"]) {
  for (const replacement of [{ kind: "dev", optional: false }, { kind: undefined, optional: true }]) {
    test(`${consumer} requires a normal, nonoptional policy API dependency (${replacement.kind ?? "optional"})`, () => {
      const pkg = metadata().packages.find(({ name }) => name === consumer);
      const dependencies = pkg.dependencies.map((entry) => entry.name === "brokk-bifrost-policy-api" ? { ...entry, ...replacement } : entry);
      assert.ok(validateWorkspaceGraph(metadata({ dependencies: { [consumer]: dependencies } }))
        .includes(`${consumer} must depend on workspace package brokk-bifrost-policy-api`));
    });
  }
}
