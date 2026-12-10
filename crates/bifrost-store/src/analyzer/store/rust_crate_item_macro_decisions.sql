-- Decide the item-position `macro_rules!` and documented `cfg_if!`
-- invocations this crate's member files carry. A row records either a passthrough route or a proven route
-- absence; all other invocations remain open.
--
-- Decided item passthrough: the matcher proved every rule replays each of its
-- item arguments exactly once, at the repetition depth the matcher bound it
-- at, and every token a rule adds is a `cfg` attribute on the replayed item
-- (or a documentation attribute, which adds nothing). The passthrough proof
-- alone is weaker: `item_passthrough_classifier_requires_a_safe_matcher_and_faithful_replay`
-- in `crates/bifrost-rust/src/declarations.rs` pins that `$( #[cfg(any())]
-- $item )*` and `$( #[$meta] $item )*` are passthroughs. The first is decided
-- here, with the encoded empty `any()` predicate, which no profile activates;
-- the second is not, because `$meta` can be anything. The Cargo route index
-- (`cargo_routes.rs::module_child_edges`) still admits a route on the
-- passthrough proof alone and does not evaluate the decoration.
--
-- Proven to declare no item: a definite expansion that adds no names. Same-file
-- lowering proves selected no-item arms by leaving no native gap. The
-- all-rules `declares_no_item` property remains persisted on the definition.
--
-- A local matcher can also prove that an invocation creates no item: its
-- selected arm declares nothing, or no arm matches. Such a source invocation
-- has no native gap site. An unqualified invocation with no gap and no
-- passthrough route is therefore closed. A same-named source `macro_rules!`
-- can separately prove an unavailable unqualified name when it is defined in
-- this crate but not visible at the invocation and no import, macro-use
-- module, macro prelude, or `macro_export` candidate can supply it. These
-- rows use the encoded empty `any()` predicate so the module walk drops their
-- routes, while `no_route` keeps them out of macro-expansion coverage.
--
-- Undecided: no same-named local definition can establish an absent binding,
-- or an import/prelude could supply it; equally, a visible definition the
-- matcher did not prove to be a passthrough. `macro_rules! make { () => {
-- pub fn generated() {} } }` is visible and is not a passthrough, and it does
-- declare an item, so calling it decided closed its module's export inventory
-- on no proof at all. Such an invocation leaves inventory open and a `mod
-- child;` route at unknown activation.
--
-- A `mod child;` written inside such an invocation is a module route with one
-- gate per enclosing invocation; the route is active when every gate is
-- decided and every gate's decoration is active.
--
-- Each passthrough row carries the visible definition's decoration: the
-- activation its rules add to each item they replay, encoded like an item's
-- `cfg_condition` (`always` when they add nothing). A definition whose rules
-- add anything other than a `cfg` attribute has no decoration
-- (`source_rust_item_macros.decoration_cfg` is NULL), and its invocations are
-- not decided: the expansion is still the arguments' items, but what else it
-- adds, or under which activation, has no row. The module walk evaluates the
-- decoration on a gated `mod` route, and crate derivation evaluates it on
-- every item it declares (the generated-item stage).
--
-- `?1` is a JSON array of `[child_blob, mount_blob, mount_start]`, the file
-- mount edges the module walk produced, and `?2` a JSON array of the member
-- blob ids. Textual `macro_rules!` scoping runs down that tree: a definition
-- visible in the mounting file at the `mod` declaration is visible throughout
-- the mounted file, so the nearest ancestor that defines the name wins. Within
-- one file the latest definition in the innermost scope wins, as Rust's
-- textual scoping has it; the invoking file's own definitions are distance 0.
--
-- Scoping also runs up the tree. `#[macro_use] mod child;`, or a plain
-- `mod child;` whose file starts with `#![macro_use]` (the same thing to
-- rustc), keeps the
-- `macro_rules!` definitions written at the top level of the child's file in
-- scope after the `mod` item ends, in the module that declares it (Rust
-- Reference, "The `macro_use` attribute"), and a `#[macro_use]` mount of that
-- module carries them one level further up. `exported` holds those
-- definitions as the mounting file sees them: visible after the `mod` item,
-- in the innermost inline module around it or else the whole file. They then
-- scope like the mounting file's own definitions, down into files it mounts
-- later and onto its own invocations.
-- Preserve each exported definition's textual order below its mount. Fixed-width
-- byte offsets compare lexically; recursive mounts prefix their child's order.
-- Filtering only activation 0 before ranking is the shared three-valued fold:
-- the latest remaining unknown blocks every earlier active definition.
WITH RECURSIVE
macros AS NOT MATERIALIZED (
  SELECT macro.*, property.cfg_condition,
         cr_cfg(property.cfg_condition, ?3) AS activation
  FROM rust_item_macros AS macro
  JOIN source_rust_declaration_properties AS property
    ON property.blob_id=macro.blob_id AND property.declaration_id=macro.declaration_id
),
mounts(child_blob, mount_blob, mount_start) AS (
  SELECT edge.value ->> 0, edge.value ->> 1, edge.value ->> 2 FROM json_each(?1) AS edge
),
-- A macro-use mount contributes one range in its immediate scope, then one
-- range in each parent reached through a macro-use inline module. Each step
-- moves to a strictly smaller, sealed preorder ordinal, so the walk is bounded
-- by the number of scopes in the source file. A root row alone can leave the
-- file. This also preserves the visibility start and shadow rank at each
-- inline-module boundary.
macro_use_scope_chain(child_blob, mount_blob, scope_ordinal, visible_after, possible) AS (
  SELECT mount.child_blob, mount.mount_blob, route.scope_ordinal, placed.end_byte,
         CASE WHEN module.macro_use = 1 OR @root_macro_use_form(mount.child_blob) = 2 THEN 0 ELSE 1 END
  FROM mounts AS mount
  CROSS JOIN source_declarations AS placed
    ON placed.blob_id = mount.mount_blob AND placed.start_byte = mount.mount_start
  CROSS JOIN source_rust_module_declarations AS module
    ON module.blob_id = placed.blob_id AND module.declaration_id = placed.declaration_id
   AND module.body_occurrence_id IS NULL
   AND (module.macro_use = 1 OR @root_macro_use_form(mount.child_blob) <> 0)
  CROSS JOIN source_rust_module_routes AS route
    ON route.blob_id = module.blob_id AND route.declaration_id = module.declaration_id
  UNION ALL
  SELECT chain.child_blob, chain.mount_blob, scope.parent_ordinal, enclosing.body_end_byte, chain.possible
  FROM macro_use_scope_chain AS chain
  CROSS JOIN source_rust_module_scopes AS scope
    ON scope.blob_id = chain.mount_blob AND scope.ordinal = chain.scope_ordinal
  CROSS JOIN source_rust_module_declarations AS enclosing
    ON enclosing.blob_id = scope.blob_id AND enclosing.declaration_id = scope.declaration_id
  WHERE scope.parent_ordinal IS NOT NULL AND scope.parent_ordinal < scope.ordinal
    AND enclosing.macro_use = 1
),
macro_use_mounts(child_blob, mount_blob, visible_after, scope_start, scope_end, possible, exits) AS (
  SELECT chain.child_blob, chain.mount_blob, chain.visible_after,
         COALESCE(enclosing.body_start_byte, 0),
         COALESCE(enclosing.body_end_byte, 9223372036854775807),
         chain.possible, scope.parent_ordinal IS NULL
  FROM macro_use_scope_chain AS chain
  CROSS JOIN source_rust_module_scopes AS scope
    ON scope.blob_id = chain.mount_blob AND scope.ordinal = chain.scope_ordinal
  LEFT JOIN source_rust_module_declarations AS enclosing
    ON enclosing.blob_id = scope.blob_id AND enclosing.declaration_id = scope.declaration_id
),
exported(blob_id, macro_name, passthrough, decoration_cfg, scope_start, scope_end,
         visible_after, shadow_order, activation, depth, exits) AS (
  SELECT use_mount.mount_blob, macro.macro_name, macro.passthrough, macro.decoration_cfg,
         use_mount.scope_start, use_mount.scope_end, use_mount.visible_after, printf('%016x', macro.visible_after),
         CASE WHEN use_mount.possible = 1 AND macro.activation <> 0 THEN -1 ELSE macro.activation END, 1,
         use_mount.exits
  FROM macro_use_mounts AS use_mount
  CROSS JOIN macros AS macro ON macro.blob_id = use_mount.child_blob
  WHERE EXISTS (SELECT 1 FROM source_rust_item_contexts AS root
                WHERE root.blob_id = macro.blob_id AND root.context_kind = 0
                  AND root.parent_occurrence_id IS NULL
                  AND root.start_byte = macro.scope_start AND root.end_byte = macro.scope_end)
  UNION ALL
  -- Only definitions that left their file go one level further up: a macro
  -- whose scope ends at an inline module's closing brace stays there.
  SELECT use_mount.mount_blob, child.macro_name, child.passthrough, child.decoration_cfg,
         use_mount.scope_start, use_mount.scope_end, use_mount.visible_after, printf('%016x', child.visible_after) || child.shadow_order,
         CASE WHEN use_mount.possible = 1 AND child.activation <> 0 THEN -1 ELSE child.activation END, child.depth + 1,
         use_mount.exits
  FROM exported AS child
  CROSS JOIN macro_use_mounts AS use_mount ON use_mount.child_blob = child.blob_id
  WHERE child.depth < 256 AND child.exits = 1
),
inherited(blob_id, macro_name, passthrough, decoration_cfg, scope_start, visible_after,
          shadow_order, activation, distance) AS (
  SELECT mount.child_blob, macro.macro_name, macro.passthrough, macro.decoration_cfg,
         macro.scope_start, macro.visible_after, '' AS shadow_order, macro.activation, 1
  FROM mounts AS mount
  CROSS JOIN macros AS macro
    ON macro.blob_id = mount.mount_blob
   AND macro.visible_after <= mount.mount_start
   AND macro.scope_start <= mount.mount_start
   AND mount.mount_start < macro.scope_end
  UNION ALL
  SELECT mount.child_blob, macro.macro_name, macro.passthrough, macro.decoration_cfg,
         macro.scope_start, macro.visible_after, macro.shadow_order, macro.activation, 1
  FROM mounts AS mount
  CROSS JOIN exported AS macro
    ON macro.blob_id = mount.mount_blob
   AND macro.visible_after <= mount.mount_start
   AND macro.scope_start <= mount.mount_start
   AND mount.mount_start < macro.scope_end
  UNION ALL
  SELECT mount.child_blob, ancestor.macro_name, ancestor.passthrough, ancestor.decoration_cfg,
         ancestor.scope_start, ancestor.visible_after, ancestor.shadow_order, ancestor.activation, ancestor.distance + 1
  FROM inherited AS ancestor
  CROSS JOIN mounts AS mount ON mount.mount_blob = ancestor.blob_id
  WHERE ancestor.distance < 256
),
invocations AS (
  SELECT invocation.blob_id, invocation.invocation_occurrence_id,
         invocation.invocation_start_byte, head.macro_name
  FROM source_rust_item_macro_expansions AS invocation
  CROSS JOIN source_rust_macro_invocations AS head
    ON head.blob_id = invocation.blob_id
   AND head.occurrence_id = invocation.invocation_occurrence_id
  WHERE invocation.source_position IN (0, 1)
    AND invocation.blob_id IN (SELECT member.value FROM json_each(?2) AS member)
),
visible AS (
  SELECT invocations.blob_id, invocations.invocation_occurrence_id, macro.passthrough,
         macro.decoration_cfg, 0 AS distance, macro.scope_start, macro.visible_after, '' AS shadow_order, macro.activation
  FROM invocations
  CROSS JOIN macros AS macro
    ON macro.blob_id = invocations.blob_id
   AND macro.macro_name = invocations.macro_name
   AND macro.visible_after <= invocations.invocation_start_byte
   AND macro.scope_start <= invocations.invocation_start_byte
   AND invocations.invocation_start_byte < macro.scope_end
  UNION ALL
  SELECT invocations.blob_id, invocations.invocation_occurrence_id, macro.passthrough,
         macro.decoration_cfg, 0 AS distance, macro.scope_start, macro.visible_after, macro.shadow_order, macro.activation
  FROM invocations
  CROSS JOIN exported AS macro
    ON macro.blob_id = invocations.blob_id
   AND macro.macro_name = invocations.macro_name
   AND macro.visible_after <= invocations.invocation_start_byte
   AND macro.scope_start <= invocations.invocation_start_byte
   AND invocations.invocation_start_byte < macro.scope_end
  UNION ALL
  SELECT invocations.blob_id, invocations.invocation_occurrence_id, ancestor.passthrough,
         ancestor.decoration_cfg, ancestor.distance, ancestor.scope_start, ancestor.visible_after, ancestor.shadow_order, ancestor.activation
  FROM invocations
  CROSS JOIN inherited AS ancestor
    ON ancestor.blob_id = invocations.blob_id
   AND ancestor.macro_name = invocations.macro_name
),
chosen AS (
  SELECT blob_id, invocation_occurrence_id, passthrough, decoration_cfg, activation,
         row_number() OVER (PARTITION BY blob_id, invocation_occurrence_id
                            ORDER BY distance, scope_start DESC, visible_after DESC, shadow_order DESC) AS rank
  FROM visible WHERE activation<>0
), cfg_if AS (
  -- The producer accepts this spelling only with the documented structural
  -- arm grammar, reparses just the item interiors, and attaches ordered cfg
  -- guards to their source properties. Selection remains crate-owned.
  SELECT invocation.blob_id, invocation.invocation_occurrence_id,
         'always' AS decoration_cfg, 0 AS no_route
  FROM invocations AS invocation
  CROSS JOIN source_rust_item_macro_expansions AS expansion
    ON expansion.blob_id=invocation.blob_id
   AND expansion.invocation_occurrence_id=invocation.invocation_occurrence_id
  WHERE invocation.macro_name IN ('cfg_if', 'cfg_if::cfg_if')
    AND expansion.expansion_kind=0
    AND NOT EXISTS (SELECT 1 FROM chosen
                    WHERE chosen.blob_id=invocation.blob_id
                      AND chosen.invocation_occurrence_id=invocation.invocation_occurrence_id)
), no_route AS (
  -- A selected no-item arm has no native gap, which closes its module route
  -- even when another arm of the same macro is an item passthrough. Do not
  -- override a crate route proved by the item-passthrough query above.
  SELECT invocation.blob_id, invocation.invocation_occurrence_id,
         'expression [{"Any":0}]' AS decoration_cfg, 1 AS no_route
  FROM invocations AS invocation
  WHERE invocation.macro_name IS NOT NULL
    AND EXISTS (SELECT 1 FROM source_rust_macro_inputs AS input
                WHERE input.blob_id=invocation.blob_id
                  AND input.invocation_occurrence_id=invocation.invocation_occurrence_id
                  AND input.native_gap_site IS NULL)
    AND NOT EXISTS (SELECT 1 FROM chosen
                    WHERE chosen.blob_id=invocation.blob_id
                      AND chosen.invocation_occurrence_id=invocation.invocation_occurrence_id
                      AND chosen.rank=1 AND (chosen.activation=-1 OR chosen.passthrough=1))
  UNION
  -- A same-named local macro_rules definition is not enough to make an
  -- invocation visible. Keep unknown external and prelude macros open.
  SELECT invocation.blob_id, invocation.invocation_occurrence_id,
         'expression [{"Any":0}]' AS decoration_cfg, 1 AS no_route
  FROM invocations AS invocation
  WHERE invocation.macro_name IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM chosen
                    WHERE chosen.blob_id=invocation.blob_id
                      AND chosen.invocation_occurrence_id=invocation.invocation_occurrence_id
                      AND chosen.rank=1)
    AND EXISTS (SELECT 1 FROM rust_item_macros AS definition
                WHERE definition.macro_name=invocation.macro_name
                  AND definition.blob_id IN (SELECT member.value FROM json_each(?2) AS member))
    AND NOT EXISTS (SELECT 1 FROM rust_item_macros AS definition
                    CROSS JOIN source_rust_declaration_properties AS properties
                      ON properties.blob_id=definition.blob_id
                     AND properties.declaration_id=definition.declaration_id
                    WHERE definition.macro_name=invocation.macro_name
                      AND properties.macro_exported=1
                      AND definition.blob_id IN (SELECT member.value FROM json_each(?2) AS member))
    AND NOT EXISTS (SELECT 1 FROM source_rust_import_targets AS imported
                    WHERE imported.blob_id IN (SELECT member.value FROM json_each(?2) AS member)
                      AND (imported.bound_name=invocation.macro_name
                           OR imported.is_glob=1 OR imported.is_macro_use=1))
    AND NOT EXISTS (SELECT 1 FROM source_rust_module_declarations AS module
                    WHERE module.blob_id IN (SELECT member.value FROM json_each(?2) AS member)
                      AND module.macro_use=1)
    -- A member file whose own root is or may be `macro_use` (`#![macro_use]`,
    -- `#![cfg_attr(.., macro_use)]`) also keeps the invocation open (#15837).
    AND NOT EXISTS (SELECT 1 FROM json_each(?2) AS member
                    WHERE @root_macro_use_form(member.value) <> 0)
    AND invocation.macro_name NOT IN (
      'assert', 'assert_eq', 'assert_matches', 'assert_ne', 'asm', 'cfg',
      'column', 'compile_error', 'concat', 'concat_bytes', 'concat_idents',
      'dbg', 'debug_assert', 'debug_assert_eq', 'debug_assert_ne', 'env',
      'eprint', 'eprintln', 'file', 'format', 'format_args', 'format_args_nl',
      'global_asm', 'include', 'include_bytes', 'include_str', 'line',
      'log_syntax', 'matches', 'module_path', 'naked_asm', 'offset_of',
      'option_env', 'panic', 'print', 'println', 'stringify', 'thread_local',
      'todo', 'trace_macros', 'unimplemented', 'unreachable', 'vec', 'write',
      'writeln'
    )
)
SELECT blob_id, invocation_occurrence_id, decoration_cfg, 0 AS no_route FROM chosen
WHERE rank=1 AND activation=1 AND passthrough=1 AND decoration_cfg IS NOT NULL
UNION ALL
SELECT blob_id, invocation_occurrence_id, decoration_cfg, no_route FROM cfg_if
UNION ALL
SELECT blob_id, invocation_occurrence_id, decoration_cfg, no_route FROM no_route
WHERE NOT EXISTS (SELECT 1 FROM cfg_if
                  WHERE cfg_if.blob_id=no_route.blob_id
                    AND cfg_if.invocation_occurrence_id=no_route.invocation_occurrence_id)
UNION ALL
-- A possible later definition invalidates a same-file replay proof even when
-- lowering recorded no native gap. Carry the uncertainty to the inventory,
-- but do not admit it as a module-walk gate.
SELECT blob_id, invocation_occurrence_id, '', 2 FROM chosen
WHERE rank=1 AND activation=-1
ORDER BY blob_id, invocation_occurrence_id;
