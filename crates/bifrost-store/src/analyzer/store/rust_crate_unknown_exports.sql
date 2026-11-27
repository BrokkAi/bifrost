INSERT INTO cr_gaps(
 gap_kind,subject,detail,inventory_owner_module,inventory_source_module,inventory_source_path,
 inventory_extra,inventory_namespace,inventory_secondary_namespace,inventory_binding_name,inventory_visibility
)
SELECT 'unknown_activation', candidate.module_path || '::' || candidate.identifier,
       json_object('subject_level', 'binding', 'member_blob', candidate.blob_id,
                   'declaration_id', candidate.declaration_id,
                   'cfg_condition', candidate.cfg_condition),
       CASE WHEN candidate.macro_exported=1 THEN 'crate' ELSE candidate.module_path END,
       candidate.module_path,placed.rel_path,
       row_number() OVER (
          PARTITION BY candidate.module_path,candidate.blob_id,candidate.declaration_id,candidate.identifier
          ORDER BY placed.rel_path
       )>1,
       -- RustDeclarationKind source codes. Associated items and fields do
       -- not introduce module names. Only a struct with a constructor
       -- contributes its name in both the Type and Value namespaces.
       CASE WHEN candidate.declaration_kind IN (0,1,2,3,4,5,13) THEN 'type'
            WHEN candidate.declaration_kind IN (6,7,10,11) THEN 'value'
            WHEN candidate.declaration_kind=12 THEN 'macro' ELSE '' END,
       CASE WHEN candidate.declaration_kind=0 AND properties.constructor_non_exhaustive IS NOT NULL
            THEN 'value' END,
       -- A nested macro_export binds at the root. The legacy gap subject
       -- still identifies the declaration in its emitting module.
       CASE WHEN candidate.macro_exported=1 AND candidate.module_path<>'crate'
            THEN candidate.identifier END,
       CASE WHEN candidate.macro_exported=1 THEN 'public' ELSE candidate.visibility END
FROM cr_source_declarations AS candidate
CROSS JOIN source_rust_declaration_properties properties
 ON properties.blob_id=candidate.blob_id AND properties.declaration_id=candidate.declaration_id
LEFT JOIN cr_members placed ON placed.module_path=candidate.module_path
 AND placed.blob_id=candidate.blob_id AND placed.scope_ordinal=candidate.module_scope_ordinal
WHERE candidate.nearest_declaration_boundary=0 AND candidate.activation=-1
UNION ALL
-- A conditional `use` import has no declaration candidate and can bind any
-- namespace. Retain its selected uncertainty alongside conditional
-- declarations instead of proving absence merely because it cannot contribute
-- an active import binding.
SELECT 'unknown_activation', imports.module_path ||
       CASE WHEN imports.is_glob=1 THEN '' ELSE '::' || imports.bound_name END,
       json_object('subject_level', CASE WHEN imports.is_glob=1 THEN 'module' ELSE 'binding' END,
                   'member_blob', imports.blob_id,
                   'import_ordinal', imports.import_ordinal,
                   'cfg_condition', imports.cfg_condition),
        imports.module_path,imports.module_path,imports.rel_path,
        row_number() OVER (
          PARTITION BY imports.module_path,imports.blob_id,imports.import_ordinal
          ORDER BY imports.rel_path
        )>1,
        NULL,NULL,NULL,imports.visibility
FROM cr_member_imports AS imports
WHERE cr_cfg(imports.cfg_condition, ?1)=-1 AND imports.local_start IS NULL
  AND imports.is_extern_crate=0
  AND (imports.bound_name IS NOT NULL OR imports.is_glob=1)
UNION ALL
-- A conditional `extern crate` binds its alias only in the type namespace
-- (#14762). Underscore aliases (`extern crate dep as _;`) have bound_name IS
-- NULL and bind no type name.
SELECT 'unknown_activation', imports.module_path || '::' || imports.bound_name,
       json_object('subject_level', 'binding',
                   'namespace', 'type',
                   'member_blob', imports.blob_id,
                   'import_ordinal', imports.import_ordinal,
                   'cfg_condition', imports.cfg_condition),
        imports.module_path,imports.module_path,imports.rel_path,
        row_number() OVER (
          PARTITION BY imports.module_path,imports.blob_id,imports.import_ordinal
          ORDER BY imports.rel_path
        )>1,
        'type',NULL,NULL,imports.visibility
FROM cr_member_imports AS imports
WHERE cr_cfg(imports.cfg_condition, ?1)=-1 AND imports.local_start IS NULL
  AND imports.is_extern_crate=1 AND imports.bound_name IS NOT NULL
UNION ALL
-- Macro-scoped activation gap for a conditional `extern crate` that may import
-- all exported macros (`#[macro_use]`, `#[cfg_attr(..., macro_use)]`,
-- malformed/unknown attributes, or legacy pre-migration NULL scope; #14875).
-- Binding-level evidence scopes this unnamed owner blocker to the macro
-- namespace (same pattern as #13030), leaving value and type bindings closed.
SELECT 'unknown_activation', imports.module_path,
       json_object('subject_level', 'binding',
                   'namespace', 'macro',
                   'member_blob', imports.blob_id,
                   'import_ordinal', imports.import_ordinal,
                   'cfg_condition', imports.cfg_condition),
        imports.module_path,imports.module_path,imports.rel_path,
        row_number() OVER (
          PARTITION BY imports.module_path,imports.blob_id,imports.import_ordinal
          ORDER BY imports.rel_path
        )>1,
        'macro',NULL,NULL,imports.visibility
FROM cr_member_imports AS imports
WHERE cr_cfg(imports.cfg_condition, ?1)=-1 AND imports.local_start IS NULL
  AND imports.is_extern_crate=1
  AND (imports.macro_use_scope=2
       OR imports.macro_use_scope IS NULL
       OR imports.is_macro_use=1
       OR (imports.macro_use_scope=1
           AND (imports.macro_use_names IS NULL OR json_array_length(imports.macro_use_names)=0)))
UNION ALL
-- Macro-scoped activation gaps for a conditional `extern crate` with a bounded
-- selective list (`#[macro_use(a, b)]` or `#[cfg_attr(..., macro_use(a))]`;
-- #14875). Emitted per listed macro name even when `bound_name IS NULL` (`as _`).
SELECT 'unknown_activation', imports.module_path || '::' || macro_name.value,
       json_object('subject_level', 'binding',
                   'namespace', 'macro',
                   'member_blob', imports.blob_id,
                   'import_ordinal', imports.import_ordinal,
                   'cfg_condition', imports.cfg_condition),
        imports.module_path,imports.module_path,imports.rel_path,
        row_number() OVER (
          PARTITION BY imports.module_path,imports.blob_id,imports.import_ordinal,macro_name.value
          ORDER BY imports.rel_path
        )>1,
        'macro',NULL,NULL,imports.visibility
FROM cr_member_imports AS imports
CROSS JOIN json_each(imports.macro_use_names) AS macro_name
WHERE cr_cfg(imports.cfg_condition, ?1)=-1 AND imports.local_start IS NULL
  AND imports.is_extern_crate=1
  AND imports.is_macro_use=0
  AND imports.macro_use_scope=1
  AND imports.macro_use_names IS NOT NULL
  AND json_array_length(imports.macro_use_names)>0
