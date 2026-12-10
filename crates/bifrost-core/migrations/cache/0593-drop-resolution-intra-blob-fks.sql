-- #16907: preserve rows while replacing same-publication composite references.

CREATE TABLE "__16907_python_binding_guards"(
 blob_id INTEGER NOT NULL REFERENCES python_binding_source(blob_id) ON DELETE CASCADE,
 guard INTEGER NOT NULL,
 parent INTEGER,
 site INTEGER NOT NULL,
 execution_scope INTEGER NOT NULL,
 kind INTEGER NOT NULL,
 arm INTEGER NOT NULL,
 predicate INTEGER,
 PRIMARY KEY(blob_id,guard),
 FOREIGN KEY(blob_id,parent) REFERENCES python_binding_guards(blob_id,guard)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_python_binding_guards" SELECT * FROM "python_binding_guards";
DROP TABLE "python_binding_guards";
ALTER TABLE "__16907_python_binding_guards" RENAME TO "python_binding_guards";

CREATE INDEX python_binding_guards_execution ON python_binding_guards(blob_id,execution_scope);

CREATE INDEX python_binding_guards_parent ON python_binding_guards(blob_id,parent);

CREATE TABLE "__16907_python_binding_imports"(
 blob_id INTEGER NOT NULL REFERENCES python_binding_source(blob_id) ON DELETE CASCADE,
 import_site INTEGER NOT NULL,
 form INTEGER NOT NULL CHECK(form BETWEEN 0 AND 2),
 relative_level INTEGER NOT NULL CHECK(relative_level>=0),
 module_segments INTEGER NOT NULL CHECK(module_segments>=0),
 binding_event INTEGER, route BLOB NOT NULL CHECK(json_valid(route, 8) AND json_type(route) = 'array'),
 PRIMARY KEY(blob_id,import_site)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_python_binding_imports" SELECT * FROM "python_binding_imports";
DROP TABLE "python_binding_imports";
ALTER TABLE "__16907_python_binding_imports" RENAME TO "python_binding_imports";

CREATE INDEX python_binding_imports_event ON python_binding_imports(blob_id,binding_event);

CREATE TABLE "__16907_python_binding_predicates"(
 blob_id INTEGER NOT NULL REFERENCES python_binding_source(blob_id) ON DELETE CASCADE,
 predicate INTEGER NOT NULL,
 kind INTEGER NOT NULL,
 operand INTEGER,
 PRIMARY KEY(blob_id,predicate)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_python_binding_predicates" SELECT * FROM "python_binding_predicates";
DROP TABLE "python_binding_predicates";
ALTER TABLE "__16907_python_binding_predicates" RENAME TO "python_binding_predicates";

CREATE INDEX python_binding_predicates_operand ON python_binding_predicates(blob_id,operand);

CREATE TABLE "__16907_python_member_operations"(
 id INTEGER PRIMARY KEY,
 blob_id INTEGER NOT NULL REFERENCES python_binding_source(blob_id) ON DELETE CASCADE,
 site INTEGER NOT NULL, name_site INTEGER NOT NULL,
 form INTEGER NOT NULL CHECK(form BETWEEN 0 AND 6),
 effect INTEGER NOT NULL CHECK(effect BETWEEN 0 AND 2),
 name_kind INTEGER NOT NULL CHECK(name_kind BETWEEN 0 AND 2),
 callee_reference INTEGER, receiver_reference INTEGER, receiver_slot INTEGER,
 UNIQUE(blob_id,site,form),
 CHECK(effect=CASE form WHEN 0 THEN 0 WHEN 2 THEN 2 ELSE 1 END),
 FOREIGN KEY(blob_id,site) REFERENCES python_member_sites(blob_id,site),
 FOREIGN KEY(blob_id,name_site) REFERENCES python_member_sites(blob_id,site),
 FOREIGN KEY(blob_id,receiver_slot) REFERENCES python_member_type_slots(blob_id,slot)
) STRICT;

INSERT INTO "__16907_python_member_operations" SELECT * FROM "python_member_operations";
DROP TABLE "python_member_operations";
ALTER TABLE "__16907_python_member_operations" RENAME TO "python_member_operations";

CREATE INDEX python_member_operations_any_writes ON python_member_operations(effect,blob_id,site) WHERE name_kind=2 AND effect IN (1,2);

CREATE INDEX python_member_operations_callee ON python_member_operations(blob_id,callee_reference);

CREATE INDEX python_member_operations_inventory ON python_member_operations(blob_id,name_kind,effect,site);

CREATE INDEX python_member_operations_name_site ON python_member_operations(blob_id,name_site);

CREATE INDEX python_member_operations_receiver ON python_member_operations(blob_id,receiver_reference);

CREATE INDEX python_member_operations_slot ON python_member_operations(blob_id,receiver_slot);

CREATE TABLE "__16907_python_member_sites"(
 blob_id INTEGER NOT NULL REFERENCES python_binding_source(blob_id) ON DELETE CASCADE,
 site INTEGER NOT NULL CHECK(site>=0),
 scope INTEGER NOT NULL,
 start_byte INTEGER NOT NULL CHECK(start_byte>=0),
 end_byte INTEGER NOT NULL CHECK(end_byte>=start_byte),
 write_receiver INTEGER,
 write_value INTEGER,
 PRIMARY KEY(blob_id,site),
 FOREIGN KEY(blob_id,write_receiver) REFERENCES python_member_type_slots(blob_id,slot) DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY(blob_id,write_value) REFERENCES python_member_type_slots(blob_id,slot) DEFERRABLE INITIALLY DEFERRED,
 CHECK(write_value IS NULL OR write_receiver IS NOT NULL)
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_python_member_sites" SELECT * FROM "python_member_sites";
DROP TABLE "python_member_sites";
ALTER TABLE "__16907_python_member_sites" RENAME TO "python_member_sites";

CREATE INDEX python_member_sites_scope ON python_member_sites(blob_id,scope);

CREATE INDEX python_member_sites_write_receiver ON python_member_sites(blob_id,write_receiver) WHERE write_receiver IS NOT NULL;

CREATE INDEX python_member_sites_write_value ON python_member_sites(blob_id,write_value) WHERE write_value IS NOT NULL;

CREATE TABLE "__16907_python_module_registry_writes"(
 blob_id INTEGER NOT NULL REFERENCES python_binding_source(blob_id) ON DELETE CASCADE,
 registry_reference INTEGER NOT NULL,
 key_reference INTEGER NOT NULL,
 value_reference INTEGER,
 top_level INTEGER NOT NULL CHECK(top_level IN (0,1)),
 PRIMARY KEY(blob_id, registry_reference)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_python_module_registry_writes" SELECT * FROM "python_module_registry_writes";
DROP TABLE "python_module_registry_writes";
ALTER TABLE "__16907_python_module_registry_writes" RENAME TO "python_module_registry_writes";

CREATE INDEX python_module_registry_writes_key ON python_module_registry_writes(blob_id,key_reference);

CREATE INDEX python_module_registry_writes_value ON python_module_registry_writes(blob_id,value_reference);

CREATE TABLE "__16907_resolution_binary_operations" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  output_slot INTEGER NOT NULL CHECK(output_slot >= 0),
  left_slot INTEGER NOT NULL CHECK(left_slot >= 0),
  right_slot INTEGER NOT NULL CHECK(right_slot >= 0),
  operator INTEGER NOT NULL,
  right_reference INTEGER NOT NULL,
  PRIMARY KEY(blob_id, output_slot)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_binary_operations" SELECT * FROM "resolution_binary_operations";
DROP TABLE "resolution_binary_operations";
ALTER TABLE "__16907_resolution_binary_operations" RENAME TO "resolution_binary_operations";

CREATE INDEX resolution_binary_operations_left ON resolution_binary_operations(blob_id, left_slot);

CREATE INDEX resolution_binary_operations_right ON resolution_binary_operations(blob_id, right_slot);

CREATE TABLE "__16907_resolution_binding_directives"(
 blob_id INTEGER NOT NULL,
 reference INTEGER NOT NULL,
 kind INTEGER NOT NULL,
 name TEXT NOT NULL,
 target INTEGER,
 PRIMARY KEY(blob_id,reference),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_binding_directives" SELECT * FROM "resolution_binding_directives";
DROP TABLE "resolution_binding_directives";
ALTER TABLE "__16907_resolution_binding_directives" RENAME TO "resolution_binding_directives";

CREATE INDEX resolution_binding_directives_target ON resolution_binding_directives(blob_id,target);

CREATE TABLE "__16907_resolution_binding_events"(
 blob_id INTEGER NOT NULL,
 event INTEGER NOT NULL,
 slot INTEGER NOT NULL,
 target INTEGER NOT NULL,
 kind INTEGER NOT NULL,
 authored INTEGER,
 value_slot INTEGER,
 execution_scope INTEGER NOT NULL,
 entry_byte INTEGER NOT NULL CHECK(entry_byte>=0),
 commit_byte INTEGER NOT NULL CHECK(commit_byte>=entry_byte),
 phase INTEGER NOT NULL CHECK(phase>=0),
 source_reference INTEGER,
 PRIMARY KEY(blob_id,event),
 FOREIGN KEY(blob_id,slot) REFERENCES resolution_binding_slots(blob_id,slot) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_binding_events" SELECT * FROM "resolution_binding_events";
DROP TABLE "resolution_binding_events";
ALTER TABLE "__16907_resolution_binding_events" RENAME TO "resolution_binding_events";

CREATE INDEX resolution_binding_events_authored ON resolution_binding_events(blob_id,authored);

CREATE INDEX resolution_binding_events_cell ON resolution_binding_events(blob_id,slot,execution_scope,commit_byte,phase,event);

CREATE INDEX resolution_binding_events_execution ON resolution_binding_events(blob_id,execution_scope);

CREATE INDEX resolution_binding_events_source ON resolution_binding_events(blob_id,source_reference,event);

CREATE INDEX resolution_binding_events_target ON resolution_binding_events(blob_id,target);

CREATE TABLE "__16907_resolution_binding_observations"(
 blob_id INTEGER NOT NULL,
 reference INTEGER NOT NULL,
 execution_scope INTEGER NOT NULL,
 point_byte INTEGER NOT NULL CHECK(point_byte>=0),
 deferred INTEGER NOT NULL CHECK(deferred IN (0,1)),
 PRIMARY KEY(blob_id,reference),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_binding_observations" SELECT * FROM "resolution_binding_observations";
DROP TABLE "resolution_binding_observations";
ALTER TABLE "__16907_resolution_binding_observations" RENAME TO "resolution_binding_observations";

CREATE INDEX resolution_binding_observations_execution ON resolution_binding_observations(blob_id,execution_scope);

CREATE TABLE "__16907_resolution_binding_scopes"(
 blob_id INTEGER NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
 scope INTEGER NOT NULL,
 parent_scope INTEGER,
 PRIMARY KEY(blob_id,scope)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_binding_scopes" SELECT * FROM "resolution_binding_scopes";
DROP TABLE "resolution_binding_scopes";
ALTER TABLE "__16907_resolution_binding_scopes" RENAME TO "resolution_binding_scopes";

CREATE INDEX resolution_binding_scopes_parent ON resolution_binding_scopes(blob_id,parent_scope);

CREATE TABLE "__16907_resolution_binding_slots"(
 blob_id INTEGER NOT NULL,
 slot INTEGER NOT NULL,
 scope INTEGER NOT NULL,
 name TEXT NOT NULL,
 whole_scope INTEGER NOT NULL CHECK(whole_scope IN (0,1)),
 PRIMARY KEY(blob_id,slot),
 FOREIGN KEY(blob_id,scope) REFERENCES resolution_binding_scopes(blob_id,scope) ON DELETE CASCADE,
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_binding_slots" SELECT * FROM "resolution_binding_slots";
DROP TABLE "resolution_binding_slots";
ALTER TABLE "__16907_resolution_binding_slots" RENAME TO "resolution_binding_slots";

CREATE INDEX resolution_binding_slots_name ON resolution_binding_slots(blob_id,scope,name);

CREATE TABLE "__16907_resolution_call_arguments" (
  blob_id             INTEGER NOT NULL,
  call_site           INTEGER NOT NULL CHECK(call_site >= 0),
  list_ordinal        INTEGER NOT NULL CHECK(list_ordinal >= 0),
  ordinal             INTEGER NOT NULL CHECK(ordinal >= 0),
  value_semantic_key  INTEGER NOT NULL CHECK(value_semantic_key >= 0),
  label               TEXT CHECK(label IS NULL OR length(label) > 0),
  PRIMARY KEY(blob_id, call_site, list_ordinal, ordinal),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_call_arguments" SELECT * FROM "resolution_call_arguments";
DROP TABLE "resolution_call_arguments";
ALTER TABLE "__16907_resolution_call_arguments" RENAME TO "resolution_call_arguments";

CREATE INDEX resolution_call_arguments_value_semantic_key
  ON resolution_call_arguments(blob_id, value_semantic_key);

CREATE TABLE "__16907_resolution_callable_parameter_semantics" (
  blob_id        INTEGER NOT NULL,
  callable_site  INTEGER NOT NULL CHECK(callable_site >= 0),
  parameter_site INTEGER NOT NULL CHECK(parameter_site >= 0),
  list_ordinal   INTEGER NOT NULL CHECK(list_ordinal >= 0),
  ordinal        INTEGER NOT NULL CHECK(ordinal >= 0),
  label          TEXT NOT NULL CHECK(length(label) > 0),
  has_default    INTEGER NOT NULL CHECK(has_default IN (0, 1)),
  PRIMARY KEY(blob_id, callable_site, list_ordinal, ordinal),
  UNIQUE(blob_id, parameter_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) STRICT;

INSERT INTO "__16907_resolution_callable_parameter_semantics" SELECT * FROM "resolution_callable_parameter_semantics";
DROP TABLE "resolution_callable_parameter_semantics";
ALTER TABLE "__16907_resolution_callable_parameter_semantics" RENAME TO "resolution_callable_parameter_semantics";

CREATE TABLE "__16907_resolution_closure_literals"(
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  value_slot INTEGER NOT NULL CHECK(value_slot >= 0),
  complete INTEGER NOT NULL CHECK(complete IN (0,1)),
  parameter_count INTEGER NOT NULL CHECK(parameter_count >= 0 AND (complete = 1 OR parameter_count = 0)),
  return_count INTEGER NOT NULL CHECK(return_count >= 0),
  result_slot INTEGER CHECK(result_slot IS NULL OR result_slot >= 0),
  PRIMARY KEY(blob_id, value_slot)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_closure_literals" SELECT * FROM "resolution_closure_literals";
DROP TABLE "resolution_closure_literals";
ALTER TABLE "__16907_resolution_closure_literals" RENAME TO "resolution_closure_literals";

CREATE INDEX resolution_closure_literals_result
  ON resolution_closure_literals(blob_id, result_slot);

CREATE TABLE "__16907_resolution_closure_members"(
  blob_id INTEGER NOT NULL,
  value_slot INTEGER NOT NULL CHECK(value_slot >= 0),
  kind INTEGER NOT NULL CHECK(kind IN (0,1)),
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  slot INTEGER NOT NULL CHECK(slot >= 0),
  binder_site INTEGER CHECK(binder_site IS NULL OR binder_site >= 0),
  annotated INTEGER CHECK(annotated IS NULL OR annotated IN (0,1)),
  CHECK((kind = 0) = (binder_site IS NOT NULL)),
  CHECK((kind = 0) = (annotated IS NOT NULL)),
  PRIMARY KEY(blob_id, value_slot, kind, ordinal),
  FOREIGN KEY(blob_id, value_slot) REFERENCES resolution_closure_literals(blob_id, value_slot) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_closure_members" SELECT * FROM "resolution_closure_members";
DROP TABLE "resolution_closure_members";
ALTER TABLE "__16907_resolution_closure_members" RENAME TO "resolution_closure_members";

CREATE INDEX resolution_closure_members_slot
  ON resolution_closure_members(blob_id, slot);

CREATE TABLE "__16907_resolution_compilation_imports" (
  blob_id INTEGER NOT NULL,
  import_site INTEGER NOT NULL,
  PRIMARY KEY(blob_id, import_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_compilation_imports" SELECT * FROM "resolution_compilation_imports";
DROP TABLE "resolution_compilation_imports";
ALTER TABLE "__16907_resolution_compilation_imports" RENAME TO "resolution_compilation_imports";

CREATE TABLE "__16907_resolution_declared_type_arguments" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  owner_slot INTEGER NOT NULL,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  argument_slot INTEGER NOT NULL,
  PRIMARY KEY(blob_id, owner_slot, ordinal)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_declared_type_arguments" SELECT * FROM "resolution_declared_type_arguments";
DROP TABLE "resolution_declared_type_arguments";
ALTER TABLE "__16907_resolution_declared_type_arguments" RENAME TO "resolution_declared_type_arguments";

CREATE INDEX resolution_declared_type_arguments_argument
  ON resolution_declared_type_arguments(blob_id, argument_slot, owner_slot);

CREATE TABLE "__16907_resolution_extension_receivers" (
  blob_id                   INTEGER NOT NULL,
  callable_site             INTEGER NOT NULL CHECK(callable_site >= 0),
  receiver_type_semantic_key INTEGER NOT NULL CHECK(receiver_type_semantic_key >= 0),
  PRIMARY KEY(blob_id, callable_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_extension_receivers" SELECT * FROM "resolution_extension_receivers";
DROP TABLE "resolution_extension_receivers";
ALTER TABLE "__16907_resolution_extension_receivers" RENAME TO "resolution_extension_receivers";

CREATE INDEX resolution_extension_receivers_receiver_type_semantic_key
  ON resolution_extension_receivers(blob_id, receiver_type_semantic_key);

CREATE TABLE "__16907_resolution_function_shape_parameters"(
  blob_id INTEGER NOT NULL,
  owner_slot INTEGER NOT NULL CHECK(owner_slot >= 0),
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  parameter_slot INTEGER NOT NULL CHECK(parameter_slot >= 0),
  indirection INTEGER NOT NULL CHECK(indirection >= 0),
  reference_indirection INTEGER NOT NULL CHECK(reference_indirection >= 0),
  PRIMARY KEY(blob_id, owner_slot, ordinal),
  FOREIGN KEY(blob_id, owner_slot) REFERENCES resolution_function_shapes(blob_id, owner_slot) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_function_shape_parameters" SELECT * FROM "resolution_function_shape_parameters";
DROP TABLE "resolution_function_shape_parameters";
ALTER TABLE "__16907_resolution_function_shape_parameters" RENAME TO "resolution_function_shape_parameters";

CREATE INDEX resolution_function_shape_parameters_parameter
  ON resolution_function_shape_parameters(blob_id, parameter_slot);

CREATE TABLE "__16907_resolution_function_shapes"(
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  owner_slot INTEGER NOT NULL CHECK(owner_slot >= 0),
  trait_slot INTEGER NOT NULL CHECK(trait_slot >= 0),
  parameter_count INTEGER NOT NULL CHECK(parameter_count >= 0),
  result_slot INTEGER CHECK(result_slot IS NULL OR result_slot >= 0),
  result_indirection INTEGER CHECK(result_indirection IS NULL OR result_indirection >= 0),
  result_reference_indirection INTEGER CHECK(result_reference_indirection IS NULL OR result_reference_indirection >= 0),
  CHECK((result_slot IS NULL) = (result_indirection IS NULL)),
  CHECK((result_slot IS NULL) = (result_reference_indirection IS NULL)),
  PRIMARY KEY(blob_id, owner_slot)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_function_shapes" SELECT * FROM "resolution_function_shapes";
DROP TABLE "resolution_function_shapes";
ALTER TABLE "__16907_resolution_function_shapes" RENAME TO "resolution_function_shapes";

CREATE INDEX resolution_function_shapes_result
  ON resolution_function_shapes(blob_id, result_slot);

CREATE INDEX resolution_function_shapes_trait
  ON resolution_function_shapes(blob_id, trait_slot);

CREATE TABLE "__16907_resolution_generic_formal_defaults" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  owner_definition INTEGER NOT NULL,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  default_slot INTEGER NOT NULL,
  PRIMARY KEY(blob_id, owner_definition, ordinal)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_generic_formal_defaults" SELECT * FROM "resolution_generic_formal_defaults";
DROP TABLE "resolution_generic_formal_defaults";
ALTER TABLE "__16907_resolution_generic_formal_defaults" RENAME TO "resolution_generic_formal_defaults";

CREATE INDEX resolution_generic_formal_defaults_slot ON resolution_generic_formal_defaults(blob_id, default_slot);

CREATE TABLE "__16907_resolution_generic_formals" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  owner_definition INTEGER NOT NULL,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  parameter_definition INTEGER NOT NULL,
  PRIMARY KEY(blob_id, owner_definition, ordinal),
  UNIQUE(blob_id, parameter_definition)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_generic_formals" SELECT * FROM "resolution_generic_formals";
DROP TABLE "resolution_generic_formals";
ALTER TABLE "__16907_resolution_generic_formals" RENAME TO "resolution_generic_formals";

CREATE INDEX resolution_generic_formals_parameter
  ON resolution_generic_formals(blob_id, parameter_definition, owner_definition);

CREATE TABLE "__16907_resolution_generic_type_alias_parameters" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  alias_definition INTEGER NOT NULL,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  parameter_definition INTEGER NOT NULL,
  target_slot INTEGER NOT NULL,
  indirection_delta INTEGER NOT NULL CHECK(indirection_delta BETWEEN -128 AND 127),
  reference_indirection_delta INTEGER NOT NULL CHECK(reference_indirection_delta BETWEEN -128 AND 127),
  PRIMARY KEY(blob_id, alias_definition, ordinal),
  UNIQUE(blob_id, parameter_definition)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_generic_type_alias_parameters" SELECT * FROM "resolution_generic_type_alias_parameters";
DROP TABLE "resolution_generic_type_alias_parameters";
ALTER TABLE "__16907_resolution_generic_type_alias_parameters" RENAME TO "resolution_generic_type_alias_parameters";

CREATE INDEX resolution_generic_type_alias_parameters_target
  ON resolution_generic_type_alias_parameters(blob_id, target_slot, alias_definition);

CREATE TABLE "__16907_resolution_go_package_imports"(
  blob_id INTEGER NOT NULL,
  definition_key INTEGER NOT NULL CHECK(definition_key>=0),
  source_site INTEGER NOT NULL CHECK(source_site BETWEEN 0 AND 4294967295),
  file_scope_key INTEGER NOT NULL CHECK(file_scope_key>=0),
  spelling_choice_key INTEGER NOT NULL CHECK(spelling_choice_key>=0),
  start_byte INTEGER NOT NULL CHECK(start_byte>=0),
  end_byte INTEGER NOT NULL CHECK(end_byte>=start_byte),
  kind TEXT NOT NULL CHECK(kind IN ('named','blank')),
  PRIMARY KEY(blob_id,definition_key),
  UNIQUE(blob_id,source_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_go_package_imports" SELECT * FROM "resolution_go_package_imports";
DROP TABLE "resolution_go_package_imports";
ALTER TABLE "__16907_resolution_go_package_imports" RENAME TO "resolution_go_package_imports";

CREATE INDEX resolution_go_package_imports_choice ON resolution_go_package_imports(blob_id,spelling_choice_key);

CREATE INDEX resolution_go_package_imports_scope ON resolution_go_package_imports(blob_id,file_scope_key);

CREATE TABLE "__16907_resolution_invocation_roles" (
  blob_id                INTEGER NOT NULL,
  site                   INTEGER NOT NULL CHECK(site >= 0),
  role                   TEXT NOT NULL,
  receiver_semantic_key  INTEGER CHECK(receiver_semantic_key IS NULL OR receiver_semantic_key >= 0),
  result_semantic_key    INTEGER CHECK(result_semantic_key IS NULL OR result_semantic_key >= 0),
  PRIMARY KEY(blob_id, site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_invocation_roles" SELECT * FROM "resolution_invocation_roles";
DROP TABLE "resolution_invocation_roles";
ALTER TABLE "__16907_resolution_invocation_roles" RENAME TO "resolution_invocation_roles";

CREATE INDEX resolution_invocation_roles_receiver_semantic_key
  ON resolution_invocation_roles(blob_id, receiver_semantic_key);

CREATE INDEX resolution_invocation_roles_result_semantic_key
  ON resolution_invocation_roles(blob_id, result_semantic_key);

CREATE TABLE "__16907_resolution_jvm_alias_owner_segments" (
  blob_id  INTEGER NOT NULL,
  alias    INTEGER NOT NULL CHECK(alias >= 0),
  ordinal  INTEGER NOT NULL CHECK(ordinal >= 0),
  spelling TEXT NOT NULL CHECK(length(spelling) > 0),
  PRIMARY KEY(blob_id, alias, ordinal),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_jvm_alias_owner_segments" SELECT * FROM "resolution_jvm_alias_owner_segments";
DROP TABLE "resolution_jvm_alias_owner_segments";
ALTER TABLE "__16907_resolution_jvm_alias_owner_segments" RENAME TO "resolution_jvm_alias_owner_segments";

CREATE TABLE "__16907_resolution_jvm_aliases" (
  blob_id          INTEGER NOT NULL,
  alias            INTEGER NOT NULL CHECK(alias >= 0),
  declaration_site INTEGER NOT NULL CHECK(declaration_site >= 0),
  member_name      TEXT NOT NULL CHECK(length(member_name) > 0),
  kind             TEXT NOT NULL,
  is_static        INTEGER NOT NULL CHECK(is_static IN (0, 1)),
  parameter_count  INTEGER NOT NULL CHECK(parameter_count >= 0),
  status           TEXT NOT NULL,
  PRIMARY KEY(blob_id, alias),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) STRICT;

INSERT INTO "__16907_resolution_jvm_aliases" SELECT * FROM "resolution_jvm_aliases";
DROP TABLE "resolution_jvm_aliases";
ALTER TABLE "__16907_resolution_jvm_aliases" RENAME TO "resolution_jvm_aliases";

CREATE INDEX resolution_jvm_aliases_declaration_site
  ON resolution_jvm_aliases(blob_id, declaration_site);

CREATE INDEX resolution_jvm_aliases_member_name
  ON resolution_jvm_aliases(blob_id, member_name);

CREATE TABLE "__16907_resolution_macro_type_candidates"(
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  output_slot INTEGER NOT NULL CHECK(output_slot >= 0),
  reference_site INTEGER NOT NULL CHECK(reference_site >= 0),
  invocation_site INTEGER NOT NULL CHECK(invocation_site >= 0),
  lexical_import_shadow INTEGER NOT NULL CHECK(lexical_import_shadow IN (0,1)),
  element_count INTEGER NOT NULL CHECK(element_count >= 0),
  segment_count INTEGER NOT NULL CHECK(segment_count > 0),
  PRIMARY KEY(blob_id, output_slot)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_macro_type_candidates" SELECT * FROM "resolution_macro_type_candidates";
DROP TABLE "resolution_macro_type_candidates";
ALTER TABLE "__16907_resolution_macro_type_candidates" RENAME TO "resolution_macro_type_candidates";

CREATE INDEX resolution_macro_type_candidates_reference
  ON resolution_macro_type_candidates(blob_id, reference_site);

CREATE TABLE "__16907_resolution_macro_type_elements"(
  blob_id INTEGER NOT NULL,
  output_slot INTEGER NOT NULL CHECK(output_slot >= 0),
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  element_slot INTEGER NOT NULL CHECK(element_slot >= 0),
  PRIMARY KEY(blob_id, output_slot, ordinal),
  FOREIGN KEY(blob_id, output_slot) REFERENCES resolution_macro_type_candidates(blob_id, output_slot) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_macro_type_elements" SELECT * FROM "resolution_macro_type_elements";
DROP TABLE "resolution_macro_type_elements";
ALTER TABLE "__16907_resolution_macro_type_elements" RENAME TO "resolution_macro_type_elements";

CREATE INDEX resolution_macro_type_elements_element
  ON resolution_macro_type_elements(blob_id, element_slot);

CREATE TABLE "__16907_resolution_member_owner_properties"(
  blob_id                       INTEGER NOT NULL,
  definition_semantic_key       INTEGER NOT NULL CHECK(definition_semantic_key >= 0),
  owner_definition_semantic_key INTEGER NOT NULL CHECK(owner_definition_semantic_key >= 0),
  owner_scope_head_node_key     INTEGER NOT NULL CHECK(owner_scope_head_node_key >= 0),
  member_kind                   TEXT NOT NULL CHECK(member_kind IN (
    'nested_type', 'method', 'constructor', 'field', 'associated_type'
  )),
  member_access                 TEXT NOT NULL CHECK(member_access IN ('instance', 'type')),
  qualifier_compatibility       TEXT NOT NULL CHECK(qualifier_compatibility IN (
    'runtime_only', 'type_only', 'runtime_or_type'
  )), member_name TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(
    blob_id, definition_semantic_key, owner_definition_semantic_key,
    owner_scope_head_node_key, member_kind, member_access, qualifier_compatibility
  ),
  UNIQUE(blob_id, definition_semantic_key),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_member_owner_properties" SELECT * FROM "resolution_member_owner_properties";
DROP TABLE "resolution_member_owner_properties";
ALTER TABLE "__16907_resolution_member_owner_properties" RENAME TO "resolution_member_owner_properties";

CREATE INDEX resolution_member_owner_properties_fk_owner_definition_semantic_key_owner_scope_head_node_key
  ON resolution_member_owner_properties(owner_definition_semantic_key, owner_scope_head_node_key);

CREATE INDEX resolution_member_owner_properties_owner
  ON resolution_member_owner_properties(
    blob_id, owner_definition_semantic_key, definition_semantic_key,
    owner_scope_head_node_key,
    CASE member_kind
      WHEN 'nested_type' THEN 0 WHEN 'method' THEN 1
      WHEN 'constructor' THEN 2 WHEN 'field' THEN 3
      WHEN 'associated_type' THEN 4
    END,
    CASE member_access WHEN 'instance' THEN 0 WHEN 'type' THEN 1 END,
    CASE qualifier_compatibility
      WHEN 'runtime_only' THEN 0 WHEN 'type_only' THEN 1
      WHEN 'runtime_or_type' THEN 2
    END
  );

CREATE TABLE "__16907_resolution_named_argument_labels" (
  blob_id       INTEGER NOT NULL,
  call_site     INTEGER NOT NULL CHECK(call_site >= 0),
  reference_site INTEGER NOT NULL CHECK(reference_site >= 0),
  label         TEXT NOT NULL CHECK(length(label) > 0),
  PRIMARY KEY(blob_id, call_site, reference_site),
  UNIQUE(blob_id, reference_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_named_argument_labels" SELECT * FROM "resolution_named_argument_labels";
DROP TABLE "resolution_named_argument_labels";
ALTER TABLE "__16907_resolution_named_argument_labels" RENAME TO "resolution_named_argument_labels";

CREATE TABLE "__16907_resolution_package_members"(
  blob_id INTEGER NOT NULL,
  token_key INTEGER NOT NULL CHECK(token_key>=0),
  definition_key INTEGER NOT NULL CHECK(definition_key>=0),
  domain_key INTEGER NOT NULL CHECK(domain_key>=0),
  source_site INTEGER NOT NULL CHECK(source_site BETWEEN 0 AND 4294967295),
  root_scope_key INTEGER NOT NULL CHECK(root_scope_key>=0),
  namespace TEXT NOT NULL CHECK(namespace IN ('type','value','callable','package')),
  lookup_key INTEGER NOT NULL CHECK(lookup_key>=0),
  PRIMARY KEY(blob_id,token_key,definition_key),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_package_members" SELECT * FROM "resolution_package_members";
DROP TABLE "resolution_package_members";
ALTER TABLE "__16907_resolution_package_members" RENAME TO "resolution_package_members";

CREATE INDEX resolution_package_members_definition ON resolution_package_members(blob_id,definition_key);

CREATE INDEX resolution_package_members_domain ON resolution_package_members(blob_id,domain_key);

CREATE INDEX resolution_package_members_lookup
  ON resolution_package_members(blob_id,lookup_key);

CREATE INDEX resolution_package_members_scope ON resolution_package_members(blob_id,root_scope_key);

CREATE TABLE "__16907_resolution_package_object_exports" (
  blob_id                INTEGER NOT NULL,
  package_object_site    INTEGER NOT NULL CHECK(package_object_site >= 0),
  member_site            INTEGER NOT NULL CHECK(member_site >= 0),
  package_scope_node_key INTEGER NOT NULL CHECK(package_scope_node_key >= 0),
  PRIMARY KEY(blob_id, package_object_site, member_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_package_object_exports" SELECT * FROM "resolution_package_object_exports";
DROP TABLE "resolution_package_object_exports";
ALTER TABLE "__16907_resolution_package_object_exports" RENAME TO "resolution_package_object_exports";

CREATE INDEX resolution_package_object_exports_member_site
  ON resolution_package_object_exports(blob_id, member_site);

CREATE INDEX resolution_package_object_exports_package_scope_node_key
  ON resolution_package_object_exports(blob_id, package_scope_node_key);

CREATE TABLE "__16907_resolution_package_references" (
  blob_id INTEGER NOT NULL,
  token_key INTEGER NOT NULL CHECK(token_key>=0),
  domain_key INTEGER NOT NULL CHECK(domain_key>=0),
  reference_key INTEGER NOT NULL CHECK(reference_key>=0),
  choice_key INTEGER CHECK(choice_key IS NULL OR choice_key>=0),
  source_site INTEGER NOT NULL CHECK(source_site BETWEEN 0 AND 4294967295),
  root_scope_key INTEGER NOT NULL CHECK(root_scope_key>=0),
  namespace TEXT NOT NULL CHECK(namespace IN ('type','value','callable','package')),
  lookup_key INTEGER NOT NULL CHECK(lookup_key>=0),
  PRIMARY KEY(blob_id,token_key,reference_key),
  UNIQUE(blob_id,reference_key,namespace),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_package_references" SELECT * FROM "resolution_package_references";
DROP TABLE "resolution_package_references";
ALTER TABLE "__16907_resolution_package_references" RENAME TO "resolution_package_references";

CREATE INDEX resolution_package_references_choice ON resolution_package_references(blob_id,choice_key);

CREATE INDEX resolution_package_references_domain ON resolution_package_references(blob_id,domain_key);

CREATE INDEX resolution_package_references_lookup ON resolution_package_references(blob_id,lookup_key);

CREATE INDEX resolution_package_references_scope ON resolution_package_references(blob_id,root_scope_key);

CREATE TABLE "__16907_resolution_package_route_segments" (
  blob_id                INTEGER NOT NULL,
  package_scope_node_key INTEGER NOT NULL CHECK(package_scope_node_key >= 0),
  ordinal                INTEGER NOT NULL CHECK(ordinal >= 0),
  spelling               TEXT NOT NULL CHECK(length(spelling) > 0),
  PRIMARY KEY(blob_id, package_scope_node_key, ordinal),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_package_route_segments" SELECT * FROM "resolution_package_route_segments";
DROP TABLE "resolution_package_route_segments";
ALTER TABLE "__16907_resolution_package_route_segments" RENAME TO "resolution_package_route_segments";

CREATE TABLE "__16907_resolution_package_routes" (
  blob_id                INTEGER NOT NULL,
  package_scope_node_key INTEGER NOT NULL CHECK(package_scope_node_key >= 0),
  declaration_site       INTEGER CHECK(declaration_site IS NULL OR declaration_site >= 0),
  placement_gap_site     INTEGER NOT NULL CHECK(placement_gap_site >= 0),
  PRIMARY KEY(blob_id, package_scope_node_key),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_package_routes" SELECT * FROM "resolution_package_routes";
DROP TABLE "resolution_package_routes";
ALTER TABLE "__16907_resolution_package_routes" RENAME TO "resolution_package_routes";

CREATE TABLE "__16907_resolution_reference_execution_contexts"(
  blob_id               INTEGER NOT NULL,
  site                  INTEGER NOT NULL CHECK(site BETWEEN 0 AND 4294967295),
  disposition           TEXT NOT NULL CHECK(disposition IN ('callable', 'non_executable', 'unknown')),
  procedure_kind        TEXT CHECK(procedure_kind IS NULL OR procedure_kind IN
                          ('function', 'method', 'constructor', 'initializer', 'local_function',
                           'lambda', 'closure', 'accessor', 'operator')),
  initializer_is_static INTEGER CHECK(initializer_is_static IS NULL OR initializer_is_static IN (0, 1)),
  callable_site         INTEGER CHECK(callable_site IS NULL OR callable_site BETWEEN 0 AND 4294967295),
  PRIMARY KEY(blob_id, site),
  CHECK((disposition = 'callable') = (procedure_kind IS NOT NULL)),
  CHECK((IFNULL(procedure_kind, '') = 'initializer') = (initializer_is_static IS NOT NULL)),
  CHECK(callable_site IS NULL OR disposition = 'callable'),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_reference_execution_contexts" SELECT * FROM "resolution_reference_execution_contexts";
DROP TABLE "resolution_reference_execution_contexts";
ALTER TABLE "__16907_resolution_reference_execution_contexts" RENAME TO "resolution_reference_execution_contexts";

CREATE INDEX resolution_reference_execution_contexts_callable_site
  ON resolution_reference_execution_contexts(blob_id, callable_site);

CREATE TABLE "__16907_resolution_reference_package_contexts" (
  blob_id INTEGER NOT NULL,
  reference_site INTEGER NOT NULL CHECK(reference_site BETWEEN 0 AND 4294967295),
  prefixes BLOB NOT NULL CHECK(json_valid(prefixes, 8) AND json_type(prefixes) = 'array'),
  PRIMARY KEY(blob_id, reference_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE
) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_reference_package_contexts" SELECT * FROM "resolution_reference_package_contexts";
DROP TABLE "resolution_reference_package_contexts";
ALTER TABLE "__16907_resolution_reference_package_contexts" RENAME TO "resolution_reference_package_contexts";

CREATE TABLE "__16907_resolution_singleton_relations" (
  blob_id             INTEGER NOT NULL,
  declaration_site    INTEGER NOT NULL CHECK(declaration_site >= 0),
  enclosing_type_site INTEGER CHECK(enclosing_type_site IS NULL OR enclosing_type_site >= 0),
  kind                TEXT NOT NULL CHECK(kind IN ('object', 'companion')),
  PRIMARY KEY(blob_id, declaration_site),
  CHECK(enclosing_type_site IS NULL OR enclosing_type_site <> declaration_site),
  FOREIGN KEY(blob_id) REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_singleton_relations" SELECT * FROM "resolution_singleton_relations";
DROP TABLE "resolution_singleton_relations";
ALTER TABLE "__16907_resolution_singleton_relations" RENAME TO "resolution_singleton_relations";

CREATE INDEX resolution_singleton_relations_enclosing_type_site
  ON resolution_singleton_relations(blob_id, enclosing_type_site);

CREATE TABLE "__16907_resolution_type_arguments" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  application_slot INTEGER NOT NULL,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  argument_slot INTEGER NOT NULL,
  indirection_delta INTEGER NOT NULL CHECK(indirection_delta BETWEEN -128 AND 127),
  reference_indirection_delta INTEGER NOT NULL CHECK(reference_indirection_delta BETWEEN -128 AND 127),
  PRIMARY KEY(blob_id, application_slot, ordinal)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_type_arguments" SELECT * FROM "resolution_type_arguments";
DROP TABLE "resolution_type_arguments";
ALTER TABLE "__16907_resolution_type_arguments" RENAME TO "resolution_type_arguments";

CREATE INDEX resolution_type_arguments_fk_argument_slot
  ON resolution_type_arguments(blob_id, argument_slot);

CREATE TABLE "__16907_resolution_type_components" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  container_slot INTEGER NOT NULL,
  constructor INTEGER NOT NULL,
  kind INTEGER NOT NULL,
  component_slot INTEGER NOT NULL,
  PRIMARY KEY(blob_id, container_slot, kind)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_type_components" SELECT * FROM "resolution_type_components";
DROP TABLE "resolution_type_components";
ALTER TABLE "__16907_resolution_type_components" RENAME TO "resolution_type_components";

CREATE INDEX resolution_type_components_component
  ON resolution_type_components(blob_id, component_slot, container_slot);

CREATE TABLE "__16907_resolution_type_productions" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  output_slot INTEGER NOT NULL,
  element_slot INTEGER NOT NULL,
  constructor INTEGER NOT NULL,
  length_token TEXT,
  PRIMARY KEY(blob_id, output_slot)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_type_productions" SELECT * FROM "resolution_type_productions";
DROP TABLE "resolution_type_productions";
ALTER TABLE "__16907_resolution_type_productions" RENAME TO "resolution_type_productions";

CREATE INDEX resolution_type_productions_element ON resolution_type_productions(blob_id, element_slot);

CREATE TABLE "__16907_resolution_underlying_types" (
  blob_id INTEGER NOT NULL REFERENCES resolution_fragment_interiors(blob_id) ON DELETE CASCADE,
  definition INTEGER NOT NULL,
  slot INTEGER NOT NULL,
  PRIMARY KEY(blob_id, definition)) WITHOUT ROWID, STRICT;

INSERT INTO "__16907_resolution_underlying_types" SELECT * FROM "resolution_underlying_types";
DROP TABLE "resolution_underlying_types";
ALTER TABLE "__16907_resolution_underlying_types" RENAME TO "resolution_underlying_types";

CREATE INDEX resolution_underlying_types_slot
  ON resolution_underlying_types(blob_id, slot, definition);
