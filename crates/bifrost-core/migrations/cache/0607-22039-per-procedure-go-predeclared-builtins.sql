ALTER TABLE semantic_ir_procedures ADD COLUMN go_predeclared_builtins BLOB CHECK(go_predeclared_builtins IS NULL OR json_valid(go_predeclared_builtins, 8));
