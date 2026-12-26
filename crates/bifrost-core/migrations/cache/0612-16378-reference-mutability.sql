-- The Rust bundle epoch retires references whose mutability is unknown.
-- The codec requires a mask exactly when a current row has references.
ALTER TABLE resolution_type_transfers ADD COLUMN mutable_references INTEGER;
ALTER TABLE resolution_type_arguments ADD COLUMN mutable_references INTEGER;
ALTER TABLE resolution_generic_type_alias_parameters ADD COLUMN mutable_references INTEGER;
ALTER TABLE resolution_function_shape_parameters ADD COLUMN mutable_references INTEGER;
ALTER TABLE resolution_function_shapes ADD COLUMN result_mutable_references INTEGER;
ALTER TABLE resolution_binary_operations DROP COLUMN right_reference;
