ALTER TABLE unit_ranges ADD COLUMN body_normalized_token_count INTEGER CHECK(body_normalized_token_count IS NULL OR body_normalized_token_count BETWEEN 0 AND 4294967295);
