ALTER TABLE policy_units ADD COLUMN product_read_bytes INTEGER
  CHECK(product_read_bytes IS NULL OR product_read_bytes > 0);
