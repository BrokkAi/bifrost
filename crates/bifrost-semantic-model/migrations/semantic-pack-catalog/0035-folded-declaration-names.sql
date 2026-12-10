CREATE INDEX catalog_declaration_names_ascii_folded
ON catalog_declaration_names(name COLLATE NOCASE, language);
