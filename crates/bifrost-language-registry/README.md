# Bifrost language registry

This thin assembly crate defines the link-time language tables. Keeping assembly out of brokk-bifrost-tools lets tools compile in parallel with all nine language analyzers. Hosts link this crate to provide the complete language implementations.
