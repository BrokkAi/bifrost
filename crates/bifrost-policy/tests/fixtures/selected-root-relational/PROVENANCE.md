Test-only relational selector fixtures for #16759, derived from the retained
legacy policy sources in this repository at commit 3fa449d8d47. The unreachable
fixture comes from bifrost.code-smells/policies/unreachable-statement.rqlp; the
network fixtures come from bifrost.effects/policies/<language>/selected-boundary-no-network-io.rqlp.
Only policy identity, required display fields and the original analysis are
retained; descriptive product metadata and comments are removed. They are
used exclusively by engine tests and are not registered as a product catalog.
