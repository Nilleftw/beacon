# Synthetic fixture corpus

Files in this directory are offline test inputs, not production advisory data.
The historical directory names `live-source`, `live-csaf`, and `official` are
retained to keep existing tests and fixture tooling consistent. The files are
independently constructed regression samples using factual vendor identifiers,
version patterns and observed structural invariants, with invented prose.
Their hashes describe the fixture bytes, not a vendor publication.

The source URLs, identifiers and technical version facts refer to the relevant
public vendor sources, but the fixtures do not establish device exposure or
remediation advice. Current advisories must be fetched and verified at runtime.
The `legacy-compose` files simulate an earlier volume/projection layout using the canonical namespace. They are application-owned compatibility fixtures, not a released Compose file.
