# Shared contracts

Versioned JSON Schemas and interoperability examples live here.

- `v1/*-v1.schema.json`: JSON Schema Draft 2020-12 contracts.
- `v1/examples/valid/`: examples expected to validate.
- `v1/examples/invalid/`: examples expected to be rejected.

The v1 contracts are proposals until a real adapter produces them and an independent consumer validates them. Run `python scripts/validate_contracts.py` from the repository root.
