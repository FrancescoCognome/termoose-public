# Segretar IA — public contracts

Segretar IA, formerly Termoose, is a personal agentic ecosystem for Android and Termux. It coordinates language models, deterministic tools, adapters and structured interfaces.

This public repository is a **curated source publication**, not a mirror of the principal development repository. It starts with language-neutral JSON contracts and their synthetic examples. It does not contain the full development repository's Git history, device inventories, conversation-derived audits, runtime configuration, deployment bundles or personal logs.

## Project status and rights

**Early alpha — limited curated publication.** The principal repository is temporarily public by the owner's explicit choice; this does not make this repository a mirror or broaden its publication scope.

No open-source licence or other permission to reuse, modify, redistribute or create derivative works is granted by this repository. Unless a separate written permission applies, all rights are reserved by the copyright holder. Public visibility on GitHub does not itself grant reuse rights. GitHub's platform features and terms may permit certain actions, such as viewing and forking; this notice does not technically disable them.

The project may be considered for an open-source release in the future. No release date, licence or commitment is promised. Any future open-source release will be explicitly announced with its chosen licence.

## Scope of this publication

- Versioned JSON Schema contracts for messages, errors, model-provider descriptors and tool execution results.
- Synthetic valid/invalid examples for contract validation.
- A small validator and CI workflow for these contracts.

The schemas are design proposals. Their presence does not mean that a production adapter already emits or consumes them.

## External projects

Goose and TermSearch remain independent upstream projects. Their source trees and histories are not vendored here.

## Privacy and security

Never commit credentials, personal data, device-specific configuration, private logs, model weights or backups. Use environment variables or a local secret manager for credentials. Examples in this repository must remain synthetic.

## Validation

Run:

```bash
python -m pip install jsonschema
python scripts/validate_contracts.py
```

See [the contract reference](docs/CONTRACTS.md) for semantics and versioning rules.
