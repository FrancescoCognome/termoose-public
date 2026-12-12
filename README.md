# Termoose

Termoose is an experimental, modular agentic software project for Android and Termux. It explores the coordination of language models, deterministic tools, adapters and structured interfaces.

This public repository is a **curated source publication**, not a mirror of the private development repository. It starts with language-neutral JSON contracts and their synthetic examples. It does not contain the private repository's Git history, device inventories, conversation-derived audits, runtime configuration, deployment bundles or personal logs.

## Project status and rights

**Early alpha — development remains private.**

No open-source licence or other permission to reuse, modify, redistribute or create derivative works is granted by this repository. Unless a separate written permission applies, all rights are reserved by the copyright holder. Public visibility on GitHub does not itself grant reuse rights. GitHub's platform features and terms may permit certain actions, such as viewing and forking; this notice does not technically disable them.

The project may be considered for an open-source release in the future. No release date, licence or commitment is promised. Any future open-source release will be explicitly announced with its chosen licence.

## Scope of this publication

- Versioned JSON Schema contracts for messages, errors, model-provider descriptors and tool execution results.
- Synthetic valid/invalid examples for contract validation.
- A small validator and CI workflow for these contracts.

The schemas are design proposals. Their presence does not mean that a production adapter already emits or consumes them.

## TAB read-only auditor

A curated, standalone subset of the TAB read-only repository auditor is published under `coordination/worker/`, with synthetic regression tests and a versioned deployment planner/installer under `scripts/`. The public copy is for source review and CI regression only: it is not a remote executor, does not enable polling or Goose, and does not constitute an Android/Termux deployment. See [the TAB auditor publication notes](docs/TAB_READ_ONLY_AUDITOR.md).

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
