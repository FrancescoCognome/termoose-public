# Interoperable contracts v1

**Status:** versioned design proposals, not yet adopted by a production runtime.  
**Schema dialect:** JSON Schema Draft 2020-12.  
**Initial contract version:** `1.0`.

These schemas define minimal language-neutral formats for adapters. Their presence does not establish that any production component already emits or consumes them.

## Contracts

| Schema | Purpose | Status |
|---|---|---|
| `message-envelope-v1` | Common request/response metadata, message ID and correlation ID | Proposal |
| `error-v1` | Stable error code, message, retryability and optional details | Proposal |
| `tool-execution-result-v1` | Separates execution outcome from verification of the resulting effect | Proposal |
| `model-provider-descriptor-v1` | Non-secret description of an OpenAI-compatible provider | Proposal |

## Semantics

- `contract` identifies the message type; `contract_version` identifies its payload version.
- `message_id` identifies one message; `correlation_id` links messages in one request/response flow. They are distinct UUIDs.
- `created_at` is a date-time with an explicit UTC offset.
- `producer` is a technical identifier, not a user name.
- Error codes are stable uppercase identifiers. `retryable` is a technical hint, not automatic permission to retry.
- `succeeded` means execution completed without an execution error; it does not prove the intended effect occurred. Verification is separate.
- Failed, denied and timed-out results require an error object.
- A provider descriptor contains configuration only. `api_key_env` is the name of an environment variable, never a secret value.
- Capability fields are assertions to be verified by tests, not inferred from a model name.

## Compatibility and versioning

1. Do not change the meaning or type of an existing field within the same major contract version.
2. The current schemas reject unknown properties. Any extension therefore requires a coordinated schema revision and consumer update.
3. Renames, removals, type changes, incompatible restrictions and semantic changes require a new contract version.
4. Keep `contract_version` explicit in payloads and major versions in the file path.
5. Each producer and consumer must validate independently; producer-side validation does not replace consumer validation.
6. During migration, keep adapters compatible and test both formats before removing an older one.

## Examples and validation

- Valid examples are in `packages/contracts/v1/examples/valid/`.
- Invalid examples are in `packages/contracts/v1/examples/invalid/`.
- Run `python scripts/validate_contracts.py` to validate all schemas and examples. Fixtures are synthetic and require no device, network or credentials.

## Adoption criteria

A contract is adopted only after at least one real adapter produces it and an independent consumer validates it, with compatibility tests and a documented mapping. Until then, these schemas remain versioned design proposals.
