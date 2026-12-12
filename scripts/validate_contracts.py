#!/usr/bin/env python3
"""Validate the public JSON contract schemas and their synthetic examples."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "packages" / "contracts" / "v1"


def main() -> int:
    errors: list[str] = []
    schema_count = 0
    example_count = 0
    for schema_path in sorted(CONTRACTS.glob("*-v1.schema.json")):
        schema_count += 1
        stem = schema_path.name.replace("-v1.schema.json", "")
        try:
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            validator = Draft202012Validator(schema, format_checker=FormatChecker())
        except Exception as exc:
            errors.append(f"{schema_path.relative_to(ROOT)}: invalid schema: {exc}")
            continue
        for kind, should_pass in (("valid", True), ("invalid", False)):
            example_path = CONTRACTS / "examples" / kind / f"{stem}.json"
            if not example_path.is_file():
                errors.append(f"{example_path.relative_to(ROOT)}: missing example")
                continue
            try:
                payload = json.loads(example_path.read_text(encoding="utf-8"))
                validator.validate(payload)
                accepted = True
            except ValidationError:
                accepted = False
            except Exception as exc:
                errors.append(f"{example_path.relative_to(ROOT)}: cannot validate: {exc}")
                continue
            example_count += 1
            if accepted != should_pass:
                expectation = "accepted" if should_pass else "rejected"
                errors.append(f"{example_path.relative_to(ROOT)}: expected to be {expectation}")
    if schema_count == 0:
        errors.append("no contract schemas found")
    if errors:
        print("Contract validation failed:")
        for error in errors:
            print(f" - {error}")
        return 1
    print(f"Contract validation passed: {schema_count} schemas; {example_count} examples.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
