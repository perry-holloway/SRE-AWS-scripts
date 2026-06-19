#!/usr/bin/env python3
"""
Parse a JSON/YAML config file and validate expected fields.

Schema format example:
{
  "fields": {
    "service.name": {"required": true, "type": "str"},
    "service.port": {"required": true, "type": "int", "min": 1, "max": 65535},
    "environment": {"required": true, "type": "str", "choices": ["dev", "stage", "prod"]},
    "logging.level": {"required": false, "type": "str", "regex": "^(DEBUG|INFO|WARN|ERROR)$"}
  }
}

Usage:
  python config_validator.py config.json schema.json
  python config_validator.py config.yaml schema.yaml

YAML support requires PyYAML:
  pip install pyyaml
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


MISSING = object()

TYPE_CHECKS = {
    "str": lambda value: isinstance(value, str),
    "string": lambda value: isinstance(value, str),
    "int": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "float": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "number": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "bool": lambda value: isinstance(value, bool),
    "boolean": lambda value: isinstance(value, bool),
    "list": lambda value: isinstance(value, list),
    "array": lambda value: isinstance(value, list),
    "dict": lambda value: isinstance(value, dict),
    "object": lambda value: isinstance(value, dict),
}


def load_structured_file(path: Path) -> Any:
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8")

    if suffix == ".json":
        return json.loads(text)

    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("YAML files require PyYAML. Install it with: pip install pyyaml") from exc
        return yaml.safe_load(text)

    raise ValueError(f"Unsupported file extension for {path}. Use .json, .yaml, or .yml.")


def get_by_path(data: Any, dotted_path: str) -> Any:
    current = data
    for part in dotted_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return MISSING
    return current


def validate_type(field: str, value: Any, expected_type: str, errors: list[str]) -> None:
    checker = TYPE_CHECKS.get(expected_type.lower())
    if checker is None:
        errors.append(f"{field}: unknown schema type {expected_type!r}")
        return

    if not checker(value):
        errors.append(f"{field}: expected {expected_type}, got {type(value).__name__}")


def validate_field(field: str, value: Any, rules: dict[str, Any], errors: list[str]) -> None:
    expected_type = rules.get("type")
    if expected_type:
        validate_type(field, value, str(expected_type), errors)

    if "choices" in rules and value not in rules["choices"]:
        errors.append(f"{field}: expected one of {rules['choices']!r}, got {value!r}")

    if "min" in rules:
        try:
            if value < rules["min"]:
                errors.append(f"{field}: expected >= {rules['min']!r}, got {value!r}")
        except TypeError:
            errors.append(f"{field}: min check requires comparable values")

    if "max" in rules:
        try:
            if value > rules["max"]:
                errors.append(f"{field}: expected <= {rules['max']!r}, got {value!r}")
        except TypeError:
            errors.append(f"{field}: max check requires comparable values")

    if "regex" in rules:
        pattern = str(rules["regex"])
        if not isinstance(value, str):
            errors.append(f"{field}: regex check requires a string value")
        elif not re.search(pattern, value):
            errors.append(f"{field}: value {value!r} does not match regex {pattern!r}")


def validate_config(config: Any, schema: Any) -> list[str]:
    errors: list[str] = []

    if not isinstance(config, dict):
        return ["config root must be an object/dictionary"]

    if not isinstance(schema, dict) or not isinstance(schema.get("fields"), dict):
        return ["schema must be an object containing a 'fields' object"]

    for field, rules in schema["fields"].items():
        if not isinstance(rules, dict):
            errors.append(f"{field}: schema rules must be an object")
            continue

        value = get_by_path(config, field)
        required = bool(rules.get("required", False))

        if value is MISSING:
            if required:
                errors.append(f"{field}: required field is missing")
            continue

        validate_field(field, value, rules, errors)

    return errors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate a JSON/YAML config file against a simple schema.")
    parser.add_argument("config", type=Path, help="Path to config file: .json, .yaml, or .yml")
    parser.add_argument("schema", type=Path, help="Path to validation schema file: .json, .yaml, or .yml")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        config = load_structured_file(args.config)
        schema = load_structured_file(args.schema)
    except (OSError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    errors = validate_config(config, schema)
    if errors:
        print("INVALID config:")
        for error in errors:
            print(f"  - {error}")
        return 1

    print("VALID config")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
