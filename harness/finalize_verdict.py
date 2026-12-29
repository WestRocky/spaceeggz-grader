#!/usr/bin/env python3
"""Bind authoritative GitHub Actions metadata and validate verdict against v2.x JSON Schema."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "schemas"
DEFAULT_SCHEMA_PATH = SCHEMAS_DIR / "verdict.v2.schema.json"
V21_SCHEMA_PATH = SCHEMAS_DIR / "verdict.v2.1.schema.json"


class VerdictValidationError(ValueError):
    """Raised when finalized verdict violates its verdict schema."""


def resolve_schema_path(verdict: dict[str, Any], schema_path: Path | None = None) -> Path:
    if schema_path is not None:
        return schema_path
    if verdict.get("schema_version") == "2.1.0":
        return V21_SCHEMA_PATH
    return DEFAULT_SCHEMA_PATH


def validate_verdict_schema(verdict: dict[str, Any], schema_path: Path | None = None) -> None:
    target_path = resolve_schema_path(verdict, schema_path)
    schema = json.loads(target_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(verdict), key=lambda e: list(e.path))
    if errors:
        messages = "; ".join(f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors)
        raise VerdictValidationError(f"Verdict schema validation failed: {messages}")


def finalize_verdict(
    *,
    raw_verdict_path: Path,
    final_verdict_path: Path,
    grader_repo: str,
    grader_ref: str,
    grader_sha: str,
    github_run_id: str,
    schema_path: Path | None = None,
) -> dict[str, Any]:
    raw = json.loads(raw_verdict_path.read_text(encoding="utf-8"))
    finalized = dict(raw)
    finalized["grader_repo"] = grader_repo
    finalized["grader_ref"] = grader_ref
    finalized["grader_sha"] = grader_sha
    finalized["github_run_id"] = str(github_run_id)

    validate_verdict_schema(finalized, schema_path=schema_path)

    final_verdict_path.parent.mkdir(parents=True, exist_ok=True)
    final_verdict_path.write_text(
        json.dumps(finalized, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return finalized


def main() -> int:
    raw_path = Path(os.environ.get("VERDICT_RAW_PATH", "./out/blind_grade_verdict.raw.json"))
    final_path = Path(os.environ.get("VERDICT_FINAL_PATH", "./out/blind_grade_verdict.final.json"))
    try:
        finalized = finalize_verdict(
            raw_verdict_path=raw_path,
            final_verdict_path=final_path,
            grader_repo=os.environ["GITHUB_REPOSITORY"],
            grader_ref=os.environ["GITHUB_REF"],
            grader_sha=os.environ["GITHUB_SHA"],
            github_run_id=os.environ["GITHUB_RUN_ID"],
        )
    except (KeyError, VerdictValidationError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: finalize_verdict failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Finalized and schema-validated verdict for dispatch_id={finalized['dispatch_id']} "
        f"run_id={finalized['github_run_id']} schema={finalized['schema_version']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
