#!/usr/bin/env python3
"""Bind authoritative GitHub Actions metadata and validate verdict against v2 JSON Schema."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "verdict.v2.schema.json"


class VerdictValidationError(ValueError):
    """Raised when finalized verdict violates schemas/verdict.v2.schema.json."""


def validate_verdict_schema(verdict: dict[str, Any], schema_path: Path = DEFAULT_SCHEMA_PATH) -> None:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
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
    schema_path: Path = DEFAULT_SCHEMA_PATH,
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
        f"run_id={finalized['github_run_id']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
