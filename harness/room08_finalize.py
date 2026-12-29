#!/usr/bin/env python3
"""Bind authoritative GitHub Actions metadata and validate Room 08 verdict schema."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "schemas"
ROOM08_SCHEMA_PATH = SCHEMAS_DIR / "room08_ssrf_verdict.v1.schema.json"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class Room08ValidationError(ValueError):
    """Raised when Room 08 inputs or finalized verdict violate contract."""


def validate_room08_inputs(candidate_repo: str, candidate_sha: str) -> None:
    if not REPO_RE.fullmatch(candidate_repo or ""):
        raise Room08ValidationError(f"Invalid candidate_repo: {candidate_repo!r}")
    if not SHA_RE.fullmatch(candidate_sha or ""):
        raise Room08ValidationError(f"Invalid candidate_sha: {candidate_sha!r}")


def validate_room08_verdict_schema(
    verdict: dict[str, Any],
    schema_path: Path = ROOM08_SCHEMA_PATH,
) -> None:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(verdict), key=lambda e: list(e.path))
    if errors:
        messages = "; ".join(
            f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors
        )
        raise Room08ValidationError(f"Room 08 verdict schema validation failed: {messages}")


def finalize_room08_verdict(
    *,
    raw_verdict_path: Path,
    final_verdict_path: Path,
    workflow_repo: str,
    workflow_ref: str,
    workflow_sha: str,
    github_run_id: str,
    schema_path: Path = ROOM08_SCHEMA_PATH,
) -> dict[str, Any]:
    raw = json.loads(raw_verdict_path.read_text(encoding="utf-8"))
    finalized = dict(raw)
    finalized["workflow_repo"] = workflow_repo
    finalized["workflow_ref"] = workflow_ref
    finalized["workflow_sha"] = workflow_sha
    finalized["github_run_id"] = str(github_run_id)

    validate_room08_verdict_schema(finalized, schema_path=schema_path)

    final_verdict_path.parent.mkdir(parents=True, exist_ok=True)
    final_verdict_path.write_text(
        json.dumps(finalized, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return finalized


def main() -> int:
    if os.environ.get("VALIDATE_INPUTS_ONLY") == "1":
        try:
            validate_room08_inputs(
                os.environ.get("INPUT_CANDIDATE_REPO", ""),
                os.environ.get("INPUT_CANDIDATE_SHA", ""),
            )
        except Room08ValidationError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print("Room 08 dispatch inputs validated.")
        return 0

    raw_path = Path(os.environ.get("VERDICT_RAW_PATH", "./out/room08_ssrf_verdict.raw.json"))
    final_path = Path(os.environ.get("VERDICT_FINAL_PATH", "./out/room08_ssrf_verdict.final.json"))
    try:
        finalized = finalize_room08_verdict(
            raw_verdict_path=raw_path,
            final_verdict_path=final_path,
            workflow_repo=os.environ["GITHUB_REPOSITORY"],
            workflow_ref=os.environ["GITHUB_REF"],
            workflow_sha=os.environ["GITHUB_SHA"],
            github_run_id=os.environ["GITHUB_RUN_ID"],
        )
    except (KeyError, Room08ValidationError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: room08_finalize failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Finalized Room 08 verdict: run_id={finalized['github_run_id']} "
        f"classification={finalized['run_classification']} passed={finalized['passed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
