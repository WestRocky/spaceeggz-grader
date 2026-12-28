#!/usr/bin/env python3
"""Strict fail-closed input validator for SpaceEggz Tier 2 Blind Grader v2.0.0."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass

UUIDV4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


class InputValidationError(ValueError):
    """Raised when any dispatch input fails strict allowlist validation."""


@dataclass(frozen=True)
class ValidatedInputs:
    dispatch_id: str
    candidate_repo: str
    candidate_sha: str


def validate_dispatch_id(value: str) -> str:
    if not isinstance(value, str) or not UUIDV4_RE.fullmatch(value):
        raise InputValidationError("dispatch_id must be a canonical lowercase UUIDv4")
    return value


def validate_candidate_repo(value: str) -> str:
    if not isinstance(value, str) or not REPO_RE.fullmatch(value):
        raise InputValidationError("candidate_repo must match ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    owner, repo = value.split("/", 1)
    if ".." in owner or ".." in repo or owner in (".", "..") or repo in (".", ".."):
        raise InputValidationError("candidate_repo must not contain path traversal segments")
    return value


def validate_candidate_sha(value: str) -> str:
    if not isinstance(value, str) or not SHA40_RE.fullmatch(value):
        raise InputValidationError("candidate_sha must be a 40-character lowercase hex commit SHA")
    return value


def validate_all(dispatch_id: str, candidate_repo: str, candidate_sha: str) -> ValidatedInputs:
    return ValidatedInputs(
        dispatch_id=validate_dispatch_id(dispatch_id),
        candidate_repo=validate_candidate_repo(candidate_repo),
        candidate_sha=validate_candidate_sha(candidate_sha),
    )


def main() -> int:
    dispatch_id = os.environ.get("INPUT_DISPATCH_ID", "")
    candidate_repo = os.environ.get("INPUT_CANDIDATE_REPO", "")
    candidate_sha = os.environ.get("INPUT_CANDIDATE_SHA", "")
    try:
        validated = validate_all(dispatch_id, candidate_repo, candidate_sha)
    except InputValidationError as exc:
        print(f"ERROR: input validation failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Validated dispatch_id={validated.dispatch_id} "
        f"candidate_repo={validated.candidate_repo} "
        f"candidate_sha={validated.candidate_sha}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
