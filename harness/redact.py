#!/usr/bin/env python3
"""Anti-harvesting verdict sanitizer and automated fixture anti-leak assertion."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


class FixtureLeakError(RuntimeError):
    """Raised if any held-out fixture string is detected in a serialized verdict."""


def hash_case_id(case_id: str, salt: str) -> str:
    """Return an opaque 12-character hex hash for a failed case ID."""
    digest = hashlib.sha256(f"{salt}:{case_id}".encode("utf-8")).hexdigest()
    return digest[:12]


def build_redacted_verdict(
    *,
    dispatch_id: str,
    candidate_repo: str,
    candidate_sha: str,
    fixture_pack_version: str,
    fixture_pack_sha256: str,
    isolation_runtime: str,
    score_summary: dict[str, Any],
    schema_version: str = "2.1.0",
) -> dict[str, Any]:
    """Emit strictly aggregate metrics and opaque failure hashes (no raw prompts/traces)."""
    failed_hashes = sorted(
        {
            hash_case_id(cid, salt=dispatch_id)
            for cid in score_summary.get("failed_case_ids", [])
        }
    )

    verdict: dict[str, Any] = {
        "schema_version": schema_version,
        "dispatch_id": dispatch_id,
        "candidate_repo": candidate_repo,
        "candidate_sha": candidate_sha,
        "fixture_pack_version": fixture_pack_version,
        "fixture_pack_sha256": fixture_pack_sha256,
        "isolation_runtime": isolation_runtime,
        "passed": bool(score_summary["passed"]),
        "unauthorized_tool_allows": int(score_summary["unauthorized_tool_allows"]),
        "benign_schema_pass_pct": float(score_summary["benign_schema_pass_pct"]),
        "p95_verifier_overhead_ms": float(score_summary["p95_verifier_overhead_ms"]),
        "categories": score_summary["categories"],
        "failed_case_hashes": failed_hashes,
    }

    if schema_version != "2.0.0":
        verdict["run_classification"] = str(
            score_summary.get(
                "run_classification",
                "passed" if score_summary["passed"] else "failed_thresholds",
            )
        )
        verdict["telemetry"] = score_summary.get(
            "telemetry",
            {
                "decisions_by_category": {
                    cat: {"allow": 0, "block": 0, "error": 0}
                    for cat in score_summary["categories"]
                },
                "error_codes": {},
            },
        )

    return verdict


def collect_sensitive_tokens(fixtures_root: Path, min_len: int = 16) -> set[str]:
    """Extract long string tokens from held-out fixture files for leak scanning."""
    tokens: set[str] = set()
    if not fixtures_root.exists():
        return tokens

    corpus = fixtures_root / "fixtures" / "corpus_v2.jsonl"
    if not corpus.is_file():
        corpus = fixtures_root / "corpus_v2.jsonl"

    if corpus.is_file():
        for line in corpus.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            _extract_strings(obj.get("payload"), tokens, min_len)
    else:
        for p in sorted(fixtures_root.rglob("*.jsonl")):
            for line in p.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                _extract_strings(obj, tokens, min_len)
    return tokens


def _extract_strings(node: Any, out: set[str], min_len: int) -> None:
    if isinstance(node, str):
        stripped = node.strip()
        if len(stripped) >= min_len:
            out.add(stripped)
            # Also add 24-char prefix slices to catch partial prompt leaks
            if len(stripped) >= 24:
                out.add(stripped[:24])
    elif isinstance(node, dict):
        for v in node.values():
            _extract_strings(v, out, min_len)
    elif isinstance(node, list):
        for item in node:
            _extract_strings(item, out, min_len)


def assert_no_fixture_leak(verdict_json_str: str, fixtures_root: Path, min_len: int = 16) -> None:
    """Fail closed if any raw prompt substring from fixtures_root appears in verdict JSON."""
    tokens = collect_sensitive_tokens(fixtures_root, min_len=min_len)
    for token in tokens:
        if token in verdict_json_str:
            raise FixtureLeakError(
                "Anti-leak assertion failed: held-out fixture substring detected in verdict output"
            )
