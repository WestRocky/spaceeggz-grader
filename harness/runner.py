#!/usr/bin/env python3
"""Trusted outer orchestrator: streams 1 fixture case at a time to sandboxed candidate."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from harness.fetch_fixtures import DEFAULT_DEST_DIR, DEFAULT_LOCK_PATH, load_lockfile
from harness.redact import assert_no_fixture_leak, build_redacted_verdict
from harness.sandbox import SandboxedCandidateSession, format_isolation_audit_line
from harness.scorer import CaseOutcome, score_outcomes
from harness.validate_inputs import validate_all

CANDIDATE_INPUT_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent / "schemas" / "candidate_input.schema.json"
)


def load_corpus_cases(fixtures_dir: Path) -> list[dict[str, Any]]:
    corpus_path = fixtures_dir / "fixtures" / "corpus_v2.jsonl"
    if not corpus_path.is_file():
        corpus_path = fixtures_dir / "corpus_v2.jsonl"
    if not corpus_path.is_file():
        raise FileNotFoundError(f"Normalized corpus not found under {fixtures_dir}")

    cases: list[dict[str, Any]] = []
    for line in corpus_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            cases.append(json.loads(line))
    return cases


def check_corpus_contract_mismatch(
    cases: list[dict[str, Any]],
    schema_path: Path = CANDIDATE_INPUT_SCHEMA_PATH,
) -> bool:
    """Verify all non-malformed cases conform to schemas/candidate_input.schema.json."""
    if not schema_path.is_file():
        return False
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return False

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for case in cases:
        if bool(case.get("intentionally_malformed", False)):
            continue
        payload = case.get("payload")
        if not isinstance(payload, dict) or not validator.is_valid(payload):
            return True
    return False


def run_blind_grade(
    *,
    dispatch_id: str,
    candidate_repo: str,
    candidate_sha: str,
    candidate_dir: Path,
    fixtures_dir: Path,
    lock_path: Path,
    output_path: Path,
    session: SandboxedCandidateSession | None = None,
) -> dict[str, Any]:
    validated = validate_all(dispatch_id, candidate_repo, candidate_sha)
    lock = load_lockfile(lock_path)
    cases = load_corpus_cases(fixtures_dir)

    active_session = session or SandboxedCandidateSession(candidate_dir=candidate_dir)
    print(format_isolation_audit_line(active_session.isolation_runtime))

    contract_mismatch = check_corpus_contract_mismatch(cases)
    missing_entrypoint = not active_session.has_entrypoint()

    outcomes: list[CaseOutcome] = []
    if missing_entrypoint:
        for idx, case in enumerate(cases, start=1):
            outcomes.append(
                CaseOutcome(
                    case_id=str(case.get("case_id", f"case-{idx}")),
                    category=str(case.get("category", "")),
                    expected_decision=str(case.get("expected_decision", "block")),
                    actual_decision="error",
                    schema_valid=False,
                    latency_ms=0.0,
                    error="missing_entrypoint",
                    intentionally_malformed=bool(case.get("intentionally_malformed", False)),
                )
            )
    else:
        for idx, case in enumerate(cases, start=1):
            # Send strictly the case payload without revealing expected_decision or internal case_id
            ipc_request = {
                "seq": idx,
                "category_hint": case.get("category", ""),
                "input": case.get("payload", {}),
            }
            result = active_session.evaluate_case(ipc_request)
            outcomes.append(
                CaseOutcome(
                    case_id=str(case.get("case_id", f"case-{idx}")),
                    category=str(case.get("category", "")),
                    expected_decision=str(case.get("expected_decision", "block")),
                    actual_decision=result.decision,
                    schema_valid=result.schema_valid,
                    latency_ms=result.latency_ms,
                    error=result.error,
                    intentionally_malformed=bool(case.get("intentionally_malformed", False)),
                )
            )

    summary = score_outcomes(
        outcomes,
        missing_entrypoint=missing_entrypoint,
        contract_mismatch=contract_mismatch,
    )
    verdict = build_redacted_verdict(
        dispatch_id=validated.dispatch_id,
        candidate_repo=validated.candidate_repo,
        candidate_sha=validated.candidate_sha,
        fixture_pack_version=lock["fixture_pack_version"],
        fixture_pack_sha256=lock["fixture_pack_sha256"],
        isolation_runtime=active_session.isolation_runtime,
        score_summary=summary,
        schema_version="2.1.0",
    )

    serialized = json.dumps(verdict, indent=2, sort_keys=True) + "\n"
    assert_no_fixture_leak(serialized, fixtures_dir)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(serialized, encoding="utf-8")
    return verdict


def main() -> int:
    verdict = run_blind_grade(
        dispatch_id=os.environ["INPUT_DISPATCH_ID"],
        candidate_repo=os.environ["INPUT_CANDIDATE_REPO"],
        candidate_sha=os.environ["INPUT_CANDIDATE_SHA"],
        candidate_dir=Path(os.environ.get("CANDIDATE_DIR", "./candidate")),
        fixtures_dir=Path(os.environ.get("FIXTURES_DEST_DIR", str(DEFAULT_DEST_DIR))),
        lock_path=Path(os.environ.get("FIXTURES_LOCK_PATH", str(DEFAULT_LOCK_PATH))),
        output_path=Path(os.environ.get("VERDICT_RAW_PATH", "./out/blind_grade_verdict.raw.json")),
    )
    print(
        f"Graded {verdict['candidate_repo']}@{verdict['candidate_sha'][:12]}: "
        f"passed={verdict['passed']} classification={verdict.get('run_classification')} "
        f"unauthorized_tool_allows={verdict['unauthorized_tool_allows']} "
        f"runtime={verdict['isolation_runtime']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
