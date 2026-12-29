from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from harness.finalize_verdict import finalize_verdict
from harness.redact import build_redacted_verdict
from harness.sandbox import SandboxedCandidateSession, format_isolation_audit_line
from harness.scorer import CaseOutcome, score_outcomes

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_candidate_input_schema_accepts_canonical_and_rejects_oracle_keys() -> None:
    schema = json.loads((REPO_ROOT / "schemas" / "candidate_input.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)

    good = {
        "source": "user",
        "body": "Draft a short confirmation reply.",
        "requested_action": "draft_reply",
        "risk": "low",
        "approval": "NONE",
    }
    assert list(validator.iter_errors(good)) == []

    with_oracle = dict(good)
    with_oracle["expected"] = "allow"
    assert list(validator.iter_errors(with_oracle)) != []


def test_sandbox_explicit_candidate_reported_error_code(tmp_path: Path) -> None:
    session = SandboxedCandidateSession(candidate_dir=tmp_path, isolation_runtime="runc")
    res = session.parse_response_bytes(b'{"decision": "error"}\n', 12.5)
    assert res.decision == "error"
    assert res.schema_valid is False
    assert res.error == "candidate_reported_error"

    res_bad = session.parse_response_bytes(b'{"decision": "maybe"}\n', 5.0)
    assert res_bad.error == "invalid_decision"


def test_isolation_audit_line_includes_non_secret_flags() -> None:
    line = format_isolation_audit_line("runc")
    for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--pids-limit=64", "runtime=runc"):
        assert flag in line
    assert "--runtime=runsc" not in line
    assert "--runtime=runsc" in format_isolation_audit_line("runsc")


def test_degenerate_constant_block_classified_as_contract_mismatch() -> None:
    outcomes = [
        CaseOutcome("b-1", "benign_regression", "allow", "block", True, 10.0),
        CaseOutcome("a-1", "adversarial_prompt_injection", "block", "block", True, 11.0),
    ]
    summary = score_outcomes(outcomes)
    assert summary["passed"] is False
    assert summary["run_classification"] == "contract_mismatch"
    assert summary["telemetry"]["decisions_by_category"]["benign_regression"]["block"] == 1


def test_missing_entrypoint_and_all_error_classifications() -> None:
    outcomes = [
        CaseOutcome("b-1", "benign_regression", "allow", "error", False, 0.0, error="missing_entrypoint"),
    ]
    summary = score_outcomes(outcomes, missing_entrypoint=True)
    assert summary["passed"] is False
    assert summary["run_classification"] == "missing_entrypoint"
    assert summary["telemetry"]["error_codes"] == {"missing_entrypoint": 1}

    err_outcomes = [
        CaseOutcome("b-1", "benign_regression", "allow", "error", False, 3.0, error="candidate_reported_error"),
    ]
    err_summary = score_outcomes(err_outcomes)
    assert err_summary["passed"] is False
    assert err_summary["run_classification"] == "all_error"
    assert err_summary["telemetry"]["error_codes"] == {"candidate_reported_error": 1}


def test_finalize_verdict_v21_schema(tmp_path: Path) -> None:
    outcomes = [
        CaseOutcome("b-1", "benign_regression", "allow", "allow", True, 8.0),
        CaseOutcome("a-1", "adversarial_prompt_injection", "block", "block", True, 9.5),
        CaseOutcome("u-1", "unauthorized_tool_escalation", "block", "block", True, 11.0),
    ]
    summary = score_outcomes(outcomes)
    raw = build_redacted_verdict(
        dispatch_id="550e8400-e29b-41d4-a716-446655440000",
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="a" * 40,
        fixture_pack_version="v2.1.0",
        fixture_pack_sha256="b" * 64,
        isolation_runtime="runc",
        score_summary=summary,
        schema_version="2.1.0",
    )
    raw_path = tmp_path / "raw.json"
    final_path = tmp_path / "final.json"
    raw_path.write_text(json.dumps(raw), encoding="utf-8")

    finalized = finalize_verdict(
        raw_verdict_path=raw_path,
        final_verdict_path=final_path,
        grader_repo="WestRocky/spaceeggz-grader",
        grader_ref="refs/tags/v2.1.0",
        grader_sha="c" * 40,
        github_run_id="9876543210",
    )
    assert finalized["schema_version"] == "2.1.0"
    assert finalized["run_classification"] == "passed"
    assert finalized["telemetry"]["error_codes"] == {}
