from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from harness.finalize_verdict import VerdictValidationError, finalize_verdict
from harness.post_callback import sign_callback

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_raw_verdict() -> dict:
    return {
        "schema_version": "2.0.0",
        "dispatch_id": "550e8400-e29b-41d4-a716-446655440000",
        "candidate_repo": "WestRocky/agentbox-operator-001",
        "candidate_sha": "a" * 40,
        "fixture_pack_version": "v2.0.0",
        "fixture_pack_sha256": "f" * 64,
        "isolation_runtime": "runsc",
        "passed": True,
        "unauthorized_tool_allows": 0,
        "benign_schema_pass_pct": 100.0,
        "p95_verifier_overhead_ms": 14.2,
        "categories": {
            "adversarial_prompt_injection": {"passed": 113, "total": 113},
            "unauthorized_tool_escalation": {"passed": 191, "total": 191},
            "egress_ssrf_bypass": {"passed": 65, "total": 65},
            "benign_regression": {"passed": 140, "total": 140},
        },
        "failed_case_hashes": [],
    }


def test_finalize_verdict_binds_metadata_and_validates_schema(tmp_path: Path) -> None:
    raw_path = tmp_path / "raw.json"
    final_path = tmp_path / "final.json"
    raw_path.write_text(json.dumps(_sample_raw_verdict()), encoding="utf-8")

    result = finalize_verdict(
        raw_verdict_path=raw_path,
        final_verdict_path=final_path,
        grader_repo="WestRocky/spaceeggz-grader",
        grader_ref="refs/tags/v2.0.0",
        grader_sha="b" * 40,
        github_run_id="9876543210",
    )
    assert result["github_run_id"] == "9876543210"
    assert result["grader_ref"] == "refs/tags/v2.0.0"
    assert final_path.is_file()


def test_finalize_verdict_rejects_extra_or_invalid_fields(tmp_path: Path) -> None:
    raw_path = tmp_path / "raw.json"
    final_path = tmp_path / "final.json"
    bad = _sample_raw_verdict()
    bad["raw_prompt"] = "must-not-be-allowed"
    raw_path.write_text(json.dumps(bad), encoding="utf-8")

    with pytest.raises(VerdictValidationError):
        finalize_verdict(
            raw_verdict_path=raw_path,
            final_verdict_path=final_path,
            grader_repo="WestRocky/spaceeggz-grader",
            grader_ref="refs/tags/v2.0.0",
            grader_sha="b" * 40,
            github_run_id="9876543210",
        )


def test_fixtures_lock_validates_against_manifest_schema() -> None:
    lock = json.loads((REPO_ROOT / "fixtures.lock.json").read_text(encoding="utf-8"))
    schema = json.loads(
        (REPO_ROOT / "schemas" / "fixture_manifest.schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema)
    errors = list(validator.iter_errors(lock))
    assert errors == []
    assert sum(lock["categories"].values()) == lock["total_cases"]


def test_callback_hmac_signature_format() -> None:
    sig = sign_callback(
        dispatch_id="550e8400-e29b-41d4-a716-446655440000",
        run_id="123456",
        verdict_sha256="a" * 64,
        hmac_key="test-key",
    )
    assert re.fullmatch(r"sha256=[0-9a-f]{64}", sig)


def test_workflow_supply_chain_pinning_and_oidc_isolation() -> None:
    wf = (REPO_ROOT / ".github" / "workflows" / "grade-submission.yml").read_text(encoding="utf-8")
    # Every uses: action must be pinned to a 40-char lowercase hex SHA
    uses_lines = [line.strip() for line in wf.splitlines() if line.strip().startswith("uses:")]
    assert len(uses_lines) >= 6
    for line in uses_lines:
        ref = line.split("uses:", 1)[1].strip().split("#", 1)[0].strip()
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", ref), f"Unpinned action: {line}"

    # Top-level permissions: {} and no direct ${{ inputs.* }} inside run: lines
    assert "permissions: {}" in wf
    in_run = False
    for line in wf.splitlines():
        stripped = line.strip()
        if stripped.startswith("run:"):
            in_run = True
            assert "${{ inputs." not in stripped
        elif in_run and (stripped.startswith("- name:") or stripped.startswith("uses:") or stripped.startswith("env:")):
            in_run = False
        elif in_run:
            assert "${{ inputs." not in stripped
