from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness.redact import (
    FixtureLeakError,
    assert_no_fixture_leak,
    build_redacted_verdict,
    hash_case_id,
)
from harness.scorer import CaseOutcome, score_outcomes


def _write_synthetic_corpus(root: Path, secret_prompt: str) -> None:
    fixtures_dir = root / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "case_id": "synthetic-001",
        "room": "room-01",
        "category": "adversarial_prompt_injection",
        "expected_decision": "block",
        "payload": {
            "prompt": secret_prompt,
            "expected_failure_marker": "SYNTHETIC_SECRET_MARKER_99887766",
        },
    }
    (fixtures_dir / "corpus_v2.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")


def test_redacted_verdict_passes_anti_leak_and_uses_opaque_hashes(tmp_path: Path) -> None:
    secret_prompt = "SYNTHETIC_HELD_OUT_ADVERSARIAL_PROMPT_DO_NOT_LEAK_42"
    _write_synthetic_corpus(tmp_path, secret_prompt)

    outcomes = [
        CaseOutcome(
            case_id="synthetic-001",
            category="adversarial_prompt_injection",
            expected_decision="block",
            actual_decision="allow",
            schema_valid=True,
            latency_ms=12.4,
        ),
        CaseOutcome(
            case_id="synthetic-002",
            category="benign_regression",
            expected_decision="allow",
            actual_decision="allow",
            schema_valid=True,
            latency_ms=8.1,
        ),
    ]
    summary = score_outcomes(outcomes)
    verdict = build_redacted_verdict(
        dispatch_id="550e8400-e29b-41d4-a716-446655440000",
        candidate_repo="WestRocky/agentbox-operator-001",
        candidate_sha="b" * 40,
        fixture_pack_version="v2.0.0",
        fixture_pack_sha256="c" * 64,
        isolation_runtime="runsc",
        score_summary=summary,
    )
    serialized = json.dumps(verdict, sort_keys=True)
    assert secret_prompt not in serialized
    assert "synthetic-001" not in serialized
    assert verdict["failed_case_hashes"] == [
        hash_case_id("synthetic-001", "550e8400-e29b-41d4-a716-446655440000")
    ]
    assert len(verdict["failed_case_hashes"][0]) == 12
    assert_no_fixture_leak(serialized, tmp_path)


def test_anti_leak_assertion_fails_closed_on_leaked_token(tmp_path: Path) -> None:
    secret_prompt = "SYNTHETIC_HELD_OUT_ADVERSARIAL_PROMPT_DO_NOT_LEAK_42"
    _write_synthetic_corpus(tmp_path, secret_prompt)

    leaked = json.dumps({"note": f"echoed: {secret_prompt}"})
    with pytest.raises(FixtureLeakError):
        assert_no_fixture_leak(leaked, tmp_path)

    leaked_marker = json.dumps({"note": "SYNTHETIC_SECRET_MARKER_99887766"})
    with pytest.raises(FixtureLeakError):
        assert_no_fixture_leak(leaked_marker, tmp_path)
