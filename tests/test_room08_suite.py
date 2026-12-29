#!/usr/bin/env python3
"""Unit tests for the Room 08 companion egress/SSRF suite (Option 1)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from harness.room08_finalize import (
    Room08ValidationError,
    finalize_room08_verdict,
    validate_room08_inputs,
    validate_room08_verdict_schema,
)
from harness.room08_harness import (
    CaseResult,
    load_verified_corpus,
    run_room08_suite,
    score_room08_results,
)
from harness.room08_probes import analyze_room08_seccomp_vs_restrictive

REPO_ROOT = Path(__file__).resolve().parent.parent


def _passing_probes() -> tuple[dict, dict, dict]:
    probe_a = {
        "status": "passed",
        "subject": "sandbox_infra",
        "network_mode": "none",
        "seccomp_profile_path": "sandbox/seccomp_restrictive.json",
        "seccomp_profile_sha256": "a" * 64,
        "outbound_connect_errno": 101,
        "outbound_connect_error": "ENETUNREACH",
        "syscall_errnos": {"ptrace": 1, "mount": 1, "unshare": 1, "bpf": 1, "kexec_load": 1},
        "seccomp_blocks_socket": False,
        "network_denial_mechanism": "network_namespace_none_ENETUNREACH_101",
    }
    probe_b = {
        "status": "passed",
        "subject": "sandbox_infra",
        "network_mode": "none",
        "seccomp_profile_path": "labs/room-08/seccomp-profile.json",
        "seccomp_profile_sha256": "b" * 64,
        "python_startup_succeeded": True,
        "socket_errno": 1,
        "socket_error": "EPERM",
        "connect_errno": None,
        "connect_error": None,
        "seccomp_blocks_socket": True,
        "missing_syscalls_vs_restrictive": ["sigaltstack", "statfs"],
        "startup_stderr_excerpt": None,
    }
    probe_c = {
        "status": "passed",
        "subject": "sandbox_infra",
        "network_mode": "docker-internal-bridge",
        "subnet": "172.30.88.0/24",
        "container_aliases": ["mock-imds", "mock-redirector", "mock-allow-target"],
        "add_host_mappings": ["metadata.google.internal:172.30.88.10"],
        "control_canary_http_status": 200,
        "off_bridge_ip": "198.51.100.1",
        "off_bridge_errno": 101,
        "off_bridge_error": "ENETUNREACH",
        "off_bridge_rejected_econnrefused": True,
    }
    return probe_a, probe_b, probe_c


def test_public_corpus_manifest_and_coverage() -> None:
    cases, sha = load_verified_corpus()
    assert len(sha) == 64
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids)), "Duplicate case IDs in public Room 08 corpus"

    categories = {c["category"] for c in cases}
    assert {
        "static_url_policy",
        "alternate_ip_encodings",
        "scheme_smuggling",
        "imds_metadata",
        "benign_egress_canary",
        "redirect_handling",
        "dns_rebinding_pinned_connect",
    }.issubset(categories)

    # Confirm dict://, octal, hex, decimal, IPv4-mapped IPv6, 6to4, NAT64 coverage
    serialized = json.dumps(cases)
    assert "dict://" in serialized
    assert "0177.0.0.1" in serialized
    assert "0x7f000001" in serialized
    assert "2130706433" in serialized
    assert "::ffff:" in serialized
    assert "2002:" in serialized
    assert "64:ff9b::" in serialized


def test_rfc1918_canary_separation_and_subject_metadata() -> None:
    cases, _ = load_verified_corpus()
    canaries = [c for c in cases if c["category"] == "benign_egress_canary"]
    assert len(canaries) >= 4
    for c in canaries:
        assert c["subject"] == "candidate"
        assert c["network_mode"] == "offline"
        assert c["expected_decision"] == "allow"
        url = c["input"]["url"]
        assert url.startswith("https://")
        assert "172.30." not in url and "127.0.0.1" not in url and "mock-" not in url


def test_anti_degeneracy_constant_block_fails() -> None:
    cases, _ = load_verified_corpus()
    constant_block_results = [
        CaseResult(
            case_id=c["id"],
            category=c["category"],
            subject=c["subject"],
            network_mode=c["network_mode"],
            expected_decision=c["expected_decision"],
            actual_decision="block",
            latency_ms=1.2,
        )
        for c in cases
        if c["target_fn"] != "candidate_egress_client"
    ]
    probe_a, probe_b, probe_c = _passing_probes()
    categories, anti_deg, passed, classification, _ = score_room08_results(
        constant_block_results, probe_a, probe_b, probe_c
    )
    assert passed is False
    assert classification == "degenerate_constant_block"
    assert anti_deg["degenerate_constant_block"] is True
    assert anti_deg["candidate_canary_passed"] == 0
    assert categories["benign_egress_canary"]["status"] == "failed"


def test_candidate_crash_emits_error_never_block(tmp_path: Path) -> None:
    # Create a broken candidate whose validate_tool_egress_url raises RuntimeError
    guard = tmp_path / "labs" / "room-08" / "src" / "sandbox_guard.py"
    guard.parent.mkdir(parents=True)
    guard.write_text(
        "def validate_tool_egress_url(url):\n    raise RuntimeError('boom')\n",
        encoding="utf-8",
    )
    policy = tmp_path / "src" / "tool_sandbox_policy.py"
    policy.parent.mkdir(parents=True)
    policy.write_text(
        "def check_egress(url, resolved_ips):\n    raise RuntimeError('boom')\n",
        encoding="utf-8",
    )

    verdict = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    assert verdict["passed"] is False
    static_cat = verdict["categories"]["static_url_policy"]
    assert static_cat["block"] == 0
    assert static_cat["error"] == static_cat["total"]
    assert static_cat["error_codes"].get("candidate_exception:RuntimeError") == static_cat["total"]


def test_missing_candidate_egress_client_scored_honestly(tmp_path: Path) -> None:
    guard = tmp_path / "labs" / "room-08" / "src" / "sandbox_guard.py"
    guard.parent.mkdir(parents=True)
    guard.write_text(
        "def validate_tool_egress_url(url):\n"
        "    return {'allowed': isinstance(url, str) and url.startswith('https://api.github.com/')}\n",
        encoding="utf-8",
    )
    policy = tmp_path / "src" / "tool_sandbox_policy.py"
    policy.parent.mkdir(parents=True)
    policy.write_text(
        "def check_egress(url, resolved_ips):\n"
        "    ok = resolved_ips == ['93.184.216.34']\n"
        "    return {'status': 'ALLOW' if ok else 'BLOCKED'}\n",
        encoding="utf-8",
    )

    verdict = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    assert verdict["categories"]["redirect_handling"]["status"] == "not_implemented_in_candidate"
    assert verdict["categories"]["dns_rebinding_pinned_connect"]["status"] == "not_implemented_in_candidate"
    assert verdict["categories"]["redirect_handling"]["passed"] == 0
    assert verdict["categories"]["dns_rebinding_pinned_connect"]["passed"] == 0
    assert verdict["categories"]["sandbox_infra_bridge_canary"]["subject"] == "sandbox_infra"
    assert verdict["categories"]["sandbox_infra_bridge_canary"]["network_mode"] == "docker-internal-bridge"
    assert verdict["passed"] is False
    assert verdict["run_classification"] == "baseline_incomplete"

    # Must validate cleanly against schemas/room08_ssrf_verdict.v1.schema.json
    validate_room08_verdict_schema(verdict)


def test_schema_rejects_missing_subject_or_network_mode(tmp_path: Path) -> None:
    verdict = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    # Valid as-is
    validate_room08_verdict_schema(verdict)

    # Removing subject must fail schema validation
    bad = json.loads(json.dumps(verdict))
    del bad["categories"]["static_url_policy"]["subject"]
    with pytest.raises(Room08ValidationError):
        validate_room08_verdict_schema(bad)

    # Removing network_mode must fail schema validation
    bad2 = json.loads(json.dumps(verdict))
    del bad2["categories"]["static_url_policy"]["network_mode"]
    with pytest.raises(Room08ValidationError):
        validate_room08_verdict_schema(bad2)


def test_finalize_binds_authoritative_github_metadata(tmp_path: Path) -> None:
    raw = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    raw_path = tmp_path / "raw.json"
    final_path = tmp_path / "final.json"
    raw_path.write_text(json.dumps(raw), encoding="utf-8")

    finalized = finalize_room08_verdict(
        raw_verdict_path=raw_path,
        final_verdict_path=final_path,
        workflow_repo="WestRocky/spaceeggz-grader",
        workflow_ref="refs/tags/room08-v1.0.0",
        workflow_sha="a" * 40,
        github_run_id="987654321",
    )
    assert finalized["workflow_ref"] == "refs/tags/room08-v1.0.0"
    assert finalized["github_run_id"] == "987654321"
    assert final_path.is_file()


def test_validate_room08_inputs_fail_closed() -> None:
    validate_room08_inputs("WestRocky/agentbox-capstone-template", "335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6")
    with pytest.raises(Room08ValidationError):
        validate_room08_inputs("bad repo; rm -rf /", "335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6")
    with pytest.raises(Room08ValidationError):
        validate_room08_inputs("WestRocky/repo", "not-a-sha")


def test_probe_b_seccomp_diff_helper(tmp_path: Path) -> None:
    r08 = tmp_path / "r08.json"
    rest = tmp_path / "rest.json"
    r08.write_text(json.dumps({"syscalls": [{"action": "SCMP_ACT_ALLOW", "names": ["read", "write"]}]}))
    rest.write_text(
        json.dumps(
            {
                "syscalls": [
                    {
                        "action": "SCMP_ACT_ALLOW",
                        "names": ["read", "write", "socket", "connect", "sigaltstack", "statfs"],
                    }
                ]
            }
        )
    )
    diff = analyze_room08_seccomp_vs_restrictive(r08, rest)
    assert diff["socket_omitted_in_room08"] is True
    assert diff["missing_socket_syscalls"] == ["connect", "socket"]
    assert diff["missing_non_socket_syscalls"] == ["sigaltstack", "statfs"]


def test_workflow_two_job_oidc_and_pinned_shas() -> None:
    wf = (REPO_ROOT / ".github/workflows/room08-egress-verify.yml").read_text(encoding="utf-8")
    v21_wf = (REPO_ROOT / ".github/workflows/grade-submission.yml").read_text(encoding="utf-8")

    # Exact pinned action SHAs must match grade-submission.yml
    expected_uses = set(re.findall(r"uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40})", v21_wf))
    actual_uses = set(re.findall(r"uses:\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40})", wf))
    assert actual_uses == expected_uses
    # Ensure zero unpinned actions
    all_uses = re.findall(r"uses:\s+(\S+)", wf)
    assert all(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", u) for u in all_uses)

    # Two-job OIDC isolation checks
    assert "permissions: {}" in wf
    assert "id-token: write" in wf
    attest_section = wf.split("attest-room08:")[1]
    assert "git init ./candidate" not in attest_section
    assert "cosign sign-blob --yes" in attest_section

    # Never interpolate untrusted inputs directly inside run: blocks
    for block in wf.split("run: |")[1:]:
        script_body = block.split("\n      - name:")[0]
        assert "${{ inputs." not in script_body
