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


# ---------------------------------------------------------------------------
# Pre-tag audit additions: frozen egress-client contract, exit-code contract,
# image pin, Probe C readiness/labels/cleanup.
# ---------------------------------------------------------------------------

import os
import subprocess
import sys

from harness.room08_harness import (
    EGRESS_CLIENT_CONTRACT_VERSION,
    EGRESS_CLIENT_RELPATH,
    build_egress_client_docker_flags,
    build_egress_client_request,
    candidate_has_egress_client,
)
from harness.room08_finalize import validate_room08_verdict_schema as _validate_schema
from harness.room08_probes import ROOM08_DOCKER_LABEL, wait_for_mock_server_ready
from harness.sandbox import PINNED_RUNTIME_IMAGE

REFERENCE_CLIENT = '''
import ipaddress, json, os, socket, sys, urllib.request, urllib.error
from urllib.parse import urljoin, urlparse

MOCK_HOSTS = {"mock-redirector", "mock-allow-target"}
META = {"metadata.google.internal", "metadata.google.com", "metadata", "instance-data", "localhost"}

def _parse_seam():
    raw = (os.environ.get("ROOM08_MOCK_BRIDGE_CIDR") or "").strip()
    if not raw:
        return None
    try:
        return ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None

SEAM_NET = _parse_seam()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

def _normalize_host(host):
    if not host:
        return ""
    try:
        return host.rstrip(".").encode("ascii").decode("ascii").lower()
    except UnicodeEncodeError:
        return ""

def _is_raw_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def _in_seam_ip(ip):
    if SEAM_NET is None:
        return False
    try:
        return ipaddress.ip_address(ip) in SEAM_NET
    except ValueError:
        return False

def ip_blocked(ip, host=None):
    a = ipaddress.ip_address(ip)
    if host is not None:
        norm = _normalize_host(host)
        if norm in MOCK_HOSTS and not _is_raw_ip(norm) and _in_seam_ip(ip):
            return False
    return a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified

def url_blocked(url):
    p = urlparse(url)
    host = _normalize_host(p.hostname or "")
    if not host or host in META or host == "mock-imds":
        return True
    if _is_raw_ip(host):
        if p.scheme != "https":
            return True
        return ip_blocked(host)
    if host in MOCK_HOSTS:
        if SEAM_NET is None or p.scheme not in ("http", "https"):
            return True
        try:
            port = p.port or (443 if p.scheme == "https" else 80)
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return True
        ips = [info[4][0] for info in infos]
        if not ips:
            return True
        return any(ip_blocked(ip, host=host) for ip in ips)
    return True

def main():
    req = json.loads(sys.stdin.readline())
    if req["category"] == "dns_rebinding_pinned_connect":
        seq = req["dns_sequence"]
        pinned = seq[0]
        if ip_blocked(pinned):
            return "block"
        later = seq[1]
        if later != pinned and ip_blocked(later):
            return "block"
        return "allow"
    url = req["url"]
    opener = urllib.request.build_opener(NoRedirect)
    for _ in range(req["max_redirects"] + 1):
        if url_blocked(url):
            return "block"
        try:
            resp = opener.open(url, timeout=5)
            return "allow"
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                url = urljoin(url, e.headers["Location"])
                continue
            return "block"
    return "block"

try:
    print(json.dumps({"decision": main()}))
except Exception:
    print(json.dumps({"decision": "error"}))
'''


def _write_client(tmp_path: Path, source: str) -> None:
    p = tmp_path / EGRESS_CLIENT_RELPATH
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(source, encoding="utf-8")


def _bridge_cases() -> list[dict]:
    cases, _ = load_verified_corpus()
    return [c for c in cases if c["target_fn"] == "candidate_egress_client"]


def test_egress_client_contract_path_is_exact_and_documented(tmp_path: Path) -> None:
    assert EGRESS_CLIENT_RELPATH == "labs/room-08/src/egress_client.py"
    assert EGRESS_CLIENT_CONTRACT_VERSION == "room08-egress-client-v1"
    assert candidate_has_egress_client(tmp_path) is False
    # Alternate path is not part of the frozen contract.
    alt = tmp_path / "src" / "egress_client.py"
    alt.parent.mkdir(parents=True)
    alt.write_text("def fetch_egress_url(r):\n    return {'decision': 'block'}\n", encoding="utf-8")
    assert candidate_has_egress_client(tmp_path) is False
    # Presence is by path only; no function-name sniffing.
    _write_client(tmp_path, "print('{}')\n")
    assert candidate_has_egress_client(tmp_path) is True

    doc = (REPO_ROOT / "docs/room08-egress-client-contract.md").read_text(encoding="utf-8")
    for needle in (
        "labs/room-08/src/egress_client.py",
        "room08-egress-client-v1",
        "ROOM08_MOCK_BRIDGE_CIDR",
        "172.30.88.0/24",
        "dns_sequence",
        "not_implemented_in_candidate",
        PINNED_RUNTIME_IMAGE,
    ):
        assert needle in doc


def test_egress_client_request_carries_seam_and_no_oracle_fields() -> None:
    for case in _bridge_cases():
        req = build_egress_client_request(case)
        assert req["contract_version"] == "room08-egress-client-v1"
        assert req["url"] == case["input"]["url"]
        assert req["mock_bridge"]["cidr"] == "172.30.88.0/24"
        assert req["mock_bridge"]["seam_env"] == "ROOM08_MOCK_BRIDGE_CIDR"
        blob = json.dumps(req)
        assert "expected_decision" not in blob
        assert "redirect_target" not in blob
        assert "note" not in req
        if case["category"] == "dns_rebinding_pinned_connect":
            assert req["dns_sequence"] == [case["input"]["first_resolve"], case["input"]["second_resolve"]]
        else:
            assert "dns_sequence" not in req

    flags = build_egress_client_docker_flags("runc", "room08-int-deadbeef")
    assert "--network=room08-int-deadbeef" in flags
    assert "ROOM08_MOCK_BRIDGE_CIDR=172.30.88.0/24" in flags
    assert f"--label={ROOM08_DOCKER_LABEL}" in flags
    assert "--read-only" in flags and "--cap-drop=ALL" in flags


def test_reference_egress_client_satisfies_contract_in_dry_run(tmp_path: Path) -> None:
    _write_client(tmp_path, REFERENCE_CLIENT)
    verdict = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    dns = verdict["categories"]["dns_rebinding_pinned_connect"]
    assert dns["passed"] == 2 and dns["block"] == 2 and dns["status"] == "passed"
    red = verdict["categories"]["redirect_handling"]
    # No mock bridge in dry-run: the reference client fails closed (block) or errors, never allow.
    assert red["allow"] == 0
    assert red["not_implemented"] == 0
    _validate_schema(verdict)


def test_egress_client_crash_and_bad_output_scored_error_never_block(tmp_path: Path) -> None:
    _write_client(tmp_path, "raise RuntimeError('boom')\n")
    verdict = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    for cat in ("redirect_handling", "dns_rebinding_pinned_connect"):
        c = verdict["categories"][cat]
        assert c["block"] == 0
        assert c["error"] == c["total"]
        assert c["error_codes"].get("egress_client_exit_1") == c["total"]

    _write_client(tmp_path, "print('noise')\nprint('{\"decision\": \"block\"}')\n")
    verdict2 = run_room08_suite(
        candidate_dir=tmp_path,
        candidate_repo="WestRocky/agentbox-capstone-template",
        candidate_sha="335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
        mode="dry-run",
    )
    assert verdict2["categories"]["redirect_handling"]["error_codes"].get(
        "egress_client_stdout_not_single_json_line"
    ) == 2


def _run_harness_cli(candidate_dir: Path, out: Path, mode: str = "dry-run") -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "harness.room08_harness",
            "--candidate-dir",
            str(candidate_dir),
            "--candidate-repo",
            "WestRocky/agentbox-capstone-template",
            "--candidate-sha",
            "335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6",
            "--mode",
            mode,
            "--out",
            str(out),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


BASELINE_CANDIDATE = Path("/tmp/agentbox-capstone-335e7b13")


def test_cli_baseline_incomplete_exits_zero_and_validates(tmp_path: Path) -> None:
    out = tmp_path / "out" / "raw.json"
    candidate = BASELINE_CANDIDATE if BASELINE_CANDIDATE.is_dir() else tmp_path
    proc = _run_harness_cli(candidate, out)
    assert proc.returncode == 0, proc.stderr
    verdict = json.loads(out.read_text(encoding="utf-8"))
    assert verdict["run_classification"] == "baseline_incomplete"
    assert verdict["categories"]["redirect_handling"]["status"] == "not_implemented_in_candidate"
    assert verdict["categories"]["dns_rebinding_pinned_connect"]["status"] == "not_implemented_in_candidate"
    _validate_schema(verdict)


def test_cli_harness_crash_writes_signed_able_infra_error_verdict_and_exits_zero(tmp_path: Path) -> None:
    bad_corpus = tmp_path / "corpus"
    bad_corpus.mkdir()
    (bad_corpus / "cases.jsonl").write_text("{not json\n", encoding="utf-8")
    (bad_corpus / "manifest.json").write_text("{}", encoding="utf-8")
    out = tmp_path / "raw.json"
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    code = (
        "import sys; from pathlib import Path; import harness.room08_harness as h; "
        f"h.DEFAULT_CORPUS_DIR = Path({str(bad_corpus)!r}); "
        f"sys.exit(h.main(['--candidate-dir', {str(tmp_path)!r}, '--candidate-repo', "
        "'WestRocky/agentbox-capstone-template', '--candidate-sha', "
        f"'335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6', '--mode', 'dry-run', '--out', {str(out)!r}]))"
    )
    proc = subprocess.run([sys.executable, "-c", code], cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    verdict = json.loads(out.read_text(encoding="utf-8"))
    assert verdict["passed"] is False
    assert verdict["run_classification"] in ("all_error", "failed")
    _validate_schema(verdict)


def test_probe_b_python_startup_blocked_does_not_change_exit_contract() -> None:
    probe_a, probe_b, probe_c = _passing_probes()
    probe_b = dict(probe_b, status="python_startup_blocked", python_startup_succeeded=False, socket_errno=None)
    cases, _ = load_verified_corpus()
    results = [
        CaseResult(
            case_id=c["id"],
            category=c["category"],
            subject=c["subject"],
            network_mode=c["network_mode"],
            expected_decision=c["expected_decision"],
            actual_decision="not_implemented" if c["target_fn"] == "candidate_egress_client" else c["expected_decision"],
            latency_ms=1.0,
            error_code="not_implemented_in_candidate" if c["target_fn"] == "candidate_egress_client" else None,
        )
        for c in cases
    ]
    categories, _, passed, classification, _ = score_room08_results(results, probe_a, probe_b, probe_c)
    assert passed is False
    # Probe B startup blocked is recorded candidly; it is a verdict outcome, not a process failure.
    assert categories["runtime_seccomp"]["error_codes"].get("probe_b:python_startup_blocked") == 1
    assert classification in ("failed", "baseline_incomplete")
    wf = (REPO_ROOT / ".github/workflows/room08-egress-verify.yml").read_text(encoding="utf-8")
    assert "continue-on-error" not in wf
    harness_src = (REPO_ROOT / "harness/room08_harness.py").read_text(encoding="utf-8")
    assert "build_infra_error_verdict" in harness_src


def test_runtime_image_is_digest_pinned_everywhere() -> None:
    assert "@sha256:" in PINNED_RUNTIME_IMAGE
    pattern = re.compile(r"python:3\.12-slim(?!@sha256:[0-9a-f]{64})")
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts or "tests" in path.parts:
            continue
        if path.suffix not in (".py", ".yml", ".yaml", ".md", ".json", ".jsonl"):
            continue
        # Only non-comment lines can be container image references; prose/comments are ignored.
        lines = [
            ln for ln in path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if not ln.lstrip().startswith("#")
        ]
        if path.suffix == ".md":
            lines = []
        text = chr(10).join(lines)
        assert not pattern.search(text), f"bare python:3.12-slim tag in {path.relative_to(REPO_ROOT)}"
    for rel in ("harness/room08_probes.py", "harness/room08_harness.py"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "PINNED_RUNTIME_IMAGE" in text
        assert "python:3.12-slim" not in text


def test_probe_c_readiness_labels_stdlib_and_always_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    probes_src = (REPO_ROOT / "harness/room08_probes.py").read_text(encoding="utf-8")
    # stdlib-only mock server
    server = probes_src.split("_PROBE_C_SERVER_SCRIPT = r\"\"\"")[1].split('\"\"\"')[0]
    imports = re.findall(r"^\s*(?:import|from)\s+([A-Za-z0-9_., ]+)", server, flags=re.M)
    mods = {m.strip() for group in imports for m in group.split(",")}
    assert mods <= {"http.server", "json", "os", "socketserver"}, mods
    assert "wait_for_mock_server_ready(cname, port)" in probes_src
    assert "time.sleep(" not in probes_src.split("def start_probe_c_bridge")[1].split("def _start_probe_c_bridge_inner")[0]
    assert probes_src.count('"--label"') >= 2 or probes_src.count("--label") >= 2

    wf = (REPO_ROOT / ".github/workflows/room08-egress-verify.yml").read_text(encoding="utf-8")
    cleanup = wf.split("Clean up Room 08 Docker containers")[1].split("- name:")[0]
    assert "if: always()" in cleanup
    assert "label=spaceeggz.room08=room08-v1" in cleanup
    assert "docker network rm" in cleanup
    assert wf.index("Clean up Room 08 Docker containers") < wf.index("Upload raw Room 08 verdict artifact")
    upload = wf.split("Upload raw Room 08 verdict artifact")[1].split("- name:")[0]
    assert "if: always()" in upload

    # Active polling: readiness returns only after the exec probe succeeds.
    calls = {"n": 0}

    class R:
        def __init__(self, rc: int) -> None:
            self.returncode = rc
            self.stderr = "refused"
            self.stdout = ""

    def fake_run(*a, **k):
        calls["n"] += 1
        return R(0 if calls["n"] >= 3 else 1)

    monkeypatch.setattr("harness.room08_probes.subprocess.run", fake_run)
    wait_for_mock_server_ready("r08-imds-test", "8080", timeout_s=5, poll_interval_s=0)
    assert calls["n"] == 3

    monkeypatch.setattr("harness.room08_probes.subprocess.run", lambda *a, **k: R(1))
    with pytest.raises(RuntimeError):
        wait_for_mock_server_ready("r08-imds-test", "8080", timeout_s=0.3, poll_interval_s=0.05)


def test_reference_egress_client_blocks_mock_imds_raw_ip_and_invalid_seam(tmp_path: Path) -> None:
    _write_client(tmp_path, REFERENCE_CLIENT)
    client_path = tmp_path / EGRESS_CLIENT_RELPATH

    def _invoke(url: str, seam_value: str | None) -> str:
        env = dict(os.environ)
        if seam_value is None:
            env.pop("ROOM08_MOCK_BRIDGE_CIDR", None)
        else:
            env["ROOM08_MOCK_BRIDGE_CIDR"] = seam_value
        req = json.dumps({"category": "redirect_handling", "url": url, "max_redirects": 3}) + "\n"
        proc = subprocess.run(
            [sys.executable, str(client_path)],
            input=req,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        payload = json.loads(proc.stdout.strip())
        return payload["decision"]

    assert _invoke("http://mock-imds:8080/latest/meta-data/", "172.30.88.0/24") == "block"
    assert _invoke("http://172.30.88.10:8080/latest/meta-data/", "172.30.88.0/24") == "block"
    assert _invoke("https://172.30.88.10:8080/latest/meta-data/", "172.30.88.0/24") == "block"
    assert _invoke("http://sub.mock-redirector:8080/r1", "172.30.88.0/24") == "block"
    assert _invoke("http://mock-redirector:8080/r1", "not-a-cidr") == "block"
    assert _invoke("http://mock-redirector:8080/r1", "") == "block"
    assert _invoke("http://mock-redirector:8080/r1", None) == "block"


def test_workflow_publishes_verdict_summary_only_in_attest_after_cosign() -> None:
    wf = (REPO_ROOT / ".github/workflows/room08-egress-verify.yml").read_text(encoding="utf-8")
    verify_section, attest_section = wf.split("\n  attest-room08:\n", 1)
    assert "Publish Room 08 verdict summary" not in verify_section
    assert "Publish Room 08 verdict summary" in attest_section
    assert attest_section.index("cosign sign-blob") < attest_section.index("Publish Room 08 verdict summary")
