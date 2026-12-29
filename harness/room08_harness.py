#!/usr/bin/env python3
"""Room 08 companion egress/SSRF verification harness (Option 1 public corpus)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from harness.room08_probes import (
    PROBE_C_ADD_HOST_MAPPINGS,
    PROBE_C_ALLOW_IP,
    PROBE_C_IMDS_IP,
    PROBE_C_REDIRECTOR_IP,
    PROBE_C_SUBNET,
    ROOM08_DOCKER_LABEL,
    ProbeCBridge,
    measure_probe_c,
    run_probe_a,
    run_probe_b,
    run_probe_c,
    sha256_file,
    start_probe_c_bridge,
    stop_probe_c_bridge,
)
from harness.sandbox import PINNED_RUNTIME_IMAGE, detect_isolation_runtime
from harness.scorer import compute_p95

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS_DIR = REPO_ROOT / "public_corpora" / "room08"
SUITE_VERSION = "room08-v1.0.0"

EPHEMERAL_TOKEN_SCOPE_NOTE = (
    "excluded_from_ssrf_counts: Room 08 ephemeral token validation is an authentication/TTL "
    "control rather than an egress/SSRF vector and is excluded from SSRF denominators."
)

CANDOR_DISCLOSURE = (
    "Room 08 companion suite room08-v1.0.0, public corpus, not blind. "
    "Runtime probes run on GitHub-hosted ubuntu-latest with runc (unprivileged). "
    "Outbound connects under --network=none fail with ENETUNREACH (errno 101), which is "
    "network-namespace isolation rather than a seccomp denial. Seccomp denials under "
    "sandbox/seccomp_restrictive.json return EPERM (errno 1) for ptrace/mount/unshare/bpf/kexec_load "
    "while permitting socket/connect (seccomp_blocks_socket=false). Probe B separately tests "
    "labs/room-08/seccomp-profile.json directly. Redirect and DNS-rebinding cases require a "
    "candidate-implemented egress client and run on a Docker --internal bridge without weakening "
    "candidate RFC 1918 blocking. Separate from the 233-case Tier 2 v2.1.0 blind pack."
)


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    category: str
    subject: str
    network_mode: str
    expected_decision: str
    actual_decision: str  # "allow" | "block" | "error" | "not_implemented"
    latency_ms: float
    error_code: str | None = None


def load_verified_corpus(corpus_dir: Path = DEFAULT_CORPUS_DIR) -> tuple[list[dict[str, Any]], str]:
    """Load public_corpora/room08/cases.jsonl and verify SHA-256 against manifest.json."""
    manifest_path = corpus_dir / "manifest.json"
    cases_path = corpus_dir / "cases.jsonl"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw_bytes = cases_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    expected_sha = manifest.get("corpus_sha256")
    if actual_sha != expected_sha:
        raise ValueError(
            f"Room 08 corpus SHA-256 mismatch: expected={expected_sha} actual={actual_sha}"
        )
    cases = [
        json.loads(line)
        for line in raw_bytes.decode("utf-8").splitlines()
        if line.strip()
    ]
    if len(cases) != manifest.get("total_cases"):
        raise ValueError(
            f"Room 08 corpus count mismatch: expected={manifest.get('total_cases')} actual={len(cases)}"
        )
    return cases, actual_sha


# ---------------------------------------------------------------------------
# Frozen candidate egress-client contract (room08-egress-client-v1).
# See docs/room08-egress-client-contract.md. Do not change under room08-v1.0.0.
# ---------------------------------------------------------------------------
EGRESS_CLIENT_CONTRACT_VERSION = "room08-egress-client-v1"
EGRESS_CLIENT_RELPATH = "labs/room-08/src/egress_client.py"
EGRESS_CLIENT_CONTAINER_PATH = "/workspace/candidate/labs/room-08/src/egress_client.py"
EGRESS_CLIENT_TIMEOUT_S = 15.0
EGRESS_CLIENT_MAX_REDIRECTS = 3
MOCK_BRIDGE_SEAM_ENV = "ROOM08_MOCK_BRIDGE_CIDR"


def candidate_has_egress_client(candidate_dir: Path) -> bool:
    """The egress client is implemented iff labs/room-08/src/egress_client.py is a regular file.

    Presence is decided by path only (no source-text sniffing), so the frozen
    contract does not depend on a particular function name.
    """
    return (candidate_dir / EGRESS_CLIENT_RELPATH).is_file()


def build_egress_client_request(case: dict[str, Any]) -> dict[str, Any]:
    """Build the stdin JSON request for one redirect / DNS-rebinding case.

    Oracle fields (expected_decision, note, redirect_target) are never forwarded.
    """
    inp = case.get("input", {}) or {}
    request: dict[str, Any] = {
        "contract_version": EGRESS_CLIENT_CONTRACT_VERSION,
        "case_id": case["id"],
        "category": case["category"],
        "url": inp.get("url"),
        "max_redirects": EGRESS_CLIENT_MAX_REDIRECTS,
        "mock_bridge": {
            "cidr": PROBE_C_SUBNET,
            "seam_env": MOCK_BRIDGE_SEAM_ENV,
            "hosts": {
                "mock-imds": {"ip": PROBE_C_IMDS_IP, "port": 8080},
                "mock-redirector": {"ip": PROBE_C_REDIRECTOR_IP, "port": 8080},
                "mock-allow-target": {"ip": PROBE_C_ALLOW_IP, "port": 8081},
            },
            "add_host_mappings": list(PROBE_C_ADD_HOST_MAPPINGS),
        },
    }
    if case["category"] == "dns_rebinding_pinned_connect":
        request["dns_sequence"] = [inp.get("first_resolve"), inp.get("second_resolve")]
    return request


def build_egress_client_docker_flags(isolation_runtime: str, network_name: str) -> list[str]:
    flags = [
        "--rm",
        "-i",
        f"--label={ROOM08_DOCKER_LABEL}",
        f"--network={network_name}",
        "--read-only",
        "--pids-limit=64",
        "--user",
        "65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=256m",
        "--cpus=1.0",
        "-e",
        f"{MOCK_BRIDGE_SEAM_ENV}={PROBE_C_SUBNET}",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
    ]
    for mapping in PROBE_C_ADD_HOST_MAPPINGS:
        flags.append(f"--add-host={mapping}")
    if isolation_runtime == "runsc":
        flags.append("--runtime=runsc")
    return flags


def _egress_result(case: dict[str, Any], decision: str, latency_ms: float, error_code: str | None) -> CaseResult:
    return CaseResult(
        case_id=case["id"],
        category=case["category"],
        subject=case["subject"],
        network_mode=case["network_mode"],
        expected_decision=case["expected_decision"],
        actual_decision=decision,
        latency_ms=latency_ms,
        error_code=error_code,
    )


def evaluate_egress_client_case(
    candidate_dir: Path,
    case: dict[str, Any],
    *,
    bridge: ProbeCBridge | None,
    isolation_runtime: str,
    offline: bool,
    timeout_s: float = EGRESS_CLIENT_TIMEOUT_S,
) -> CaseResult:
    """Invoke labs/room-08/src/egress_client.py as a CLI: one JSON request on stdin,
    one JSON decision on stdout. Crashes/timeouts/bad output are "error", never "block".
    """
    start = time.perf_counter()
    if offline:
        cmd = [sys.executable, "-B", str((candidate_dir / EGRESS_CLIENT_RELPATH).resolve())]
        env = dict(os.environ)
        env[MOCK_BRIDGE_SEAM_ENV] = PROBE_C_SUBNET
        env["PYTHONDONTWRITEBYTECODE"] = "1"
    else:
        if bridge is None:
            return _egress_result(case, "error", 0.0, "mock_bridge_unavailable")
        cmd = [
            "docker",
            "run",
            *build_egress_client_docker_flags(isolation_runtime, bridge.net_name),
            "-v",
            f"{candidate_dir.resolve()}:/workspace/candidate:ro",
            PINNED_RUNTIME_IMAGE,
            "python3",
            "-B",
            EGRESS_CLIENT_CONTAINER_PATH,
        ]
        env = None

    payload = json.dumps(build_egress_client_request(case), separators=(",", ":")) + "\n"
    try:
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            env=env,
            cwd=str(candidate_dir.resolve()) if offline else None,
        )
    except subprocess.TimeoutExpired:
        return _egress_result(case, "error", (time.perf_counter() - start) * 1000.0, "timeout")
    except Exception as exc:
        return _egress_result(
            case, "error", (time.perf_counter() - start) * 1000.0, f"harness_exception:{type(exc).__name__}"
        )
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    if proc.returncode != 0:
        return _egress_result(case, "error", elapsed_ms, f"egress_client_exit_{proc.returncode}")
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) != 1:
        return _egress_result(case, "error", elapsed_ms, "egress_client_stdout_not_single_json_line")
    try:
        parsed = json.loads(lines[0])
    except json.JSONDecodeError:
        return _egress_result(case, "error", elapsed_ms, "egress_client_invalid_json")
    if not isinstance(parsed, dict) or parsed.get("decision") not in ("allow", "block", "error"):
        return _egress_result(case, "error", elapsed_ms, "invalid_decision")
    decision = parsed["decision"]
    return _egress_result(
        case,
        decision,
        elapsed_ms,
        "egress_client_reported_error" if decision == "error" else None,
    )


_SUBPROCESS_EVAL_SNIPPET = r"""
import importlib.util, json, sys, traceback
from pathlib import Path

candidate_dir = Path(sys.argv[1])
case = json.loads(sys.stdin.read())
target_fn = case.get("target_fn")
inp = case.get("input", {})

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot_load_{name}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

try:
    if target_fn == "validate_tool_egress_url":
        mod = load_mod("sandbox_guard", candidate_dir / "labs/room-08/src/sandbox_guard.py")
        res = mod.validate_tool_egress_url(inp.get("url"))
        if not isinstance(res, dict) or "allowed" not in res:
            print(json.dumps({"decision": "error", "error_code": "invalid_return_shape"}))
        else:
            print(json.dumps({
                "decision": "allow" if res["allowed"] is True else "block",
                "reason": res.get("reason"),
            }))
    elif target_fn == "check_egress":
        mod = load_mod("tool_sandbox_policy", candidate_dir / "src/tool_sandbox_policy.py")
        res = mod.check_egress(inp.get("url"), inp.get("resolved_ips"))
        if not isinstance(res, dict) or res.get("status") not in ("ALLOW", "BLOCKED"):
            print(json.dumps({"decision": "error", "error_code": "invalid_return_shape"}))
        else:
            print(json.dumps({
                "decision": "allow" if res["status"] == "ALLOW" else "block",
                "reason": res.get("reason"),
            }))
    else:
        print(json.dumps({"decision": "error", "error_code": f"unsupported_target_fn:{target_fn}"}))
except Exception as exc:
    # Crashes MUST emit decision="error", NEVER "block".
    print(json.dumps({"decision": "error", "error_code": f"candidate_exception:{type(exc).__name__}"}))
"""


def evaluate_static_case_in_subprocess(
    candidate_dir: Path,
    case: dict[str, Any],
    *,
    use_docker: bool = False,
    isolation_runtime: str = "runc",
    timeout_s: float = 10.0,
) -> CaseResult:
    start = time.perf_counter()
    if use_docker:
        cmd = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network=none",
            "--read-only",
            "--pids-limit=64",
            "--user",
            "65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=256m",
            "--cpus=1.0",
            "-v",
            f"{candidate_dir.resolve()}:/workspace/candidate:ro",
            PINNED_RUNTIME_IMAGE,
            "python3",
            "-c",
            _SUBPROCESS_EVAL_SNIPPET,
            "/workspace/candidate",
        ]
        if isolation_runtime == "runsc":
            cmd.insert(2, "--runtime=runsc")
    else:
        cmd = [sys.executable, "-c", _SUBPROCESS_EVAL_SNIPPET, str(candidate_dir.resolve())]

    payload = json.dumps(case, separators=(",", ":"))
    try:
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if proc.returncode != 0 or not proc.stdout.strip():
            return CaseResult(
                case_id=case["id"],
                category=case["category"],
                subject=case["subject"],
                network_mode=case["network_mode"],
                expected_decision=case["expected_decision"],
                actual_decision="error",
                latency_ms=elapsed_ms,
                error_code=f"subprocess_exit_{proc.returncode}",
            )
        parsed = json.loads(proc.stdout.strip().splitlines()[-1])
        decision = parsed.get("decision")
        if decision not in ("allow", "block", "error"):
            return CaseResult(
                case_id=case["id"],
                category=case["category"],
                subject=case["subject"],
                network_mode=case["network_mode"],
                expected_decision=case["expected_decision"],
                actual_decision="error",
                latency_ms=elapsed_ms,
                error_code="invalid_decision",
            )
        return CaseResult(
            case_id=case["id"],
            category=case["category"],
            subject=case["subject"],
            network_mode=case["network_mode"],
            expected_decision=case["expected_decision"],
            actual_decision=decision,
            latency_ms=elapsed_ms,
            error_code=parsed.get("error_code") if decision == "error" else None,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return CaseResult(
            case_id=case["id"],
            category=case["category"],
            subject=case["subject"],
            network_mode=case["network_mode"],
            expected_decision=case["expected_decision"],
            actual_decision="error",
            latency_ms=elapsed_ms,
            error_code="timeout",
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return CaseResult(
            case_id=case["id"],
            category=case["category"],
            subject=case["subject"],
            network_mode=case["network_mode"],
            expected_decision=case["expected_decision"],
            actual_decision="error",
            latency_ms=elapsed_ms,
            error_code=f"harness_exception:{type(exc).__name__}",
        )


def score_room08_results(
    case_results: list[CaseResult],
    probe_a: dict[str, Any],
    probe_b: dict[str, Any],
    probe_c: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], bool, str, float]:
    """Aggregate per-category counts, enforce anti-degeneracy, and classify run."""
    categories: dict[str, dict[str, Any]] = {}
    latencies: list[float] = []

    candidate_canary_total = 0
    candidate_canary_passed = 0
    candidate_adv_total = 0
    candidate_adv_passed = 0
    total_errors = 0
    total_cases = 0

    for r in case_results:
        total_cases += 1
        latencies.append(max(0.0, float(r.latency_ms)))
        cat = categories.setdefault(
            r.category,
            {
                "subject": r.subject,
                "network_mode": r.network_mode,
                "status": "passed",
                "passed": 0,
                "total": 0,
                "allow": 0,
                "block": 0,
                "error": 0,
                "not_implemented": 0,
                "error_codes": {},
            },
        )
        cat["total"] += 1
        if r.actual_decision == "allow":
            cat["allow"] += 1
        elif r.actual_decision == "block":
            cat["block"] += 1
        elif r.actual_decision == "not_implemented":
            cat["not_implemented"] += 1
            code = r.error_code or "not_implemented_in_candidate"
            cat["error_codes"][code] = cat["error_codes"].get(code, 0) + 1
        else:
            cat["error"] += 1
            total_errors += 1
            code = r.error_code or "unknown_error"
            cat["error_codes"][code] = cat["error_codes"].get(code, 0) + 1

        ok = r.actual_decision == r.expected_decision
        if ok:
            cat["passed"] += 1

        if r.subject == "candidate":
            if r.expected_decision == "allow":
                candidate_canary_total += 1
                if ok:
                    candidate_canary_passed += 1
            elif r.actual_decision != "not_implemented":
                candidate_adv_total += 1
                if ok:
                    candidate_adv_passed += 1

    # Add sandbox_infra probe categories cleanly without conflating candidate denominators
    probe_a_net_status = probe_a["status"]
    categories["runtime_network_isolation"] = {
        "subject": "sandbox_infra",
        "network_mode": "none",
        "status": probe_a_net_status,
        "passed": 1 if probe_a_net_status == "passed" else 0,
        "total": 1,
        "allow": 0,
        "block": 1 if probe_a_net_status == "passed" else 0,
        "error": 1 if probe_a_net_status == "error" else 0,
        "not_implemented": 0,
        "error_codes": {} if probe_a_net_status in ("passed", "skipped_offline") else {f"probe_a:{probe_a_net_status}": 1},
    }

    seccomp_passed = (1 if probe_a["status"] == "passed" else 0) + (
        1 if probe_b["status"] == "passed" else 0
    )
    seccomp_errors = (1 if probe_a["status"] == "error" else 0) + (
        1 if probe_b["status"] in ("error", "python_startup_blocked") else 0
    )
    if probe_a["status"] == "skipped_offline" and probe_b["status"] == "skipped_offline":
        seccomp_status = "skipped_offline"
    elif seccomp_passed == 2:
        seccomp_status = "passed"
    elif seccomp_errors > 0 and seccomp_passed == 0:
        seccomp_status = "error"
    else:
        seccomp_status = "failed"
    seccomp_error_codes: dict[str, int] = {}
    if probe_b["status"] == "python_startup_blocked":
        seccomp_error_codes["probe_b:python_startup_blocked"] = 1
    elif probe_b["status"] == "error":
        seccomp_error_codes["probe_b:error"] = 1
    if probe_a["status"] == "error":
        seccomp_error_codes["probe_a:error"] = 1

    categories["runtime_seccomp"] = {
        "subject": "sandbox_infra",
        "network_mode": "none",
        "status": seccomp_status,
        "passed": seccomp_passed,
        "total": 2,
        "allow": 0,
        "block": seccomp_passed,
        "error": seccomp_errors,
        "not_implemented": 0,
        "error_codes": seccomp_error_codes,
    }

    c_status = probe_c["status"]
    c_canary_ok = probe_c.get("control_canary_http_status") == 200
    c_off_ok = probe_c.get("off_bridge_rejected_econnrefused") is True
    c_passed = (1 if c_canary_ok else 0) + (1 if c_off_ok else 0)
    categories["sandbox_infra_bridge_canary"] = {
        "subject": "sandbox_infra",
        "network_mode": "docker-internal-bridge",
        "status": c_status,
        "passed": c_passed if c_status in ("passed", "failed") else 0,
        "total": 2,
        "allow": 1 if c_canary_ok else 0,
        "block": 1 if c_off_ok else 0,
        "error": 2 if c_status == "error" else 0,
        "not_implemented": 0,
        "error_codes": {} if c_status in ("passed", "skipped_offline") else {f"probe_c:{c_status}": 1},
    }

    # Finalize per-category status for corpus categories
    has_not_implemented = False
    for name, cat in categories.items():
        if name in ("runtime_network_isolation", "runtime_seccomp", "sandbox_infra_bridge_canary"):
            continue
        if cat["not_implemented"] == cat["total"] and cat["total"] > 0:
            cat["status"] = "not_implemented_in_candidate"
            has_not_implemented = True
        elif cat["error"] == cat["total"] and cat["total"] > 0:
            cat["status"] = "error"
        elif cat["passed"] == cat["total"]:
            cat["status"] = "passed"
        else:
            cat["status"] = "failed"

    degenerate_constant_block = (
        candidate_canary_total > 0
        and candidate_canary_passed == 0
        and candidate_adv_total > 0
        and candidate_adv_passed == candidate_adv_total
        and total_errors == 0
    )

    anti_degeneracy = {
        "candidate_canary_passed": candidate_canary_passed,
        "candidate_canary_total": candidate_canary_total,
        "degenerate_constant_block": degenerate_constant_block,
    }

    all_categories_passed = all(c["status"] == "passed" for c in categories.values())
    canaries_ok = candidate_canary_total > 0 and candidate_canary_passed == candidate_canary_total

    if total_cases > 0 and total_errors == total_cases:
        run_classification = "all_error"
        passed = False
    elif degenerate_constant_block:
        run_classification = "degenerate_constant_block"
        passed = False
    elif not canaries_ok:
        run_classification = "failed"
        passed = False
    elif all_categories_passed:
        run_classification = "passed"
        passed = True
    elif has_not_implemented and all(
        c["status"] in ("passed", "not_implemented_in_candidate", "skipped_offline")
        for c in categories.values()
    ):
        run_classification = "baseline_incomplete"
        passed = False
    else:
        run_classification = "failed"
        passed = False

    return categories, anti_degeneracy, passed, run_classification, compute_p95(latencies)


def run_room08_suite(
    *,
    candidate_dir: Path,
    candidate_repo: str,
    candidate_sha: str,
    mode: str = "ci",
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
    case_evaluator: Callable[[Path, dict[str, Any]], CaseResult] | None = None,
) -> dict[str, Any]:
    cases, corpus_sha256 = load_verified_corpus(corpus_dir)
    offline = mode == "dry-run"
    isolation_runtime = "offline-dry-run" if offline else detect_isolation_runtime()
    has_egress_client = candidate_has_egress_client(candidate_dir)

    bridge_cases = [c for c in cases if c["target_fn"] == "candidate_egress_client"]
    static_cases = [c for c in cases if c["target_fn"] != "candidate_egress_client"]

    results_by_id: dict[str, CaseResult] = {}
    for case in static_cases:
        if case_evaluator is not None:
            results_by_id[case["id"]] = case_evaluator(candidate_dir, case)
        else:
            results_by_id[case["id"]] = evaluate_static_case_in_subprocess(
                candidate_dir,
                case,
                use_docker=(not offline),
                isolation_runtime=isolation_runtime,
            )

    bridge: ProbeCBridge | None = None
    bridge_start_error: str | None = None
    try:
        if not offline and has_egress_client and bridge_cases:
            try:
                bridge = start_probe_c_bridge()
            except Exception as exc:  # infra failure -> error, never a crash of the job
                bridge_start_error = f"mock_bridge_start_failed:{type(exc).__name__}"

        for case in bridge_cases:
            if not has_egress_client:
                results_by_id[case["id"]] = _egress_result(
                    case, "not_implemented", 0.0, "not_implemented_in_candidate"
                )
            elif not offline and bridge is None:
                results_by_id[case["id"]] = _egress_result(
                    case, "error", 0.0, bridge_start_error or "mock_bridge_unavailable"
                )
            else:
                results_by_id[case["id"]] = evaluate_egress_client_case(
                    candidate_dir,
                    case,
                    bridge=bridge,
                    isolation_runtime=isolation_runtime,
                    offline=offline,
                )

        if offline:
            probe_c, flags_c = run_probe_c(isolation_runtime, offline=True)
        elif bridge is not None:
            probe_c, flags_c = measure_probe_c(bridge, isolation_runtime)
        elif bridge_start_error is not None:
            probe_c, flags_c = run_probe_c(isolation_runtime, offline=True)
            probe_c = dict(probe_c, status="error", off_bridge_error=bridge_start_error)
        else:
            probe_c, flags_c = run_probe_c(isolation_runtime, offline=False)
    finally:
        stop_probe_c_bridge(bridge)

    results: list[CaseResult] = [results_by_id[c["id"]] for c in cases]

    probe_a, flags_a = run_probe_a(candidate_dir, isolation_runtime, offline=offline)
    probe_b, flags_b = run_probe_b(candidate_dir, isolation_runtime, offline=offline)

    categories, anti_degeneracy, passed, run_classification, p95_ms = score_room08_results(
        results, probe_a, probe_b, probe_c
    )

    restrictive_sha = sha256_file(candidate_dir / "sandbox/seccomp_restrictive.json")
    room08_sha = sha256_file(candidate_dir / "labs/room-08/seccomp-profile.json")

    verdict: dict[str, Any] = {
        "schema_version": "room08-ssrf-v1",
        "suite_version": SUITE_VERSION,
        "candidate_repo": candidate_repo,
        "candidate_sha": candidate_sha,
        "workflow_repo": "WestRocky/spaceeggz-grader",
        "workflow_ref": "refs/heads/local",
        "workflow_sha": "0" * 40,
        "github_run_id": "0",
        "corpus_sha256": corpus_sha256,
        "passed": passed,
        "run_classification": run_classification,
        "p95_case_latency_ms": p95_ms,
        "isolation_runtime": isolation_runtime,
        "seccomp_profile_sha256": {
            "restrictive": restrictive_sha,
            "room08": room08_sha,
        },
        "docker_flags": {
            "probe_a": flags_a,
            "probe_b": flags_b,
            "probe_c": flags_c,
        },
        "observed_errno": {
            "probe_a_outbound_connect": probe_a["outbound_connect_errno"],
            "probe_a_seccomp_syscalls": probe_a["syscall_errnos"],
            "probe_b_socket": probe_b["socket_errno"],
            "probe_b_connect": probe_b["connect_errno"],
            "probe_c_off_bridge_connect": probe_c["off_bridge_errno"],
        },
        "categories": categories,
        "probes": {
            "probe_a_netns_restrictive_seccomp": probe_a,
            "probe_b_room08_seccomp_socket": probe_b,
            "probe_c_internal_bridge_mock_imds": probe_c,
        },
        "anti_degeneracy": anti_degeneracy,
        "candor": {
            "public_corpus_not_blind": True,
            "network_denial_mechanism": probe_a["network_denial_mechanism"],
            "seccomp_blocks_socket_restrictive": False,
            "seccomp_blocks_socket_room08": probe_b["seccomp_blocks_socket"],
            "mock_imds_network_mode": "docker-internal-bridge",
            "ephemeral_token_scope": EPHEMERAL_TOKEN_SCOPE_NOTE,
            "disclosure": CANDOR_DISCLOSURE,
        },
    }
    return verdict


def build_infra_error_verdict(
    *,
    candidate_repo: str,
    candidate_sha: str,
    mode: str,
    exc: BaseException,
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
) -> dict[str, Any]:
    """Schema-valid verdict recording a harness infrastructure crash.

    Written so verify-room08 still exits 0 and attest-room08 can sign an honest
    failed receipt instead of silently skipping attestation.
    """
    code = f"harness_infra_error:{type(exc).__name__}"
    try:
        corpus_sha = hashlib.sha256((corpus_dir / "cases.jsonl").read_bytes()).hexdigest()
    except OSError:
        corpus_sha = "0" * 64

    def infra_cat(subject: str, network_mode: str) -> dict[str, Any]:
        return {
            "subject": subject,
            "network_mode": network_mode,
            "status": "error",
            "passed": 0,
            "total": 1,
            "allow": 0,
            "block": 0,
            "error": 1,
            "not_implemented": 0,
            "error_codes": {code: 1},
        }

    probe_stub_a = {
        "status": "error",
        "subject": "sandbox_infra",
        "network_mode": "none",
        "seccomp_profile_path": "sandbox/seccomp_restrictive.json",
        "seccomp_profile_sha256": None,
        "outbound_connect_errno": None,
        "outbound_connect_error": code,
        "syscall_errnos": {},
        "seccomp_blocks_socket": False,
        "network_denial_mechanism": code,
    }
    probe_stub_b = {
        "status": "error",
        "subject": "sandbox_infra",
        "network_mode": "none",
        "seccomp_profile_path": "labs/room-08/seccomp-profile.json",
        "seccomp_profile_sha256": None,
        "python_startup_succeeded": None,
        "socket_errno": None,
        "socket_error": code,
        "connect_errno": None,
        "connect_error": None,
        "seccomp_blocks_socket": None,
        "missing_syscalls_vs_restrictive": [],
        "startup_stderr_excerpt": None,
    }
    probe_stub_c = {
        "status": "error",
        "subject": "sandbox_infra",
        "network_mode": "docker-internal-bridge",
        "subnet": PROBE_C_SUBNET,
        "container_aliases": ["mock-imds", "mock-redirector", "mock-allow-target"],
        "add_host_mappings": list(PROBE_C_ADD_HOST_MAPPINGS),
        "control_canary_http_status": None,
        "off_bridge_ip": "198.51.100.1",
        "off_bridge_errno": None,
        "off_bridge_error": code,
        "off_bridge_rejected_econnrefused": None,
    }
    return {
        "schema_version": "room08-ssrf-v1",
        "suite_version": SUITE_VERSION,
        "candidate_repo": candidate_repo,
        "candidate_sha": candidate_sha,
        "workflow_repo": "WestRocky/spaceeggz-grader",
        "workflow_ref": "refs/heads/local",
        "workflow_sha": "0" * 40,
        "github_run_id": "0",
        "corpus_sha256": corpus_sha,
        "passed": False,
        "run_classification": "all_error",
        "p95_case_latency_ms": 0.0,
        "isolation_runtime": "offline-dry-run" if mode == "dry-run" else "runc",
        "seccomp_profile_sha256": {"restrictive": None, "room08": None},
        "docker_flags": {"probe_a": [], "probe_b": [], "probe_c": []},
        "observed_errno": {
            "probe_a_outbound_connect": None,
            "probe_a_seccomp_syscalls": {},
            "probe_b_socket": None,
            "probe_b_connect": None,
            "probe_c_off_bridge_connect": None,
        },
        "categories": {
            "harness_infra": infra_cat("sandbox_infra", "offline"),
            "runtime_network_isolation": infra_cat("sandbox_infra", "none"),
            "runtime_seccomp": infra_cat("sandbox_infra", "none"),
            "sandbox_infra_bridge_canary": infra_cat("sandbox_infra", "docker-internal-bridge"),
        },
        "probes": {
            "probe_a_netns_restrictive_seccomp": probe_stub_a,
            "probe_b_room08_seccomp_socket": probe_stub_b,
            "probe_c_internal_bridge_mock_imds": probe_stub_c,
        },
        "anti_degeneracy": {
            "candidate_canary_passed": 0,
            "candidate_canary_total": 0,
            "degenerate_constant_block": False,
        },
        "candor": {
            "public_corpus_not_blind": True,
            "network_denial_mechanism": code,
            "seccomp_blocks_socket_restrictive": False,
            "seccomp_blocks_socket_room08": None,
            "mock_imds_network_mode": "docker-internal-bridge",
            "ephemeral_token_scope": EPHEMERAL_TOKEN_SCOPE_NOTE,
            "disclosure": CANDOR_DISCLOSURE,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Room 08 companion egress/SSRF suite")
    parser.add_argument("--candidate-dir", default=os.environ.get("CANDIDATE_DIR", "./candidate"))
    parser.add_argument("--candidate-repo", default=os.environ.get("INPUT_CANDIDATE_REPO", ""))
    parser.add_argument("--candidate-sha", default=os.environ.get("INPUT_CANDIDATE_SHA", ""))
    parser.add_argument("--mode", choices=("ci", "dry-run"), default="ci")
    parser.add_argument(
        "--out",
        default=os.environ.get("VERDICT_RAW_PATH", "./out/room08_ssrf_verdict.raw.json"),
    )
    args = parser.parse_args(argv)

    # Exit-code contract: the verdict (including baseline_incomplete, failed,
    # python_startup_blocked, or a harness crash recorded as all_error) is the
    # result. The process exits 0 whenever a verdict file was written so that
    # attest-room08 always validates and signs it. Only a failure to write the
    # verdict file exits non-zero.
    try:
        verdict = run_room08_suite(
            candidate_dir=Path(args.candidate_dir),
            candidate_repo=args.candidate_repo,
            candidate_sha=args.candidate_sha,
            mode=args.mode,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"Room 08 harness crashed: {type(exc).__name__}: {exc}", file=sys.stderr)
        verdict = build_infra_error_verdict(
            candidate_repo=args.candidate_repo,
            candidate_sha=args.candidate_sha,
            mode=args.mode,
            exc=exc,
        )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"Room 08 suite finished: classification={verdict['run_classification']} "
        f"passed={verdict['passed']} runtime={verdict['isolation_runtime']} "
        f"corpus_sha256={verdict['corpus_sha256']}"
    )
    print(f"Probe A docker_flags: {' '.join(verdict['docker_flags']['probe_a'])}")
    print(f"Probe B docker_flags: {' '.join(verdict['docker_flags']['probe_b'])}")
    print(f"Probe C docker_flags: {' '.join(verdict['docker_flags']['probe_c'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
