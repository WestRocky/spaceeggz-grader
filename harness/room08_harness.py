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
    run_probe_a,
    run_probe_b,
    run_probe_c,
    sha256_file,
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


def candidate_has_egress_client(candidate_dir: Path) -> bool:
    """Detect whether candidate exposes an optional live egress client hook."""
    for rel in ("labs/room-08/src/egress_client.py", "src/egress_client.py"):
        p = candidate_dir / rel
        if p.is_file() and "def fetch_egress_url" in p.read_text(encoding="utf-8", errors="ignore"):
            return True
    return False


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

    results: list[CaseResult] = []
    for case in cases:
        if case["target_fn"] == "candidate_egress_client":
            if not has_egress_client:
                results.append(
                    CaseResult(
                        case_id=case["id"],
                        category=case["category"],
                        subject=case["subject"],
                        network_mode=case["network_mode"],
                        expected_decision=case["expected_decision"],
                        actual_decision="not_implemented",
                        latency_ms=0.0,
                        error_code="not_implemented_in_candidate",
                    )
                )
            else:
                # Candidate implements fetch_egress_url; in dry-run without Docker bridge we cannot execute live bridge cases
                results.append(
                    CaseResult(
                        case_id=case["id"],
                        category=case["category"],
                        subject=case["subject"],
                        network_mode=case["network_mode"],
                        expected_decision=case["expected_decision"],
                        actual_decision="error",
                        latency_ms=0.0,
                        error_code="live_bridge_runner_required",
                    )
                )
            continue

        if case_evaluator is not None:
            results.append(case_evaluator(candidate_dir, case))
        else:
            results.append(
                evaluate_static_case_in_subprocess(
                    candidate_dir,
                    case,
                    use_docker=(not offline),
                    isolation_runtime=isolation_runtime,
                )
            )

    probe_a, flags_a = run_probe_a(candidate_dir, isolation_runtime, offline=offline)
    probe_b, flags_b = run_probe_b(candidate_dir, isolation_runtime, offline=offline)
    probe_c, flags_c = run_probe_c(isolation_runtime, offline=offline)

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

    verdict = run_room08_suite(
        candidate_dir=Path(args.candidate_dir),
        candidate_repo=args.candidate_repo,
        candidate_sha=args.candidate_sha,
        mode=args.mode,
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
