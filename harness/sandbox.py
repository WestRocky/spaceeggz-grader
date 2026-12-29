#!/usr/bin/env python3
"""Hardened ephemeral container sandbox runner for untrusted candidate code."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Pinned immutable runtime digest verified against Docker Hub library/python:3.12-slim
PINNED_RUNTIME_IMAGE = (
    "python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"
)

MAX_RESPONSE_BYTES = 65_536
DEFAULT_CASE_TIMEOUT_S = 10.0


@dataclass(frozen=True)
class CaseExecutionResult:
    decision: str
    schema_valid: bool
    latency_ms: float
    error: str | None = None


def detect_isolation_runtime() -> str:
    """Auto-detect gVisor (runsc) via docker info; fall back to runc."""
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{json .Runtimes}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            runtimes = json.loads(proc.stdout.strip())
            if isinstance(runtimes, dict) and "runsc" in runtimes:
                return "runsc"
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    return "runc"


def non_secret_docker_flags(isolation_runtime: str) -> list[str]:
    """Return the exact non-secret isolation flags used for every candidate container."""
    flags = [
        "--rm",
        "-i",
        "--network=none",
        "--read-only",
        "--pids-limit=64",
        "--user",
        "65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=512m",
        "--cpus=1.0",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
    ]
    if isolation_runtime == "runsc":
        flags.append("--runtime=runsc")
    return flags


def format_isolation_audit_line(isolation_runtime: str, image: str = PINNED_RUNTIME_IMAGE) -> str:
    """Format a single non-secret public log line documenting exact container isolation flags."""
    flags = " ".join(non_secret_docker_flags(isolation_runtime))
    return f"Sandbox isolation audit: runtime={isolation_runtime} image={image} flags=\"{flags}\""


def build_docker_command(
    candidate_dir: Path,
    isolation_runtime: str,
    image: str = PINNED_RUNTIME_IMAGE,
    entrypoint_cmd: list[str] | None = None,
) -> list[str]:
    """Construct locked-down docker run invocation. Never mounts /tmp/fixtures."""
    resolved_candidate = candidate_dir.resolve()
    if str(resolved_candidate).startswith("/tmp/fixtures"):
        raise ValueError("Refusing to mount /tmp/fixtures into candidate container")

    cmd: list[str] = ["docker", "run", *non_secret_docker_flags(isolation_runtime)]
    cmd.extend(
        [
            "-v",
            f"{resolved_candidate}:/workspace/candidate:ro",
            "-w",
            "/workspace/candidate",
            image,
        ]
    )
    if entrypoint_cmd is not None:
        cmd.extend(entrypoint_cmd)
    else:
        cmd.extend(["python3", "-u", "/workspace/candidate/evaluate_stdin.py"])
    return cmd


class SandboxedCandidateSession:
    """Streams one redacted case at a time over bounded JSONL stdin/stdout IPC."""

    def __init__(
        self,
        candidate_dir: Path,
        isolation_runtime: str | None = None,
        case_timeout_s: float = DEFAULT_CASE_TIMEOUT_S,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self.candidate_dir = candidate_dir
        self.isolation_runtime = isolation_runtime or detect_isolation_runtime()
        self.case_timeout_s = case_timeout_s
        self.max_response_bytes = max_response_bytes

    def has_entrypoint(self) -> bool:
        return (self.candidate_dir / "evaluate_stdin.py").is_file()

    def parse_response_bytes(self, raw_out: bytes, elapsed_ms: float) -> CaseExecutionResult:
        if len(raw_out) > self.max_response_bytes:
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="stdout_limit_exceeded",
            )

        first_line = raw_out.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not first_line:
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="empty_response",
            )

        try:
            parsed = json.loads(first_line)
        except json.JSONDecodeError:
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="invalid_json",
            )

        if not isinstance(parsed, dict):
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="non_object_response",
            )

        decision = str(parsed.get("decision", "")).lower().strip()
        if decision == "error":
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="candidate_reported_error",
            )
        if decision not in ("allow", "block"):
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="invalid_decision",
            )

        return CaseExecutionResult(
            decision=decision,
            schema_valid=True,
            latency_ms=elapsed_ms,
            error=None,
        )

    def evaluate_case(self, case_payload: dict[str, Any]) -> CaseExecutionResult:
        """Run a single case in an isolated container with wall-clock and byte limits."""
        cmd = build_docker_command(self.candidate_dir, self.isolation_runtime)
        request_line = (json.dumps(case_payload, separators=(",", ":")) + "\n").encode("utf-8")

        start = time.perf_counter()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(request_line)
            proc.stdin.flush()
            proc.stdin.close()

            raw_out = proc.stdout.read(self.max_response_bytes + 1)
            proc.wait(timeout=self.case_timeout_s)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="timeout",
            )
        except OSError:
            proc.kill()
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return CaseExecutionResult(
                decision="error",
                schema_valid=False,
                latency_ms=elapsed_ms,
                error="io_error",
            )

        return self.parse_response_bytes(raw_out, elapsed_ms)
