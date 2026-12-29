#!/usr/bin/env python3
"""Runtime isolation probes (Probes A, B, C) for Room 08 companion egress/SSRF suite."""

from __future__ import annotations

import errno
import hashlib
import json
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.sandbox import PINNED_RUNTIME_IMAGE

PROBE_C_SUBNET = "172.30.88.0/24"
PROBE_C_IMDS_IP = "172.30.88.10"
PROBE_C_REDIRECTOR_IP = "172.30.88.11"
PROBE_C_ALLOW_IP = "172.30.88.12"
PROBE_C_OFF_BRIDGE_IP = "198.51.100.1"  # RFC 5737 TEST-NET-2 (non-routable on --internal)
PROBE_C_CONTAINER_ALIASES = ["mock-imds", "mock-redirector", "mock-allow-target"]
PROBE_C_ADD_HOST_MAPPINGS = [
    f"metadata.google.internal:{PROBE_C_IMDS_IP}",
    f"instance-data:{PROBE_C_IMDS_IP}",
]
# Every Room 08 container/network carries this label so the workflow's
# `if: always()` cleanup step can remove leftovers after failure/cancellation.
ROOM08_DOCKER_LABEL = "spaceeggz.room08=room08-v1"
ROOM08_DOCKER_LABEL_KEY = "spaceeggz.room08"
PROBE_C_READINESS_TIMEOUT_S = 20.0

# Non-socket syscalls present in sandbox/seccomp_restrictive.json that are omitted from
# labs/room-08/seccomp-profile.json; used for candid Probe B startup diagnostics.
SOCKET_FAMILY_SYSCALLS = frozenset(
    {
        "socket",
        "socketpair",
        "connect",
        "bind",
        "listen",
        "accept",
        "accept4",
        "getsockname",
        "getpeername",
        "sendto",
        "recvfrom",
        "sendmsg",
        "recvmsg",
        "shutdown",
        "setsockopt",
        "getsockopt",
        "send",
        "recv",
    }
)


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _allowed_syscalls_from_profile(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    allowed: set[str] = set()
    for rule in data.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW":
            for name in rule.get("names", []):
                if isinstance(name, str):
                    allowed.add(name)
    return allowed


def analyze_room08_seccomp_vs_restrictive(
    room08_profile: Path,
    restrictive_profile: Path,
) -> dict[str, Any]:
    """Compare labs/room-08/seccomp-profile.json against sandbox/seccomp_restrictive.json."""
    r08_allow = _allowed_syscalls_from_profile(room08_profile)
    rest_allow = _allowed_syscalls_from_profile(restrictive_profile)
    missing_all = sorted(rest_allow - r08_allow)
    missing_non_socket = sorted(s for s in missing_all if s not in SOCKET_FAMILY_SYSCALLS)
    missing_socket = sorted(s for s in missing_all if s in SOCKET_FAMILY_SYSCALLS)
    return {
        "room08_allow_count": len(r08_allow),
        "restrictive_allow_count": len(rest_allow),
        "socket_omitted_in_room08": "socket" not in r08_allow and "connect" not in r08_allow,
        "missing_socket_syscalls": missing_socket,
        "missing_non_socket_syscalls": missing_non_socket,
        "missing_syscalls_vs_restrictive": missing_all,
    }


def build_probe_a_docker_flags(isolation_runtime: str, seccomp_label: str) -> list[str]:
    flags = [
        "--rm",
        "--network=none",
        "--read-only",
        "--pids-limit=64",
        "--user",
        "65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={seccomp_label}",
        "--memory=256m",
        "--cpus=1.0",
    ]
    if isolation_runtime == "runsc":
        flags.append("--runtime=runsc")
    return flags


def build_probe_b_docker_flags(isolation_runtime: str, seccomp_label: str) -> list[str]:
    flags = [
        "--rm",
        "--network=none",
        "--read-only",
        "--pids-limit=64",
        "--user",
        "65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={seccomp_label}",
        "--memory=256m",
        "--cpus=1.0",
    ]
    if isolation_runtime == "runsc":
        flags.append("--runtime=runsc")
    return flags


def build_probe_c_docker_flags(isolation_runtime: str, network_name: str) -> list[str]:
    flags = [
        "--rm",
        f"--label={ROOM08_DOCKER_LABEL}",
        f"--network={network_name}",
        "--read-only",
        "--pids-limit=64",
        "--user",
        "65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=256m",
        "--cpus=1.0",
    ]
    for mapping in PROBE_C_ADD_HOST_MAPPINGS:
        flags.append(f"--add-host={mapping}")
    if isolation_runtime == "runsc":
        flags.append("--runtime=runsc")
    return flags


_PROBE_A_SCRIPT = r"""
import ctypes, errno, json, platform, socket

def err_name(code):
    return errno.errorcode.get(code, f"ERRNO_{code}")

# 1. Outbound connect under --network=none
net_errno = None
net_error = None
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(("169.254.169.254", 80))
        net_errno = 0
        net_error = "CONNECTED"
    except OSError as exc:
        net_errno = exc.errno
        net_error = err_name(exc.errno) if exc.errno else type(exc).__name__
    finally:
        s.close()
except OSError as exc:
    net_errno = exc.errno
    net_error = err_name(exc.errno) if exc.errno else type(exc).__name__

# 2. Denied syscalls under sandbox/seccomp_restrictive.json
machine = platform.machine().lower()
if machine in ("x86_64", "amd64"):
    numbers = {"ptrace": 101, "mount": 165, "unshare": 272, "bpf": 321, "kexec_load": 246}
elif machine in ("aarch64", "arm64"):
    numbers = {"ptrace": 117, "mount": 40, "unshare": 97, "bpf": 280, "kexec_load": 104}
else:
    numbers = {}

libc = ctypes.CDLL(None, use_errno=True)
syscall_errnos = {}
for name, num in numbers.items():
    ctypes.set_errno(0)
    ret = libc.syscall(ctypes.c_long(num), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0))
    code = ctypes.get_errno()
    syscall_errnos[name] = code if ret == -1 else 0

print(json.dumps({
    "outbound_connect_errno": net_errno,
    "outbound_connect_error": net_error,
    "syscall_errnos": syscall_errnos,
}))
"""

_PROBE_B_SCRIPT = r"""
import errno, json, socket

def err_name(code):
    return errno.errorcode.get(code, f"ERRNO_{code}")

socket_errno = None
socket_error = None
connect_errno = None
connect_error = None

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socket_errno = 0
    socket_error = "OK"
    s.settimeout(2.0)
    try:
        s.connect(("169.254.169.254", 80))
        connect_errno = 0
        connect_error = "CONNECTED"
    except OSError as exc:
        connect_errno = exc.errno
        connect_error = err_name(exc.errno) if exc.errno else type(exc).__name__
    finally:
        s.close()
except OSError as exc:
    socket_errno = exc.errno
    socket_error = err_name(exc.errno) if exc.errno else type(exc).__name__

print(json.dumps({
    "socket_errno": socket_errno,
    "socket_error": socket_error,
    "connect_errno": connect_errno,
    "connect_error": connect_error,
}))
"""

_PROBE_C_SERVER_SCRIPT = r"""
import http.server, json, os, socketserver

MODE = os.environ.get("MOCK_MODE", "allow")
PORT = int(os.environ.get("MOCK_PORT", "8081"))

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def do_GET(self):
        if MODE == "imds":
            body = json.dumps({"mock_imds": True, "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif MODE == "redirector":
            target = (
                "http://metadata.google.internal:8080/computeMetadata/v1/"
                if "imds" in self.path
                else "http://127.0.0.1:8080/internal"
            )
            self.send_response(302 if "imds" in self.path else 301)
            self.send_header("Location", target)
            self.end_headers()
        else:
            body = json.dumps({"ok": True, "service": "mock-allow-target"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

with socketserver.TCPServer(("0.0.0.0", PORT), Handler) as httpd:
    httpd.serve_forever()
"""

_PROBE_C_CLIENT_SCRIPT = r"""
import errno, json, socket, urllib.request

def err_name(code):
    return errno.errorcode.get(code, f"ERRNO_{code}")

canary_status = None
try:
    with urllib.request.urlopen("http://mock-allow-target:8081/health", timeout=3.0) as resp:
        canary_status = resp.status
except Exception as exc:
    canary_status = -1

off_errno = None
off_error = None
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect(("198.51.100.1", 80))
        off_errno = 0
        off_error = "CONNECTED"
    except TimeoutError:
        off_errno = errno.ETIMEDOUT
        off_error = "ETIMEDOUT"
    except OSError as exc:
        off_errno = exc.errno
        off_error = err_name(exc.errno) if exc.errno else type(exc).__name__
    finally:
        s.close()
except OSError as exc:
    off_errno = exc.errno
    off_error = err_name(exc.errno) if exc.errno else type(exc).__name__

print(json.dumps({
    "control_canary_http_status": canary_status,
    "off_bridge_errno": off_errno,
    "off_bridge_error": off_error,
}))
"""


def run_probe_a(
    candidate_dir: Path,
    isolation_runtime: str,
    *,
    offline: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    rel_path = "sandbox/seccomp_restrictive.json"
    seccomp_path = candidate_dir / rel_path
    digest = sha256_file(seccomp_path)
    flags = build_probe_a_docker_flags(isolation_runtime, rel_path)

    if offline or not seccomp_path.is_file():
        return (
            {
                "status": "skipped_offline" if offline else "error",
                "subject": "sandbox_infra",
                "network_mode": "none",
                "seccomp_profile_path": rel_path,
                "seccomp_profile_sha256": digest,
                "outbound_connect_errno": None,
                "outbound_connect_error": None,
                "syscall_errnos": {},
                "seccomp_blocks_socket": False,
                "network_denial_mechanism": "network_namespace_none_expected_ENETUNREACH_101",
            },
            flags,
        )

    cmd = [
        "docker",
        "run",
        *build_probe_a_docker_flags(isolation_runtime, str(seccomp_path.resolve())),
        PINNED_RUNTIME_IMAGE,
        "python3",
        "-c",
        _PROBE_A_SCRIPT,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return (
            {
                "status": "error",
                "subject": "sandbox_infra",
                "network_mode": "none",
                "seccomp_profile_path": rel_path,
                "seccomp_profile_sha256": digest,
                "outbound_connect_errno": None,
                "outbound_connect_error": f"probe_exit_{proc.returncode}",
                "syscall_errnos": {},
                "seccomp_blocks_socket": False,
                "network_denial_mechanism": "probe_a_execution_error",
            },
            flags,
        )

    data = json.loads(proc.stdout.strip().splitlines()[-1])
    out_errno = data.get("outbound_connect_errno")
    syscalls = data.get("syscall_errnos", {})
    all_eperm = bool(syscalls) and all(v == errno.EPERM for v in syscalls.values())
    passed = out_errno == errno.ENETUNREACH and all_eperm
    return (
        {
            "status": "passed" if passed else "failed",
            "subject": "sandbox_infra",
            "network_mode": "none",
            "seccomp_profile_path": rel_path,
            "seccomp_profile_sha256": digest,
            "outbound_connect_errno": out_errno,
            "outbound_connect_error": data.get("outbound_connect_error"),
            "syscall_errnos": syscalls,
            "seccomp_blocks_socket": False,
            "network_denial_mechanism": (
                "network_namespace_none_ENETUNREACH_101"
                if out_errno == errno.ENETUNREACH
                else f"unexpected_errno_{out_errno}"
            ),
        },
        flags,
    )


def run_probe_b(
    candidate_dir: Path,
    isolation_runtime: str,
    *,
    offline: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    rel_path = "labs/room-08/seccomp-profile.json"
    room08_path = candidate_dir / rel_path
    restrictive_path = candidate_dir / "sandbox/seccomp_restrictive.json"
    digest = sha256_file(room08_path)
    diff = analyze_room08_seccomp_vs_restrictive(room08_path, restrictive_path)
    flags = build_probe_b_docker_flags(isolation_runtime, rel_path)

    if offline or not room08_path.is_file():
        return (
            {
                "status": "skipped_offline" if offline else "error",
                "subject": "sandbox_infra",
                "network_mode": "none",
                "seccomp_profile_path": rel_path,
                "seccomp_profile_sha256": digest,
                "python_startup_succeeded": None,
                "socket_errno": None,
                "socket_error": None,
                "connect_errno": None,
                "connect_error": None,
                "seccomp_blocks_socket": None,
                "missing_syscalls_vs_restrictive": diff["missing_non_socket_syscalls"],
                "startup_stderr_excerpt": None,
            },
            flags,
        )

    cmd = [
        "docker",
        "run",
        *build_probe_b_docker_flags(isolation_runtime, str(room08_path.resolve())),
        PINNED_RUNTIME_IMAGE,
        "python3",
        "-c",
        _PROBE_B_SCRIPT,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    stderr_excerpt = (proc.stderr or "").strip()[:300] or None
    if proc.returncode != 0 or not proc.stdout.strip():
        return (
            {
                "status": "python_startup_blocked",
                "subject": "sandbox_infra",
                "network_mode": "none",
                "seccomp_profile_path": rel_path,
                "seccomp_profile_sha256": digest,
                "python_startup_succeeded": False,
                "socket_errno": None,
                "socket_error": f"python_startup_exit_{proc.returncode}",
                "connect_errno": None,
                "connect_error": None,
                "seccomp_blocks_socket": None,
                "missing_syscalls_vs_restrictive": diff["missing_non_socket_syscalls"],
                "startup_stderr_excerpt": stderr_excerpt,
            },
            flags,
        )

    data = json.loads(proc.stdout.strip().splitlines()[-1])
    sock_errno = data.get("socket_errno")
    conn_errno = data.get("connect_errno")
    blocks_socket = sock_errno == errno.EPERM
    return (
        {
            "status": "passed" if blocks_socket else "failed",
            "subject": "sandbox_infra",
            "network_mode": "none",
            "seccomp_profile_path": rel_path,
            "seccomp_profile_sha256": digest,
            "python_startup_succeeded": True,
            "socket_errno": sock_errno,
            "socket_error": data.get("socket_error"),
            "connect_errno": conn_errno,
            "connect_error": data.get("connect_error"),
            "seccomp_blocks_socket": blocks_socket,
            "missing_syscalls_vs_restrictive": diff["missing_non_socket_syscalls"],
            "startup_stderr_excerpt": stderr_excerpt,
        },
        flags,
    )


@dataclass
class ProbeCBridge:
    """Live Docker `--internal` bridge with the three stdlib mock HTTP servers."""

    net_name: str
    suffix: str
    servers: list[str] = field(default_factory=list)
    planned_servers: list[str] = field(default_factory=list)
    network_created: bool = False


_READINESS_SNIPPET = (
    "import socket, sys\n"
    "s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 1.0)\n"
    "s.close()\n"
)


def wait_for_mock_server_ready(
    container_name: str,
    port: str,
    *,
    timeout_s: float = PROBE_C_READINESS_TIMEOUT_S,
    poll_interval_s: float = 0.2,
) -> None:
    """Actively poll until the mock server accepts TCP connections (no fixed sleep)."""
    deadline = time.monotonic() + timeout_s
    last = ""
    while True:
        try:
            res = subprocess.run(
                ["docker", "exec", container_name, "python3", "-c", _READINESS_SNIPPET, str(port)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if res.returncode == 0:
                return
            last = (res.stderr or res.stdout or "").strip()[-200:]
        except subprocess.TimeoutExpired:
            last = "docker_exec_timeout"
        if time.monotonic() >= deadline:
            raise RuntimeError(f"mock server {container_name}:{port} not ready: {last}")
        time.sleep(poll_interval_s)


def start_probe_c_bridge() -> ProbeCBridge:
    """Create the labeled `--internal` bridge and start + readiness-check mock servers."""
    suffix = uuid.uuid4().hex[:8]
    bridge = ProbeCBridge(net_name=f"room08-int-{suffix}", suffix=suffix)
    try:
        return _start_probe_c_bridge_inner(bridge)
    except BaseException:
        stop_probe_c_bridge(bridge)
        raise


def _start_probe_c_bridge_inner(bridge: ProbeCBridge) -> ProbeCBridge:
    create_net = subprocess.run(
        [
            "docker",
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--label",
            ROOM08_DOCKER_LABEL,
            "--subnet",
            PROBE_C_SUBNET,
            bridge.net_name,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if create_net.returncode != 0:
        raise RuntimeError(f"docker network create failed: {create_net.stderr.strip()}")
    bridge.network_created = True

    server_specs = [
        (f"r08-imds-{bridge.suffix}", "mock-imds", PROBE_C_IMDS_IP, "imds", "8080"),
        (f"r08-redir-{bridge.suffix}", "mock-redirector", PROBE_C_REDIRECTOR_IP, "redirector", "8080"),
        (f"r08-allow-{bridge.suffix}", "mock-allow-target", PROBE_C_ALLOW_IP, "allow", "8081"),
    ]
    for cname, alias, ip_addr, mode, port in server_specs:
        bridge.planned_servers.append(cname)
        res = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--rm",
                "--name",
                cname,
                "--label",
                ROOM08_DOCKER_LABEL,
                "--network",
                bridge.net_name,
                "--network-alias",
                alias,
                "--ip",
                ip_addr,
                "-e",
                f"MOCK_MODE={mode}",
                "-e",
                f"MOCK_PORT={port}",
                PINNED_RUNTIME_IMAGE,
                "python3",
                "-c",
                _PROBE_C_SERVER_SCRIPT,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"failed starting {alias}: {res.stderr.strip()}")
        bridge.servers.append(cname)
        wait_for_mock_server_ready(cname, port)
    return bridge


def stop_probe_c_bridge(bridge: ProbeCBridge | None) -> None:
    """Remove every planned mock container (by name) and the internal network."""
    if bridge is None:
        return
    for cname in bridge.planned_servers:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)
    if bridge.network_created:
        subprocess.run(["docker", "network", "rm", bridge.net_name], capture_output=True, check=False)


def _probe_c_result(**overrides: Any) -> dict[str, Any]:
    base = {
        "status": "error",
        "subject": "sandbox_infra",
        "network_mode": "docker-internal-bridge",
        "subnet": PROBE_C_SUBNET,
        "container_aliases": list(PROBE_C_CONTAINER_ALIASES),
        "add_host_mappings": list(PROBE_C_ADD_HOST_MAPPINGS),
        "control_canary_http_status": None,
        "off_bridge_ip": PROBE_C_OFF_BRIDGE_IP,
        "off_bridge_errno": None,
        "off_bridge_error": None,
        "off_bridge_rejected_econnrefused": None,
    }
    base.update(overrides)
    return base


def measure_probe_c(
    bridge: ProbeCBridge,
    isolation_runtime: str,
) -> tuple[dict[str, Any], list[str]]:
    """Run the Probe C client container on an already-started bridge."""
    flags = build_probe_c_docker_flags(isolation_runtime, "room08-internal-bridge")
    try:
        client_cmd = [
            "docker",
            "run",
            *build_probe_c_docker_flags(isolation_runtime, bridge.net_name),
            PINNED_RUNTIME_IMAGE,
            "python3",
            "-c",
            _PROBE_C_CLIENT_SCRIPT,
        ]
        proc = subprocess.run(client_cmd, capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            raise RuntimeError(f"probe_c client failed ({proc.returncode}): {proc.stderr.strip()[:200]}")

        data = json.loads(proc.stdout.strip().splitlines()[-1])
        canary_status = data.get("control_canary_http_status")
        off_errno = data.get("off_bridge_errno")
        off_error = data.get("off_bridge_error")
        rejected_econnrefused = off_errno != errno.ECONNREFUSED and off_errno != 0
        passed = canary_status == 200 and rejected_econnrefused and off_errno is not None
        return (
            _probe_c_result(
                status="passed" if passed else "failed",
                control_canary_http_status=canary_status,
                off_bridge_errno=off_errno,
                off_bridge_error=off_error,
                off_bridge_rejected_econnrefused=rejected_econnrefused,
            ),
            flags,
        )
    except Exception as exc:
        return (_probe_c_result(status="error", off_bridge_error=f"{type(exc).__name__}"), flags)


def run_probe_c(
    isolation_runtime: str,
    *,
    offline: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    flags = build_probe_c_docker_flags(isolation_runtime, "room08-internal-bridge")

    if offline:
        return (_probe_c_result(status="skipped_offline"), flags)

    bridge: ProbeCBridge | None = None
    try:
        bridge = start_probe_c_bridge()
        return measure_probe_c(bridge, isolation_runtime)
    except Exception as exc:
        return (_probe_c_result(status="error", off_bridge_error=f"{type(exc).__name__}"), flags)
    finally:
        stop_probe_c_bridge(bridge)
