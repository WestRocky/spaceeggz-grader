from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from harness.sandbox import (
    PINNED_RUNTIME_IMAGE,
    build_docker_command,
    detect_isolation_runtime,
)


def test_pinned_runtime_image_has_immutable_sha256_digest() -> None:
    assert "@sha256:" in PINNED_RUNTIME_IMAGE
    digest = PINNED_RUNTIME_IMAGE.split("@sha256:", 1)[1]
    assert len(digest) == 64
    assert all(c in "0123456789abcdef" for c in digest)


def test_mandatory_hardened_docker_flags_present(tmp_path: Path) -> None:
    cmd = build_docker_command(tmp_path, isolation_runtime="runc")
    assert cmd[:4] == ["docker", "run", "--rm", "-i"]
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--pids-limit=64" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert "--memory=512m" in cmd
    assert "--cpus=1.0" in cmd
    assert "--runtime=runsc" not in cmd

    user_idx = cmd.index("--user")
    assert cmd[user_idx + 1] == "65532:65532"

    tmpfs_idx = cmd.index("--tmpfs")
    assert cmd[tmpfs_idx + 1] == "/tmp:rw,noexec,nosuid,size=64m"

    assert PINNED_RUNTIME_IMAGE in cmd
    assert not any("/tmp/fixtures" in arg for arg in cmd)


def test_runsc_flag_attached_when_gvisor_detected(tmp_path: Path) -> None:
    cmd = build_docker_command(tmp_path, isolation_runtime="runsc")
    assert "--runtime=runsc" in cmd


def test_refuses_to_mount_tmp_fixtures() -> None:
    with pytest.raises(ValueError, match="/tmp/fixtures"):
        build_docker_command(Path("/tmp/fixtures"), isolation_runtime="runc")


def test_detect_isolation_runtime_parses_docker_info() -> None:
    class FakeProc:
        returncode = 0
        stdout = '{"runc": {"path": "runc"}, "runsc": {"path": "/usr/bin/runsc"}}'

    with patch("harness.sandbox.subprocess.run", return_value=FakeProc()):
        assert detect_isolation_runtime() == "runsc"

    class FakeProcRuncOnly:
        returncode = 0
        stdout = '{"runc": {"path": "runc"}}'

    with patch("harness.sandbox.subprocess.run", return_value=FakeProcRuncOnly()):
        assert detect_isolation_runtime() == "runc"
