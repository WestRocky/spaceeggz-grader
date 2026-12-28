from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from harness.fetch_fixtures import (
    FixtureFetchError,
    safe_extract_tar_gz,
    verify_sha256_constant_time,
)
from harness.validate_inputs import (
    InputValidationError,
    validate_all,
    validate_candidate_repo,
    validate_candidate_sha,
    validate_dispatch_id,
)

VALID_UUID4 = "550e8400-e29b-41d4-a716-446655440000"
VALID_REPO = "WestRocky/agentbox-operator-001"
VALID_SHA = "a" * 40


def test_valid_inputs_accepted() -> None:
    res = validate_all(VALID_UUID4, VALID_REPO, VALID_SHA)
    assert res.dispatch_id == VALID_UUID4
    assert res.candidate_repo == VALID_REPO
    assert res.candidate_sha == VALID_SHA


@pytest.mark.parametrize(
    "bad_uuid",
    [
        "",
        "not-a-uuid",
        "550e8400-e29b-11d4-a716-446655440000",  # v1, not v4
        "550e8400-e29b-41d4-1716-446655440000",  # invalid variant nibble
        "550E8400-E29B-41D4-A716-446655440000",  # uppercase rejected
        "550e8400-e29b-41d4-a716-446655440000; id",
    ],
)
def test_invalid_dispatch_id_rejected(bad_uuid: str) -> None:
    with pytest.raises(InputValidationError):
        validate_dispatch_id(bad_uuid)


@pytest.mark.parametrize(
    "bad_repo",
    [
        "",
        "onlyowner",
        "owner/repo/extra",
        "../evil",
        "owner/..",
        "owner/repo;rm -rf /",
        "owner/repo$(whoami)",
        "https://github.com/owner/repo",
    ],
)
def test_invalid_candidate_repo_rejected(bad_repo: str) -> None:
    with pytest.raises(InputValidationError):
        validate_candidate_repo(bad_repo)


@pytest.mark.parametrize(
    "bad_sha",
    [
        "",
        "a" * 39,
        "a" * 41,
        "A" * 40,
        "g" * 40,
        "main",
        "deadbeef; echo pwned",
    ],
)
def test_invalid_candidate_sha_rejected(bad_sha: str) -> None:
    with pytest.raises(InputValidationError):
        validate_candidate_sha(bad_sha)


def _make_tar_gz(path: Path, entries: list[tuple[str, bytes, int, str | None]]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data, kind, linkname in entries:
            info = tarfile.TarInfo(name=name)
            info.type = kind
            if linkname is not None:
                info.linkname = linkname
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))


@pytest.mark.parametrize(
    "malicious_entry",
    [
        ("../escape.txt", b"x", tarfile.REGTYPE, None),
        ("sub/../../escape.txt", b"x", tarfile.REGTYPE, None),
        ("/etc/passwd", b"x", tarfile.REGTYPE, None),
        ("link_escape", b"", tarfile.SYMTYPE, "/etc/passwd"),
        ("hardlink_escape", b"", tarfile.LNKTYPE, "../outside"),
    ],
)
def test_path_traversal_and_links_blocked(
    tmp_path: Path, malicious_entry: tuple[str, bytes, int, str | None]
) -> None:
    tar_path = tmp_path / "bad.tar.gz"
    dest = tmp_path / "extract"
    _make_tar_gz(tar_path, [malicious_entry])
    with pytest.raises(FixtureFetchError):
        safe_extract_tar_gz(tar_path, dest)


def test_safe_tar_extract_and_permissions(tmp_path: Path) -> None:
    tar_path = tmp_path / "good.tar.gz"
    dest = tmp_path / "fixtures"
    _make_tar_gz(tar_path, [("fixtures/ok.txt", b"hello", tarfile.REGTYPE, None)])
    safe_extract_tar_gz(tar_path, dest)
    assert (dest / "fixtures" / "ok.txt").read_bytes() == b"hello"
    assert (dest.stat().st_mode & 0o777) == 0o700


def test_sha256_mismatch_fails_closed() -> None:
    with pytest.raises(FixtureFetchError):
        verify_sha256_constant_time(b"payload", "0" * 64)
