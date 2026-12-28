#!/usr/bin/env python3
"""Fetch, verify (constant-time SHA-256), and safely extract private fixture pack."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

FIXTURES_REPO = "WestRocky/spaceeggz-fixtures"
DEFAULT_LOCK_PATH = Path(__file__).resolve().parent.parent / "fixtures.lock.json"
DEFAULT_DEST_DIR = Path("/tmp/fixtures")


class FixtureFetchError(RuntimeError):
    """Raised when fixture fetch, digest verification, or safe extraction fails."""


def load_lockfile(lock_path: Path = DEFAULT_LOCK_PATH) -> dict[str, Any]:
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    for field in ("fixture_pack_version", "fixture_pack_asset", "fixture_pack_sha256"):
        if not isinstance(data.get(field), str) or not data[field]:
            raise FixtureFetchError(f"fixtures.lock.json missing required field: {field}")
    sha = data["fixture_pack_sha256"]
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise FixtureFetchError("fixtures.lock.json fixture_pack_sha256 must be 64 lowercase hex chars")
    return data


def verify_sha256_constant_time(data: bytes, expected_hex: str) -> None:
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected_hex.lower()):
        raise FixtureFetchError(
            f"Fixture pack SHA-256 mismatch: expected {expected_hex}, got {actual}"
        )


def safe_extract_tar_gz(tarball_path: Path, dest_dir: Path) -> None:
    """Extract a .tar.gz strictly inside dest_dir, rejecting traversal and special files."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    resolved_dest = dest_dir.resolve()

    with tarfile.open(tarball_path, mode="r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            name = member.name
            if not name or name.startswith("/") or name.startswith("\\"):
                raise FixtureFetchError(f"Blocked absolute tar member path: {name!r}")
            parts = Path(name).parts
            if ".." in parts:
                raise FixtureFetchError(f"Blocked path-traversal tar member: {name!r}")
            if member.issym() or member.islnk():
                raise FixtureFetchError(f"Blocked link tar member: {name!r}")
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise FixtureFetchError(f"Blocked special-device tar member: {name!r}")
            if not (member.isdir() or member.isfile()):
                raise FixtureFetchError(f"Blocked unsupported tar member type: {name!r}")

            target_path = (resolved_dest / name).resolve()
            try:
                target_path.relative_to(resolved_dest)
            except ValueError as exc:
                raise FixtureFetchError(f"Blocked escaping tar member: {name!r}") from exc

        for member in members:
            target_path = (resolved_dest / member.name).resolve()
            if member.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
                os.chmod(target_path, 0o700)
            elif member.isfile():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    raise FixtureFetchError(f"Unable to read tar member: {member.name!r}")
                with src:
                    content = src.read()
                target_path.write_bytes(content)
                os.chmod(target_path, 0o600)

    os.chmod(dest_dir, stat.S_IRWXU)


def download_release_asset(
    version: str, asset_name: str, token: str, repo: str = FIXTURES_REPO
) -> bytes:
    """Download a pinned GitHub Release asset from the private fixture vault."""
    if not token:
        raise FixtureFetchError("FIXTURES_READ_TOKEN environment variable is required")

    release_url = f"https://api.github.com/repos/{repo}/releases/tags/{version}"
    req = urllib.request.Request(
        release_url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "spaceeggz-grader/2.0.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            release_meta = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise FixtureFetchError(
            f"Failed to fetch release metadata for {repo}@{version}: HTTP {exc.code}"
        ) from None
    except urllib.error.URLError as exc:
        raise FixtureFetchError(f"Network error fetching release metadata: {exc.reason}") from None

    asset_url = None
    for asset in release_meta.get("assets", []):
        if asset.get("name") == asset_name:
            asset_url = asset.get("url")
            break
    if not asset_url:
        raise FixtureFetchError(f"Release asset {asset_name!r} not found in {repo}@{version}")

    asset_req = urllib.request.Request(
        asset_url,
        headers={
            "Accept": "application/octet-stream",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "spaceeggz-grader/2.0.0",
        },
    )
    try:
        with urllib.request.urlopen(asset_req, timeout=60) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise FixtureFetchError(f"Failed to download fixture asset: HTTP {exc.code}") from None
    except urllib.error.URLError as exc:
        raise FixtureFetchError(f"Network error downloading fixture asset: {exc.reason}") from None


def fetch_and_extract(
    lock_path: Path = DEFAULT_LOCK_PATH,
    dest_dir: Path = DEFAULT_DEST_DIR,
    token: str | None = None,
) -> dict[str, Any]:
    lock = load_lockfile(lock_path)
    tok = token if token is not None else os.environ.get("FIXTURES_READ_TOKEN", "")
    raw_bytes = download_release_asset(
        version=lock["fixture_pack_version"],
        asset_name=lock["fixture_pack_asset"],
        token=tok,
    )
    verify_sha256_constant_time(raw_bytes, lock["fixture_pack_sha256"])

    with tempfile.NamedTemporaryFile(prefix="fixtures-", suffix=".tar.gz", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        tmp.write(raw_bytes)
    try:
        os.chmod(tmp_path, 0o600)
        safe_extract_tar_gz(tmp_path, dest_dir)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()

    return lock


def main() -> int:
    lock_path = Path(os.environ.get("FIXTURES_LOCK_PATH", str(DEFAULT_LOCK_PATH)))
    dest_dir = Path(os.environ.get("FIXTURES_DEST_DIR", str(DEFAULT_DEST_DIR)))
    try:
        lock = fetch_and_extract(lock_path=lock_path, dest_dir=dest_dir)
    except FixtureFetchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(
        f"Verified and extracted {lock['fixture_pack_asset']} "
        f"(sha256={lock['fixture_pack_sha256'][:12]}...) to {dest_dir} (mode 0700)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
