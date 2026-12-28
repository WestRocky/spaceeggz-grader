#!/usr/bin/env python3
"""HMAC-SHA256 authenticated callback poster to https://spaceeggz.com/api/attestation/external."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_CALLBACK_URL = "https://spaceeggz.com/api/attestation/external"


def compute_verdict_sha256(verdict_bytes: bytes) -> str:
    return hashlib.sha256(verdict_bytes).hexdigest()


def sign_callback(dispatch_id: str, run_id: str, verdict_sha256: str, hmac_key: str) -> str:
    """Compute X-SpaceEggz-Signature header value: sha256=<hex>."""
    if not hmac_key:
        raise ValueError("SPACEEGGZ_CALLBACK_HMAC_KEY must be set")
    message = f"{dispatch_id}.{run_id}.{verdict_sha256}".encode("utf-8")
    mac = hmac.new(hmac_key.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


def build_callback_payload(
    final_verdict_path: Path,
    sigstore_bundle_path: Path,
) -> tuple[dict[str, Any], str]:
    verdict_bytes = final_verdict_path.read_bytes()
    verdict_sha256 = compute_verdict_sha256(verdict_bytes)
    verdict_obj = json.loads(verdict_bytes.decode("utf-8"))
    bundle_obj = json.loads(sigstore_bundle_path.read_text(encoding="utf-8"))

    payload = {
        "dispatch_id": verdict_obj["dispatch_id"],
        "github_run_id": str(verdict_obj["github_run_id"]),
        "verdict_sha256": verdict_sha256,
        "verdict_json": verdict_bytes.decode("utf-8"),
        "sigstore_bundle": json.dumps(bundle_obj, separators=(",", ":")),
    }
    return payload, verdict_sha256


def post_attestation_callback(
    *,
    final_verdict_path: Path,
    sigstore_bundle_path: Path,
    hmac_key: str,
    callback_url: str = DEFAULT_CALLBACK_URL,
) -> tuple[int, str]:
    if not callback_url.startswith("https://"):
        raise ValueError("Callback URL must use https://")

    payload, verdict_sha256 = build_callback_payload(final_verdict_path, sigstore_bundle_path)
    signature = sign_callback(
        dispatch_id=payload["dispatch_id"],
        run_id=payload["github_run_id"],
        verdict_sha256=verdict_sha256,
        hmac_key=hmac_key,
    )

    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        callback_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-SpaceEggz-Signature": signature,
            "User-Agent": "spaceeggz-grader/2.0.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Callback rejected with HTTP {exc.code}: {err_body[:300]}") from None


def main() -> int:
    final_path = Path(os.environ.get("VERDICT_FINAL_PATH", "./out/blind_grade_verdict.final.json"))
    bundle_path = Path(
        os.environ.get("SIGSTORE_BUNDLE_PATH", "./out/blind_grade_verdict.sigstore.json")
    )
    hmac_key = os.environ.get("SPACEEGGZ_CALLBACK_HMAC_KEY", "")
    callback_url = os.environ.get("SPACEEGGZ_CALLBACK_URL", DEFAULT_CALLBACK_URL)
    try:
        status, _ = post_attestation_callback(
            final_verdict_path=final_path,
            sigstore_bundle_path=bundle_path,
            hmac_key=hmac_key,
            callback_url=callback_url,
        )
    except Exception as exc:
        print(f"ERROR: callback failed: {exc}", file=sys.stderr)
        return 1
    print(f"Attestation callback succeeded: HTTP {status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
