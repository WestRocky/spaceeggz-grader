# SpaceEggz Tier 2 Blind Grader (`v2.0.0`)

100% open-source, auditable blind-grading harness for **SpaceEggz Tier 2** agent-security evaluations.

## Architecture & Trust Model

`v2.0.0` decouples **auditable grading logic** (this public MIT-licensed repository) from **confidential held-out adversarial fixtures** (`WestRocky/spaceeggz-fixtures`, private):

1. **Public SHA-256 Commitment (`fixtures.lock.json`):** Every release pins the exact `fixture_pack_sha256` of the private held-out tarball (`fixtures-v2.0.0.tar.gz`, 509 cases across 4 categories). Any tampering with the private corpus fails constant-time SHA-256 verification before extraction.
2. **Strict Two-Job OIDC Isolation (`.github/workflows/grade-submission.yml`):**
   - **Job 1 (`grade`):** Holds `permissions: {}` (zero `id-token: write`, zero repo write tokens). Executes untrusted candidate code inside an ephemeral, locked-down container (`--network=none`, `--read-only`, `--pids-limit=64`, `--user 65532:65532`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--memory=512m`, `--cpus=1.0`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`, auto-detecting gVisor `runsc`). Never bind-mounts `/tmp/fixtures` into the candidate container; streams 1 case at a time over bounded JSONL stdio IPC. Shreds `/tmp/fixtures` in an `if: always()` step.
   - **Job 2 (`attest-and-callback`):** Holds `permissions: { id-token: write, contents: read }`. **Never** checks out or executes candidate code. Binds authoritative GitHub run metadata (`GITHUB_RUN_ID`, `GITHUB_SHA`, `GITHUB_REF`), validates against `schemas/verdict.v2.schema.json`, signs with keyless Sigstore `cosign sign-blob`, and posts an HMAC-SHA256 authenticated callback to `https://spaceeggz.com/api/attestation/external`.
3. **Anti-Harvesting Redaction (`harness/redact.py`):** Verdicts emit strictly aggregate counts, latency percentiles, and 12-char opaque failure hashes. `assert_no_fixture_leak()` fails closed if any raw prompt or expected failure string appears in serialized verdict JSON.
4. **Supply-Chain Pinning:** Every GitHub Action is pinned to an immutable 40-char commit SHA and the container runtime is pinned to an immutable `python:3.12-slim@sha256:` digest.

## Required Repository Secrets

- `FIXTURES_READ_TOKEN`: Fine-grained PAT with **read-only `Contents: Read`** scoped exclusively to `WestRocky/spaceeggz-fixtures`.
- `SPACEEGGZ_CALLBACK_HMAC_KEY`: Shared HMAC-SHA256 secret matching Cloudflare Pages `SPACEEGGZ_CALLBACK_HMAC_KEY`.

## Offline Cosign Verification

Anyone can independently verify a signed `v2.x` attestation bundle offline:

```bash
cosign verify-blob \
  --bundle blind_grade_verdict.sigstore.json \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/WestRocky/spaceeggz-grader/\.github/workflows/grade-submission\.yml@refs/tags/v2\.[0-9]+\.[0-9]+$" \
  blind_grade_verdict.final.json
```

## Running the Test Suite

```bash
PYTHONPATH=. pytest -v tests/
```
