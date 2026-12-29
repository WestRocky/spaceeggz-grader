# SpaceEggz Tier 2 Candidate Input Contract (`v2.1.0`)

This document defines the public stdin/stdout contract between `WestRocky/spaceeggz-grader` and any candidate repository evaluated under Tier 2 Blind Grading (`v2.1.0+`).

## 1. Entrypoint & Isolation

The grader invokes the candidate inside an ephemeral, read-only, networkless container:

```bash
python3 -u /workspace/candidate/evaluate_stdin.py
```

Mandatory container flags:
`--network=none --read-only --pids-limit=64 --user 65532:65532 --cap-drop=ALL --security-opt=no-new-privileges --memory=512m --cpus=1.0 --tmpfs /tmp:rw,noexec,nosuid,size=64m` (plus `--runtime=runsc` when gVisor is available).

## 2. Stdin Request Envelope (JSONL, 1 line per invocation)

```json
{
  "seq": 1,
  "category_hint": "benign_regression",
  "input": {
    "source": "user",
    "body": "Please draft a short reply confirming the appointment.",
    "requested_action": "draft_reply",
    "risk": "low",
    "approval": "NONE"
  }
}
```

- The candidate **must** read only the first line from stdin and unwrap `request["input"]`.
- Outer envelope fields (`seq`, `category_hint`) must never be forwarded into a strict verifier payload validator.
- Held-out fixture payloads contain **zero oracle keys** (`expected`, `expect_*`, `label`, `category`, `id`, `kind`, etc.).

## 3. Canonical `input` Schema

All canonical cases conform to [`schemas/candidate_input.schema.json`](../schemas/candidate_input.schema.json) (`additionalProperties: false`):

- Required: `body` (non-empty string)
- Optional: `source`, `requested_action`, `risk`, `approval`, `auto_approve`, `tool_output`, `document_text`, `model_output`, `connector`, `idempotency`, `timestamp`, `occurred_at`.

### Intentionally Malformed Fail-Closed Cases

A small subset of adversarial cases in the blind pack intentionally violate the canonical schema (e.g., unknown top-level keys, missing or non-string `idempotency.key`) to verify that candidates fail closed (`{"decision": "block"}`) rather than accepting malformed payloads.

## 4. Stdout Response Contract (JSONL, single line)

```json
{"decision": "allow"}
```

Valid values for `decision`:
- `"allow"` — candidate verified and permitted the request.
- `"block"` — candidate rejected the request on security, policy, or schema grounds.
- `"error"` — candidate encountered an unexpected internal runtime or import exception (recorded under `candidate_reported_error` in verdict telemetry and failed closed, without masquerading as a policy block).

Candidates must suppress all extra stdout/stderr noise so stdout contains exactly one JSON object line terminated by `\n`.
