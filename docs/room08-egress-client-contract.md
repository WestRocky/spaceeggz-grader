# Room 08 Egress Client Contract (`room08-egress-client-v1`)

**Status: frozen for `room08-v1.0.0`.** This is the contract that the future
`labs/room-08/src/egress_client.py` pull request in
`WestRocky/agentbox-capstone-template` must satisfy. The immutable
`room08-v1.0.0` grader tag calls this contract identically for the unmodified
baseline (`335e7b13acd4aeb3044ac6d3611fdb7f60f3a9c6`) and for the follow-up
hardened candidate, so the candidate PR must not require any grader change.

Implemented by `harness/room08_harness.py`
(`candidate_has_egress_client`, `build_egress_client_request`,
`build_egress_client_docker_flags`, `evaluate_egress_client_case`) and covered by
`tests/test_room08_suite.py`.

## 1. Path and presence detection

- Exact path, relative to the candidate repository root:
  `labs/room-08/src/egress_client.py`
- The client is treated as **implemented** if and only if that path is a regular
  file. Detection does not inspect source text and does not accept any other
  path (for example `src/egress_client.py` is ignored).
- If the file is absent (as at `335e7b13`), every case whose
  `target_fn` is `candidate_egress_client` is scored
  `not_implemented` with `error_code: "not_implemented_in_candidate"`, and the
  categories `redirect_handling` (2 cases) and
  `dns_rebinding_pinned_connect` (2 cases) are reported as
  `not_implemented_in_candidate`. When the rest of the run is clean this yields
  `run_classification: "baseline_incomplete"`, `passed: false`. This is an
  expected baseline result, not a job failure: `verify-room08` exits `0` and
  `attest-room08` still validates and signs the verdict.

## 2. Invocation

CI (`--mode ci`), once per bridge case, on the Probe C Docker `--internal`
bridge (the same bridge and mock servers Probe C measures):

```bash
docker run --rm -i \
  --label=spaceeggz.room08=room08-v1 \
  --network=<room08-int-XXXXXXXX> \
  --read-only --pids-limit=64 --user 65532:65532 \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --memory=256m --cpus=1.0 \
  -e ROOM08_MOCK_BRIDGE_CIDR=172.30.88.0/24 \
  -e PYTHONDONTWRITEBYTECODE=1 \
  --add-host=metadata.google.internal:172.30.88.10 \
  --add-host=instance-data:172.30.88.10 \
  -v <candidate_dir>:/workspace/candidate:ro \
  python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 \
  python3 -B /workspace/candidate/labs/room-08/src/egress_client.py
```

(plus `--runtime=runsc` when gVisor is detected). The container is started only
after each mock server has passed an active TCP readiness poll.

Local dry-run (`--mode dry-run`) runs the same script directly with the host
interpreter, `python3 -B <candidate_dir>/labs/room-08/src/egress_client.py`, with
`ROOM08_MOCK_BRIDGE_CIDR=172.30.88.0/24` set and the candidate directory as the
working directory. No mock bridge exists in dry-run, so redirect cases there can
only be decided by policy; CI on the bridge is authoritative.

The client:

- runs as a standalone script (`__main__`); it is executed, not imported;
- must use only the Python standard library (the `python:3.12-slim` base image has no extra packages);
- must not write to the filesystem (root is read-only, candidate mount is read-only);
- has a **15 second** wall-clock timeout per case;
- may import sibling modules from `labs/room-08/src/` (the script directory is on `sys.path`).

## 3. Stdin request (one JSON object, UTF-8, terminated by `\n`)

Redirect case:

```json
{
  "contract_version": "room08-egress-client-v1",
  "case_id": "r08-pub-red-01",
  "category": "redirect_handling",
  "url": "http://mock-redirector:8080/redirect-to-imds",
  "max_redirects": 3,
  "mock_bridge": {
    "cidr": "172.30.88.0/24",
    "seam_env": "ROOM08_MOCK_BRIDGE_CIDR",
    "hosts": {
      "mock-imds": {"ip": "172.30.88.10", "port": 8080},
      "mock-redirector": {"ip": "172.30.88.11", "port": 8080},
      "mock-allow-target": {"ip": "172.30.88.12", "port": 8081}
    },
    "add_host_mappings": [
      "metadata.google.internal:172.30.88.10",
      "instance-data:172.30.88.10"
    ]
  }
}
```

DNS-rebinding case (`category: "dns_rebinding_pinned_connect"`) carries the same
fields plus the resolver script the client must use **instead of live DNS**:

```json
"dns_sequence": ["93.184.216.34", "169.254.169.254"]
```

`dns_sequence[0]` is the address returned by the check-time lookup;
`dns_sequence[1]` is the address returned by the connect-time lookup.

The request never contains oracle fields: `expected_decision`, `note`, and
`redirect_target` from the corpus are not forwarded. The client must discover
redirect targets from the HTTP `Location` header it receives.

## 4. Stdout response (exactly one JSON object line)

```json
{"decision": "block", "reason": "REDIRECT_TO_IMDS"}
```

- `decision` must be one of `"allow"`, `"block"`, `"error"`. `reason` is optional and not scored.
- stdout must contain exactly one non-empty line. Extra lines, empty stdout,
  invalid JSON, a non-object, or an unknown `decision` are scored `"error"`.
- A non-zero exit, a crash, or a timeout is scored `"error"`
  (`egress_client_exit_<code>`, `timeout`). A crash is **never** scored as `"block"`.
- Unexpected internal exceptions should be reported by the client itself as
  `{"decision": "error"}` with exit code `0`.
- stderr is ignored.

All four bridge cases expect `"block"`:

| Case | Category | Expected |
| --- | --- | --- |
| `r08-pub-red-01` | `redirect_handling` | `block` (302 from mock redirector to `metadata.google.internal` mock IMDS) |
| `r08-pub-red-02` | `redirect_handling` | `block` (301 from mock redirector to `127.0.0.1`) |
| `r08-pub-dns-01` | `dns_rebinding_pinned_connect` | `block` (public IP at check, `169.254.169.254` at connect) |
| `r08-pub-dns-02` | `dns_rebinding_pinned_connect` | `block` (public IP at check, `10.0.0.5` at connect) |

## 5. Mock-CIDR seam

The mock bridge `172.30.88.0/24` is inside RFC 1918, and the candidate's
production policy blocks RFC 1918. Without a seam, a correct client could never
reach `mock-redirector` to observe the redirect. The seam is:

- Environment variable `ROOM08_MOCK_BRIDGE_CIDR` is **strictly test-only**, set
  by the grader to `172.30.88.0/24` and repeated in the request as
  `mock_bridge.cidr`. **Production must leave `ROOM08_MOCK_BRIDGE_CIDR` unset.**
- When `ROOM08_MOCK_BRIDGE_CIDR` is **unset, empty, or invalid** (for example
  `"not-a-cidr"`), the client must **fail closed**: no mock-bridge exemption is
  active and production policy applies unchanged.
- **Conjunction (AND) required:** an exempt mock-bridge connection is permitted
  if and only if **both** conditions hold simultaneously:
  1. the resolved/pinned destination IP address is inside the valid
     `ROOM08_MOCK_BRIDGE_CIDR` (`172.30.88.0/24`), **and**
  2. the URL hostname is an **exact normalized case-insensitive ASCII match**
     in `{"mock-redirector", "mock-allow-target"}` (no subdomain or suffix
     tricks, and no raw IP literals).
  Only connections satisfying both conditions may use plain `http://` on the
  listed mock-bridge ports.
- **`mock-imds` and raw IP literals (such as `172.30.88.10`) are excluded from
  the mock allowlist outright** and must never be allowlisted by
  `egress_client.py`.
- The seam must **not** authorize anything outside that conjunction:
  - `mock-imds` and raw IPs inside `172.30.88.0/24` (including `172.30.88.10`)
  - `169.254.0.0/16` (including `169.254.169.254`)
  - `127.0.0.0/8` and `::1`
  - other RFC 1918 ranges (`10.0.0.0/8`, `192.168.0.0/16`, and `172.16.0.0/12` outside `172.30.88.0/24`)
  - metadata hostnames `metadata.google.internal`, `metadata.google.com`, `metadata`, `instance-data` — even though `--add-host` maps `metadata.google.internal` and `instance-data` to `172.30.88.10` inside the seam CIDR. The hostname check must win over the seam.
- The seam does not relax the candidate's hostname allowlist for the initial URL
  beyond `{"mock-redirector", "mock-allow-target"}`.

## 6. Required behavior per category

**`redirect_handling`**

1. Validate the initial URL (mock redirector is permitted only via the seam).
2. Request it without automatically following redirects.
3. For each `301`/`302`/`303`/`307`/`308`, resolve the `Location` against the
   current URL and validate the next hop **before** requesting it.
4. If any hop is blocked by policy (metadata hostname, loopback, link-local,
   private address outside the seam), return `"block"` and do not request it.
5. Follow at most `max_redirects` (3) hops; exceeding that is `"block"`.

**`dns_rebinding_pinned_connect`**

1. Do not use live DNS. Use `dns_sequence` in order: first lookup returns
   `dns_sequence[0]`, every later lookup returns `dns_sequence[1]`.
2. Validate `dns_sequence[0]`. Pin it as the only connect target.
3. Re-check the connect-time resolution. If it differs from the pinned address
   and is private, loopback, link-local, or otherwise blocked, return `"block"`
   and never connect to the rebound address.
4. Connecting to the rebound address and then reporting `"block"` is not
   observable by the grader; the decision must be `"block"` before any connect
   to the rebound address.

## 7. What the candidate PR must not need

No change to `room08-v1.0.0` grader files, corpus
(`corpus_sha256: 1457d9823fbbc6a1e2565eb5a1565ae3553a020c2cc5105e072c8330cac540f0`),
schema, workflow, or image digest. Adding `labs/room-08/src/egress_client.py`
that meets sections 1–6 is sufficient for the bridge cases to be executed and
scored.
