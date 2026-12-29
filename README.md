# MCP `io.modelcontextprotocol/files` — Local Tasks-Delivered Downloads Prototype

Minimal local prototype for exploring:
- `modelcontextprotocol/modelcontextprotocol#3635` (SEP-3635: File Uploads and Downloads Extension)
- `modelcontextprotocol/experimental-ext-file-uploads#25` (Download target in `completed` task `result`)
- `modelcontextprotocol/ext-tasks` `schema/2026-07-28` (`ttlMs` / `pollIntervalMs`) vs Python `mcp==2.4.1` types (`2025-11-25` only)

## Run

Requires [`uv`](https://docs.astral.sh/uv/). The runner pins `--with 'mcp==2.4.1'`. The first run may need network access to populate `uv`'s cache; once cached, it runs offline with `UV_OFFLINE=1`:

```bash
UV_OFFLINE=1 ./run_repro.sh
```

Outputs:
- `VERIFIED_RUN_LOG.txt`: raw test runner output
- `WIRE_TRACE.jsonl`: structured summary written by test assertions (not a raw network/packet capture)

## Scope & Honest Limitations

This is a **local subset prototype**, NOT a full conformance suite:
- MCP JSON-RPC dispatch is **simulated in-process** (`FilesMcpServer.handle_rpc`), not over official SDK `ClientSession`/`Server` transports.
- Transfers use **allowlisted loopback HTTP (`http://127.0.0.1`)**, not TLS/HTTPS.
- No real LLM/model loop is executed.
- `notifications/tasks` is **not implemented** (only `tasks/get` polling is tested).
- `test_08` tests parallel `Range` `206` **downloads** (ordered index reassembly; does not force out-of-order completion); it does **not** address `#18` (chunked/parallel **uploads**).
- `files_ext.py` implements a validation/download subset. **Not covered**: full RFC 3339 edge cases, strict base64url alphabet/length checks, complete WHATWG forbidden-header coverage, IANA special-purpose connect-address blocking (spec L718–725), Range helper reuse of `expiresAt`/`credentials`/`path`, and `Targets` rule 5 `form` uploads.

## Tests (9 cases)

1. `test_01_sdk_tasks_schema_compat`: Asserts `mcp==2.4.1`. Separately verifies (a) a compliant `ext-tasks` `2026-07-28` `CompletedTask` (`ttlMs`/`pollIntervalMs`) fails legacy `mcp.types.GetTaskResult` with missing `ttl`, (b) a mixed legacy object drops `result`/`resultType`, (c) `GetTaskPayloadResult` keeps `_meta` only (matching its docstring directing callers to validate the original result type such as `CallToolResult`), and (d) `InputRequiredResult` accepts `inputRequests: null` (PR `#24`).
2. `test_02_task_completed_download_e2e`: Simulated async `tools/call` -> `resultType: "task"` -> poll `working` (no target) -> poll `completed` -> loopback HTTP `GET` -> SHA-256 & non-exec save -> strip `_meta` before model projection.
3. `test_03_missing_download_capability_32021`: Missing `download` capability returns `-32021` (`MissingRequiredClientCapabilityErrorData`) before tool execution.
4. `test_04_task_retention_vs_target_expiry`: Controlled server clock mints `expiresAt` (`+5s`) at **completion time** (inside `ttlMs=60000`). Verifies unexpired fetch (`+3s` after completion) succeeds and late poll (`+6s` after completion) raises `TargetExpiredError` locally with zero extra `GET`s and zero auto-retries.
5. `test_05_gateway_relay_nested_task_and_claim_check_url`: Contrasts an intentionally simplified local gateway (top-level `result._meta` only, skipping nested `task.result._meta`) against a task-aware **allowlisted loopback HTTP** relay with `credentials: "omit"` and optional `MAY` expiry shortening (`300s -> 30s`). Also checks `mcp://claim-check/...` fails `Targets` rule 2 **if used as `DownloadTarget.url`**.
6. `test_06_target_validation_subset_and_red_lines`: Tests 9 invalid download target shapes, `302` non-following, `401`/`403` failure, path-traversal `name` normalization, non-exec permissions, and no-overwrite guard.
7. `test_07_content_encoding_vs_size_abort_and_digest`: Gzip response verifies decoded `size`/`digest`, aborts mid-stream on overflow with zero file written, and discards same-size tampered payloads.
8. `test_08_parallel_range_206_download_and_retry`: Parallel RFC 9110 `Range` (`206`) **download** with `Accept-Encoding: identity`, transient `503` single-chunk retry, index-ordered reassembly, and corrupted `Content-Range` rejection.
9. `test_09_strict_numeric_bool_and_fallback_hygiene`: Rejects Python `bool` / negative / float / string for `size`, confirms URL stays out of `content`, and verifies fallback text for non-extension clients.

## License

Apache 2.0. See [LICENSE](LICENSE).
