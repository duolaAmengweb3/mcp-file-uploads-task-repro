"""Loopback HTTP object store, in-process simulated MCP JSON-RPC 2.0 server
(exercising ext-tasks 2026-07-28 `ttlMs`/`pollIntervalMs` + official `mcp==2.4.1` types),
and a local reference Gateway Relay for SEP-3635 / experimental-ext-file-uploads#25.

NOTE:
- MCP RPC dispatch is simulated in-process (no SDK ClientSession/Server transport, no TLS/HTTPS).
- `notifications/tasks` is NOT implemented in this local prototype.
- Loopback HTTP uses allowlisted `http://127.0.0.1` on an ephemeral port.
"""

from __future__ import annotations

import datetime as dt
import gzip
import http.server
import json
import re
import threading
import urllib.parse
from collections.abc import Callable
from typing import Any

from mcp import types as mcp_types

from files_ext import (
    EXT_ID,
    download_target_bytes,
    parse_rfc3339,
    sha256_b64url,
    validate_download_target,
)


class LoopbackBlobStore:
    """In-process loopback HTTP server simulating storage, Range 206, gzip, redirects, 401/403, and 503."""

    def __init__(self) -> None:
        self.blobs: dict[str, dict[str, Any]] = {}
        self.request_log: list[dict[str, Any]] = []
        self.fail_once_ranges: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

        store = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                range_hdr = self.headers.get("Range")
                auth_hdr = self.headers.get("Authorization")
                accept_enc = self.headers.get("Accept-Encoding", "")

                with store._lock:
                    store.request_log.append(
                        {
                            "path": path,
                            "range": range_hdr,
                            "hasAuth": auth_hdr is not None,
                            "acceptEncoding": accept_enc,
                        }
                    )
                    entry = store.blobs.get(path)

                if entry is None:
                    self._send_bytes(404, b"not found", "text/plain")
                    return

                if entry.get("status"):
                    code = entry["status"]
                    extra = entry.get("headers") or {}
                    self._send_bytes(code, b"denied", "text/plain", extra_headers=extra)
                    return

                required_token = entry.get("require_bearer")
                if required_token and auth_hdr != f"Bearer {required_token}":
                    self._send_bytes(401, b"unauthorized", "text/plain")
                    return

                body: bytes = entry["body"]
                mime: str = entry.get("mime", "application/octet-stream")

                if range_hdr:
                    m = re.match(r"^bytes=(\d+)-(\d+)$", range_hdr.strip())
                    if not m:
                        self._send_bytes(416, b"bad range", "text/plain")
                        return
                    start, end = int(m.group(1)), int(m.group(2))
                    key = (path, range_hdr.strip())
                    with store._lock:
                        if key in store.fail_once_ranges:
                            store.fail_once_ranges.remove(key)
                            self._send_bytes(503, b"transient failure", "text/plain")
                            return
                    if start > end or end >= len(body):
                        self._send_bytes(416, b"range not satisfiable", "text/plain")
                        return
                    chunk = body[start : end + 1]
                    if entry.get("corrupt_content_range"):
                        cr = f"bytes {start}-{end}/{len(body) + 1}"
                    else:
                        cr = f"bytes {start}-{end}/{len(body)}"
                    self._send_bytes(206, chunk, mime, extra_headers={"Content-Range": cr})
                    return

                if entry.get("gzip") and "gzip" in accept_enc:
                    gz = gzip.compress(body)
                    self._send_bytes(200, gz, mime, extra_headers={"Content-Encoding": "gzip"})
                    return

                self._send_bytes(200, body, mime)

            def _send_bytes(
                self,
                status: int,
                data: bytes,
                content_type: str,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def put_blob(self, path: str, body: bytes, **kwargs: Any) -> str:
        with self._lock:
            self.blobs[path] = {"body": body, **kwargs}
        return f"{self.origin}{path}"

    def fail_range_once(self, path: str, range_hdr: str) -> None:
        with self._lock:
            self.fail_once_ranges.add((path, range_hdr))

    def count_requests(self, path: str) -> int:
        with self._lock:
            return sum(1 for r in self.request_log if r["path"] == path)

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class FilesMcpServer:
    """In-process simulated MCP JSON-RPC 2.0 server using ext-tasks 2026-07-28 `ttlMs`/`pollIntervalMs`.

    Accepts an injectable `clock` so tests can verify `expiresAt` minted when the task
    actually transitions to `completed` (rather than at task creation time).
    """

    def __init__(
        self,
        store: LoopbackBlobStore,
        *,
        bearer_token: str = "synthetic-test-bearer",
        clock: Callable[[], dt.datetime] | None = None,
    ) -> None:
        self.store = store
        self.mcp_endpoint = f"{store.origin}/mcp"
        self.bearer_token = bearer_token
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self.tool_executions = 0
        self.tasks: dict[str, dict[str, Any]] = {}
        self._staged_exports: dict[str, dict[str, Any]] = {}
        self._seq = 0

    def stage_export(
        self,
        job_id: str,
        payload: bytes,
        *,
        credentials: str = "omit",
        expires_in_seconds: int = 300,
        ttl_ms: int = 60000,
        poll_interval_ms: int = 100,
        filename: str = "q3-orders.csv",
    ) -> None:
        """Stage server-side job parameters outside JSON-RPC (pure JSON args in tools/call)."""
        self._staged_exports[job_id] = {
            "payload": payload,
            "credentials": credentials,
            "expiresInSeconds": expires_in_seconds,
            "ttlMs": ttl_ms,
            "pollIntervalMs": poll_interval_ms,
            "filename": filename,
        }

    def handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}

        if method == "server/discover":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "capabilities": {
                        "tools": {},
                        "extensions": {
                            EXT_ID: {"upload": {}, "maxInlineBytes": 4096},
                            "io.modelcontextprotocol/tasks": {},
                        },
                    }
                },
            }
        if method == "tools/call":
            return self._handle_tools_call(req_id, params)
        if method == "tasks/get":
            return self._handle_tasks_get(req_id, params)
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}

    def _client_declares_download(self, params: dict[str, Any]) -> bool:
        meta = params.get("_meta") or {}
        caps = meta.get(mcp_types.CLIENT_CAPABILITIES_META_KEY) or {}
        ext_caps = (caps.get("extensions") or {}).get(EXT_ID)
        return isinstance(ext_caps, dict) and "download" in ext_caps

    def _handle_tools_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        args = params.get("arguments") or {}

        # Spec Errors table: tool can only return a download, client omitted download capability.
        if not self._client_declares_download(params):
            err_data = mcp_types.MissingRequiredClientCapabilityErrorData(
                required_capabilities=mcp_types.ClientCapabilities(
                    extensions={EXT_ID: {"download": {}}}
                )
            ).model_dump(by_alias=True, exclude_none=True)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": mcp_types.MISSING_REQUIRED_CLIENT_CAPABILITY,
                    "message": "Client must declare io.modelcontextprotocol/files download capability",
                    "data": err_data,
                },
            }

        self.tool_executions += 1
        self._seq += 1
        task_id = f"task-{self._seq}"

        if name == "export_large_csv_async":
            job_id = str(args.get("jobId", ""))
            staged = self._staged_exports.get(job_id)
            if staged is None:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown jobId: {job_id}"}}

            created_iso = self._clock().strftime("%Y-%m-%dT%H:%M:%SZ")
            self.tasks[task_id] = {
                "taskId": task_id,
                "polls": 0,
                "createdAt": created_iso,
                "lastUpdatedAt": created_iso,
                "ttlMs": staged["ttlMs"],
                "pollIntervalMs": staged["pollIntervalMs"],
                "staged": staged,
                "completed_result": None,  # minted only on transition to "completed"
            }

            # ext-tasks 2026-07-28 CreateTaskResult shape (flat Result & Task & {resultType: "task"})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resultType": "task",
                    "taskId": task_id,
                    "status": "working",
                    "statusMessage": "Generating archive...",
                    "createdAt": created_iso,
                    "lastUpdatedAt": created_iso,
                    "ttlMs": staged["ttlMs"],
                    "pollIntervalMs": staged["pollIntervalMs"],
                },
            }

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown tool: {name}"}}

    def _finalize_task_at_completion(self, entry: dict[str, Any]) -> None:
        """Mint blob and DownloadTarget.expiresAt at the moment the task transitions to completed."""
        staged = entry["staged"]
        payload: bytes = staged["payload"]
        task_id: str = entry["taskId"]
        blob_path = f"/downloads/{task_id}.csv"
        completed_at = self._clock()
        completed_iso = completed_at.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_at = (completed_at + dt.timedelta(seconds=int(staged["expiresInSeconds"]))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

        if staged["credentials"] == "include":
            # Spec "Resolving path": path is appended to the MCP endpoint path (/mcp + /downloads/...)
            self.store.put_blob(f"/mcp{blob_path}", payload, mime="text/csv", require_bearer=self.bearer_token)
            dl_target: dict[str, Any] = {
                "name": staged["filename"],
                "mimeType": "text/csv",
                "size": len(payload),
                "digest": {"algorithm": "sha-256", "value": sha256_b64url(payload)},
                "path": blob_path,
                "credentials": "include",
                "expiresAt": expires_at,
            }
        else:
            url = self.store.put_blob(blob_path, payload, mime="text/csv")
            dl_target = {
                "name": staged["filename"],
                "mimeType": "text/csv",
                "size": len(payload),
                "digest": {"algorithm": "sha-256", "value": sha256_b64url(payload)},
                "url": url,
                "credentials": "omit",
                "expiresAt": expires_at,
            }

        entry["lastUpdatedAt"] = completed_iso
        entry["completed_result"] = {
            "resultType": "complete",
            "isError": False,
            "content": [{"type": "text", "text": "Exported q3-orders.csv."}],
            "_meta": {EXT_ID: {"downloads": [dl_target]}},
        }

    def _handle_tasks_get(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        task_id = params.get("taskId")
        entry = self.tasks.get(task_id or "")
        if not entry:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Unknown taskId"}}

        entry["polls"] += 1
        # Simulated lifecycle: first poll returns working; second poll transitions to completed
        # and mints expiresAt at completion time; subsequent polls return the cached completed task.
        if entry["polls"] == 1:
            now_iso = self._clock().strftime("%Y-%m-%dT%H:%M:%SZ")
            entry["lastUpdatedAt"] = now_iso
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resultType": "complete",
                    "taskId": entry["taskId"],
                    "status": "working",
                    "statusMessage": "Packaging file...",
                    "createdAt": entry["createdAt"],
                    "lastUpdatedAt": now_iso,
                    "ttlMs": entry["ttlMs"],
                    "pollIntervalMs": entry["pollIntervalMs"],
                },
            }

        if entry["completed_result"] is None:
            self._finalize_task_at_completion(entry)

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resultType": "complete",
                "taskId": entry["taskId"],
                "status": "completed",
                "createdAt": entry["createdAt"],
                "lastUpdatedAt": entry["lastUpdatedAt"],
                "ttlMs": entry["ttlMs"],
                "pollIntervalMs": entry["pollIntervalMs"],
                "result": entry["completed_result"],
            },
        }


class GatewayRelay:
    """Local reference MCP gateway relay for loopback HTTP testing.

    `naive_mode=True` is an intentionally simplified local implementation that inspects only
    top-level `result._meta`, skipping `CompletedTask.result._meta` (NOT a claim about any
    existing official gateway).
    `naive_mode=False` applies relay rewriting inside `tasks/get` completed results and
    optionally shortens `expiresAt` (`MAY` per Gateways spec L751-756).
    Note: `notifications/tasks` is not implemented in this prototype.
    """

    def __init__(
        self,
        upstream: FilesMcpServer,
        relay_store: LoopbackBlobStore,
        *,
        shorten_expires_seconds: int = 30,
        naive_mode: bool = False,
    ) -> None:
        self.upstream = upstream
        self.relay_store = relay_store
        self.shorten_expires_seconds = shorten_expires_seconds
        self.naive_mode = naive_mode
        self._relay_seq = 0

    def _rewrite_downloads_in_result(self, res_obj: dict[str, Any], *, now: dt.datetime) -> dict[str, Any]:
        meta = res_obj.get("_meta")
        if not isinstance(meta, dict) or EXT_ID not in meta:
            return res_obj
        ext_block = meta[EXT_ID]
        downloads = ext_block.get("downloads")
        if not isinstance(downloads, list):
            return res_obj

        new_downloads: list[dict[str, Any]] = []
        for raw_t in downloads:
            t = validate_download_target(
                raw_t,
                mcp_endpoint=self.upstream.mcp_endpoint,
                allow_loopback_http=True,
            )
            data, _ = download_target_bytes(
                t,
                mcp_endpoint=self.upstream.mcp_endpoint,
                mcp_bearer_token=self.upstream.bearer_token,
                allow_loopback_http=True,
                now=now,
            )
            self._relay_seq += 1
            relay_path = f"/relay/blob-{self._relay_seq}"
            relay_url = self.relay_store.put_blob(relay_path, data, mime=t["mimeType"])

            # Spec Gateways (L752-753): relay MAY set an earlier expiresAt; MUST NOT set later or omit.
            earlier_exp = now + dt.timedelta(seconds=self.shorten_expires_seconds)
            if "expiresAt" in t:
                orig_exp = parse_rfc3339(t["expiresAt"])
                final_exp = min(orig_exp, earlier_exp)
            else:
                final_exp = earlier_exp

            relayed: dict[str, Any] = {
                "name": t.get("name"),
                "mimeType": t["mimeType"],
                "size": t["size"],
                "url": relay_url,
                "credentials": "omit",
                "expiresAt": final_exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            if "digest" in t:
                relayed["digest"] = dict(t["digest"])
            new_downloads.append({k: v for k, v in relayed.items() if v is not None})

        new_meta = dict(meta)
        new_meta[EXT_ID] = {**ext_block, "downloads": new_downloads}
        return {**res_obj, "_meta": new_meta}

    def forward_rpc(self, req: dict[str, Any], *, now: dt.datetime | None = None) -> dict[str, Any]:
        current = now or dt.datetime.now(dt.timezone.utc)
        resp = self.upstream.handle_rpc(req)
        result = resp.get("result")
        if not isinstance(result, dict):
            return resp

        new_result = self._rewrite_downloads_in_result(result, now=current)
        if (
            not self.naive_mode
            and req.get("method") == "tasks/get"
            and new_result.get("status") == "completed"
            and isinstance(new_result.get("result"), dict)
        ):
            new_inner = self._rewrite_downloads_in_result(new_result["result"], now=current)
            new_result = {**new_result, "result": new_inner}

        return {**resp, "result": new_result}
