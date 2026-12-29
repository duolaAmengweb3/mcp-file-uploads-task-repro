"""Automated local test suite for SEP-3635 / experimental-ext-file-uploads#25
using official Python `mcp==2.4.1` types, `ext-tasks` 2026-07-28 `ttlMs`/`pollIntervalMs`
task shapes, in-process simulated RPC dispatch, and allowlisted loopback HTTP (`http://127.0.0.1`).

NOTE: `WIRE_TRACE.jsonl` is a structured summary recorded by these test assertions,
not a raw packet or network capture.
"""

from __future__ import annotations

import datetime as dt
import importlib.metadata
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from mcp import types as mcp_types
from pydantic import ValidationError

from files_ext import (
    EXT_ID,
    IntegrityError,
    TargetExpiredError,
    TargetRejectedError,
    TransferFailedError,
    download_target_bytes,
    download_target_parallel_ranges,
    extract_downloads_from_task_get,
    is_strict_nonneg_int,
    parse_rfc3339,
    safe_basename,
    sha256_b64url,
    strip_targets_for_model,
    validate_download_target,
    validate_ext_tasks_2026_get_task_result,
)
from server_and_gateway import FilesMcpServer, GatewayRelay, LoopbackBlobStore

WIRE_TRACE_PATH = Path(__file__).with_name("WIRE_TRACE.jsonl")
_RECORDED_EVENTS: list[dict] = []


def record_event(test_name: str, detail: dict) -> None:
    _RECORDED_EVENTS.append({"test": test_name, **detail})


class FileUploadsTasksInteropTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = dt.datetime(2026, 12, 29, 6, 0, 0, tzinfo=dt.timezone.utc)
        self.store = LoopbackBlobStore()
        self.relay_store = LoopbackBlobStore()
        self.server = FilesMcpServer(self.store, clock=lambda: self.now)

    def tearDown(self) -> None:
        self.relay_store.close()
        self.store.close()

    @classmethod
    def tearDownClass(cls) -> None:
        lines = [json.dumps(ev, separators=(",", ":")) for ev in _RECORDED_EVENTS]
        WIRE_TRACE_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _caps_meta(self, *, download: bool = True) -> dict:
        ext_cfg = {"upload": {}, "download": {}} if download else {"upload": {}}
        return {mcp_types.CLIENT_CAPABILITIES_META_KEY: {"extensions": {EXT_ID: ext_cfg}}}

    def test_01_sdk_tasks_schema_compat(self) -> None:
        """Separate checks: valid 2026-07-28 task vs legacy 2025-11-25 mcp==2.4.1 types."""
        sdk_ver = importlib.metadata.version("mcp")
        self.assertEqual(sdk_ver, "2.4.1")

        sample_target = {
            "name": "q3-orders.csv",
            "mimeType": "text/csv",
            "size": 1024,
            "url": "https://download.example.com/d/1",
            "credentials": "omit",
        }
        inner_call_result = {
            "resultType": "complete",
            "isError": False,
            "content": [{"type": "text", "text": "Exported q3-orders.csv."}],
            "_meta": {EXT_ID: {"downloads": [sample_target]}},
        }

        # 1) Compliant ext-tasks 2026-07-28 GetTaskResult (ttlMs / pollIntervalMs, no legacy ttl)
        task_get_2026 = {
            "resultType": "complete",
            "taskId": "task-1",
            "status": "completed",
            "createdAt": "2026-12-29T06:00:00Z",
            "lastUpdatedAt": "2026-12-29T06:00:10Z",
            "ttlMs": 60000,
            "pollIntervalMs": 1000,
            "result": inner_call_result,
        }
        validate_ext_tasks_2026_get_task_result(task_get_2026)

        with self.assertRaises(ValidationError) as cm_val:
            mcp_types.GetTaskResult.model_validate(task_get_2026)
        missing_fields = [err["loc"] for err in cm_val.exception.errors() if err["type"] == "missing"]
        self.assertIn(("ttl",), missing_fields)

        # 2) Mixed legacy-shape object (has legacy `ttl` plus 2026-07-28 `result`/`resultType`):
        #    old GetTaskResult (2025-11-25 only) accepts it and drops `result` and `resultType`.
        mixed_legacy = {
            "resultType": "complete",
            "taskId": "task-1",
            "status": "completed",
            "createdAt": "2026-12-29T06:00:00Z",
            "lastUpdatedAt": "2026-12-29T06:00:10Z",
            "ttl": 60000,
            "pollInterval": 1000,
            "result": inner_call_result,
        }
        parsed_mixed = mcp_types.GetTaskResult.model_validate(mixed_legacy)
        dumped_mixed = parsed_mixed.model_dump(by_alias=True, exclude_none=True)
        self.assertNotIn("result", dumped_mixed)
        self.assertNotIn("resultType", dumped_mixed)

        # 3) GetTaskPayloadResult (2025-11-25 tasks/result) keeps _meta only and documents
        #    validating into the original request's result type (e.g. CallToolResult).
        parsed_payload = mcp_types.GetTaskPayloadResult.model_validate(inner_call_result)
        dumped_payload = parsed_payload.model_dump(by_alias=True, exclude_none=True)
        self.assertIn("_meta", dumped_payload)
        self.assertNotIn("content", dumped_payload)
        self.assertNotIn("resultType", dumped_payload)

        parsed_call = mcp_types.CallToolResult.model_validate(inner_call_result)
        self.assertEqual(parsed_call.result_type, "complete")
        self.assertIn(EXT_ID, parsed_call.meta or {})

        # 4) InputRequiredResult accepts inputRequests: null (PR #24)
        ir = mcp_types.InputRequiredResult.model_validate(
            {"resultType": "input_required", "inputRequests": None, "requestState": "st-1", "_meta": {EXT_ID: {}}}
        )
        self.assertIsNone(ir.input_requests)

        record_event(
            "test_01_sdk_tasks_schema_compat",
            {
                "mcpSdkVersion": sdk_ver,
                "mcpTypesVersion": importlib.metadata.version("mcp-types"),
                "pydanticVersion": importlib.metadata.version("pydantic"),
                "valid2026RejectedByLegacyMissingField": "ttl" if ("ttl",) in missing_fields else None,
                "mixedLegacyDroppedResultField": "result" not in dumped_mixed,
                "getTaskPayloadResultDroppedContent": "content" not in dumped_payload,
                "callToolResultPreservedDownloadsMeta": EXT_ID in (parsed_call.meta or {}),
                "inputRequestsNullAccepted": ir.input_requests is None,
            },
        )

    def test_02_task_completed_download_e2e(self) -> None:
        """PR #25 + #22 simulated RPC E2E: target appears on completed task.result._meta and is stripped before model."""
        payload = (b"order_id,amount\n" * 4096)[:65536]
        self.assertEqual(len(payload), 65536)
        self.server.stage_export("job-e2e", payload, ttl_ms=60000, poll_interval_ms=100)

        create_resp = self.server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "export_large_csv_async",
                    "arguments": {"jobId": "job-e2e"},
                    "_meta": self._caps_meta(download=True),
                },
            }
        )
        self.assertEqual(create_resp["result"]["resultType"], "task")
        self.assertEqual(create_resp["result"]["status"], "working")
        self.assertEqual(create_resp["result"]["ttlMs"], 60000)
        self.assertEqual(create_resp["result"]["pollIntervalMs"], 100)
        self.assertNotIn("_meta", create_resp["result"])
        task_id = create_resp["result"]["taskId"]

        # Poll 1: working -> no targets yet
        self.now += dt.timedelta(seconds=2)
        poll1 = self.server.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tasks/get", "params": {"taskId": task_id}})
        validate_ext_tasks_2026_get_task_result(poll1["result"])
        self.assertEqual(poll1["result"]["status"], "working")
        _, dls1 = extract_downloads_from_task_get(poll1["result"])
        self.assertEqual(dls1, [])

        # Poll 2: completed -> target inside task.result._meta (loopback HTTP URL)
        self.now += dt.timedelta(seconds=3)
        poll2 = self.server.handle_rpc({"jsonrpc": "2.0", "id": 3, "method": "tasks/get", "params": {"taskId": task_id}})
        validate_ext_tasks_2026_get_task_result(poll2["result"])
        self.assertEqual(poll2["result"]["status"], "completed")
        frame_bytes = len(json.dumps(poll2, separators=(",", ":")))

        inner_result, downloads = extract_downloads_from_task_get(poll2["result"])
        self.assertEqual(len(downloads), 1)
        self.assertFalse(inner_result.is_error)

        http_trace: list[dict] = []
        with tempfile.TemporaryDirectory() as td:
            data, saved = download_target_bytes(
                downloads[0],
                allow_loopback_http=True,
                now=self.now + dt.timedelta(seconds=1),
                dest_dir=Path(td),
                http_trace=http_trace,
            )
            self.assertEqual(data, payload)
            assert saved is not None
            self.assertTrue(saved.exists())
            mode = stat.S_IMODE(os.stat(saved).st_mode)
            self.assertEqual(mode & 0o111, 0)

        model_result = strip_targets_for_model(poll2["result"]["result"])
        self.assertIsNone(model_result.meta)
        self.assertEqual(model_result.content[0].text, "Exported q3-orders.csv.")

        record_event(
            "test_02_task_completed_download_e2e",
            {
                "payloadBytes": len(payload),
                "completedTaskFrameBytes": frame_bytes,
                "transport": "loopback-http",
                "http": http_trace,
                "modelResultHasExtMeta": bool(model_result.meta and EXT_ID in model_result.meta),
            },
        )

    def test_03_missing_download_capability_32021(self) -> None:
        """Missing download capability returns -32021 before tool runs."""
        resp = self.server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "export_large_csv_async",
                    "arguments": {},
                    "_meta": self._caps_meta(download=False),
                },
            }
        )
        self.assertIn("error", resp)
        self.assertEqual(resp["error"]["code"], mcp_types.MISSING_REQUIRED_CLIENT_CAPABILITY)
        self.assertEqual(resp["error"]["code"], -32021)
        self.assertEqual(self.server.tool_executions, 0)
        parsed_err = mcp_types.MissingRequiredClientCapabilityErrorData.model_validate(resp["error"]["data"])
        self.assertIn(EXT_ID, parsed_err.required_capabilities.extensions or {})
        self.assertIn("download", (parsed_err.required_capabilities.extensions or {})[EXT_ID])
        record_event(
            "test_03_missing_download_capability_32021",
            {"errorCode": resp["error"]["code"], "toolExecutions": self.server.tool_executions},
        )

    def test_04_task_retention_vs_target_expiry(self) -> None:
        """With controlled clock: expiresAt minted at completion (+5s); test valid fetch (+3s) and expired (+6s) inside ttlMs (60s)."""
        self.server.stage_export("job-exp", b"hello-task-bytes", expires_in_seconds=5, ttl_ms=60000)
        t0 = self.now
        create_resp = self.server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "export_large_csv_async",
                    "arguments": {"jobId": "job-exp"},
                    "_meta": self._caps_meta(download=True),
                },
            }
        )
        task_id = create_resp["result"]["taskId"]
        blob_path = f"/downloads/{task_id}.csv"

        # Poll 1 at t0 + 2s: still working, no target minted yet
        self.now = t0 + dt.timedelta(seconds=2)
        poll1 = self.server.handle_rpc({"jsonrpc": "2.0", "id": 12, "method": "tasks/get", "params": {"taskId": task_id}})
        self.assertEqual(poll1["result"]["status"], "working")

        # Poll 2 at t0 + 10s: transitions to completed; expiresAt minted as t0 + 15s (completion + 5s)
        self.now = t0 + dt.timedelta(seconds=10)
        poll2 = self.server.handle_rpc({"jsonrpc": "2.0", "id": 13, "method": "tasks/get", "params": {"taskId": task_id}})
        validate_ext_tasks_2026_get_task_result(poll2["result"])
        _, downloads = extract_downloads_from_task_get(poll2["result"])
        target = downloads[0]
        self.assertEqual(parse_rfc3339(target["expiresAt"]), t0 + dt.timedelta(seconds=15))

        # Unexpired fetch at t0 + 13s succeeds (1 HTTP GET)
        self.now = t0 + dt.timedelta(seconds=13)
        data, _ = download_target_bytes(target, allow_loopback_http=True, now=self.now)
        self.assertEqual(data, b"hello-task-bytes")
        self.assertEqual(self.store.count_requests(blob_path), 1)

        # Late poll at t0 + 16s (still inside ttlMs=60000 from creation, past expiresAt=t0+15s):
        # target is NOT renewed; local helper refuses to start a GET and does not repeat tools/call.
        self.now = t0 + dt.timedelta(seconds=16)
        poll3 = self.server.handle_rpc({"jsonrpc": "2.0", "id": 14, "method": "tasks/get", "params": {"taskId": task_id}})
        _, late_downloads = extract_downloads_from_task_get(poll3["result"])
        self.assertEqual(late_downloads[0]["expiresAt"], target["expiresAt"])
        with self.assertRaises(TargetExpiredError):
            download_target_bytes(late_downloads[0], allow_loopback_http=True, now=self.now)

        self.assertEqual(self.store.count_requests(blob_path), 1)  # no new GET after expiry
        self.assertEqual(self.server.tool_executions, 1)  # no auto-retry of tools/call
        record_event(
            "test_04_task_retention_vs_target_expiry",
            {
                "ttlMs": poll3["result"]["ttlMs"],
                "completedAtOffsetSec": 10,
                "expiresAtOffsetFromCompletionSec": 5,
                "unexpiredFetchOffsetSec": 13,
                "unexpiredFetchSucceeded": data == b"hello-task-bytes",
                "expiredPollOffsetSec": 16,
                "totalHttpGets": self.store.count_requests(blob_path),
                "toolExecutions": self.server.tool_executions,
            },
        )

    def test_05_gateway_relay_nested_task_and_claim_check_url(self) -> None:
        """Simplified local naive gateway skips task.result._meta; task-aware loopback HTTP relay rewrites it.

        Also checks `mcp://claim-check/...` is rejected when used as `DownloadTarget.url` (Targets rule 2).
        """
        payload = b"GW-RELAY-PAYLOAD-" * 4000
        self.server.stage_export("job-gw", payload, credentials="include", expires_in_seconds=300, ttl_ms=60000)
        create_resp = self.server.handle_rpc(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "export_large_csv_async",
                    "arguments": {"jobId": "job-gw"},
                    "_meta": self._caps_meta(download=True),
                },
            }
        )
        task_id = create_resp["result"]["taskId"]
        # Consume poll 1 (working)
        _ = self.server.handle_rpc({"jsonrpc": "2.0", "id": 21, "method": "tasks/get", "params": {"taskId": task_id}})

        # Intentionally simplified local gateway: only scans top-level result._meta, skips nested target.
        naive_gw = GatewayRelay(self.server, self.relay_store, shorten_expires_seconds=30, naive_mode=True)
        naive_resp = naive_gw.forward_rpc(
            {"jsonrpc": "2.0", "id": 22, "method": "tasks/get", "params": {"taskId": task_id}}, now=self.now
        )
        validate_ext_tasks_2026_get_task_result(naive_resp["result"])
        _, naive_dls = extract_downloads_from_task_get(naive_resp["result"])
        self.assertEqual(naive_dls[0]["credentials"], "include")
        self.assertIn("path", naive_dls[0])

        # Task-aware gateway relays via allowlisted loopback HTTP with credentials:"omit" and optional MAY expiry shortening.
        good_gw = GatewayRelay(self.server, self.relay_store, shorten_expires_seconds=30, naive_mode=False)
        good_resp = good_gw.forward_rpc(
            {"jsonrpc": "2.0", "id": 23, "method": "tasks/get", "params": {"taskId": task_id}}, now=self.now
        )
        validate_ext_tasks_2026_get_task_result(good_resp["result"])
        good_frame_bytes = len(json.dumps(good_resp, separators=(",", ":")))
        _, good_dls = extract_downloads_from_task_get(good_resp["result"])
        relayed = good_dls[0]
        self.assertEqual(relayed["credentials"], "omit")
        self.assertNotIn("path", relayed)
        self.assertTrue(relayed["url"].startswith("http://127.0.0.1:"))
        self.assertEqual(parse_rfc3339(relayed["expiresAt"]), self.now + dt.timedelta(seconds=30))
        self.assertEqual(relayed["size"], len(payload))
        self.assertEqual(relayed["digest"]["value"], sha256_b64url(payload))

        fetched, _ = download_target_bytes(relayed, allow_loopback_http=True, now=self.now + dt.timedelta(seconds=5))
        self.assertEqual(fetched, payload)

        # If used as DownloadTarget.url, mcp://claim-check/... fails Targets rule 2.
        claim_check_target = {
            "name": "blob.bin",
            "mimeType": "application/octet-stream",
            "size": len(payload),
            "digest": {"algorithm": "sha-256", "value": sha256_b64url(payload)},
            "url": "mcp://claim-check/sha256/" + sha256_b64url(payload),
            "credentials": "omit",
        }
        with self.assertRaises(TargetRejectedError) as cm:
            validate_download_target(claim_check_target, allow_loopback_http=True)
        self.assertIn("scheme", str(cm.exception))

        record_event(
            "test_05_gateway_relay_nested_task_and_claim_check_url",
            {
                "payloadBytes": len(payload),
                "gatewayFrameBytes": good_frame_bytes,
                "relayScheme": "http-loopback",
                "naiveGatewaySkippedNestedInclude": naive_dls[0]["credentials"] == "include",
                "taskAwareShortenedExpiresSec": 30,
                "upstreamExpiresSec": 300,
                "mcpSchemeClaimCheckRejectedAsDownloadTargetUrl": str(cm.exception),
            },
        )

    def test_06_target_validation_subset_and_red_lines(self) -> None:
        """Selected download target checks, no-redirect (302), 401/403 failure, safe basename (no form uploads)."""
        base = {
            "name": "report.pdf",
            "mimeType": "application/pdf",
            "size": 10,
            "url": "https://cdn.example.com/r/1",
            "credentials": "omit",
        }
        bad_cases = {
            "non_https_public": {**base, "url": "http://cdn.example.com/r/1"},
            "userinfo_in_url": {**base, "url": "https://user:pass@cdn.example.com/r/1"},
            "both_url_and_path": {**base, "path": "/dl/1"},
            "unknown_property": {**base, "extraField": 123},
            "forbidden_auth_hdr": {**base, "headers": {"Authorization": "Bearer synthetic"}},
            "forbidden_cookie_hdr": {**base, "headers": {"Cookie": "a=b"}},
            "path_dotdot": {
                "mimeType": "text/plain",
                "size": 1,
                "path": "/dl/../secret",
                "credentials": "omit",
            },
            "include_x_forwarded": {
                "mimeType": "text/plain",
                "size": 1,
                "path": "/dl/1",
                "credentials": "include",
                "headers": {"X-Forwarded-For": "1.2.3.4"},
            },
            "include_cross_origin": {**base, "credentials": "include"},
        }
        for label, bad in bad_cases.items():
            with self.subTest(case=label):
                with self.assertRaises(TargetRejectedError):
                    validate_download_target(bad, mcp_endpoint="https://mcp.example.com/mcp")

        target_ok = self.store.put_blob("/final", b"secret-ok!")
        redir_url = self.store.put_blob("/redir", b"", status=302, headers={"Location": target_ok})
        with self.assertRaises(TransferFailedError) as cm302:
            download_target_bytes(
                {"mimeType": "text/plain", "size": 10, "url": redir_url, "credentials": "omit"},
                allow_loopback_http=True,
            )
        self.assertIn("redirect 302", str(cm302.exception))
        self.assertEqual(self.store.count_requests("/final"), 0)

        for code in (401, 403):
            u = self.store.put_blob(f"/deny-{code}", b"", status=code)
            with self.assertRaises(TransferFailedError):
                download_target_bytes(
                    {"mimeType": "text/plain", "size": 0, "url": u, "credentials": "omit"},
                    allow_loopback_http=True,
                )

        self.assertEqual(safe_basename("../../.ssh/authorized_keys"), "authorized_keys")
        self.assertEqual(safe_basename("..\\..\\evil.sh"), "evil.sh")
        self.assertEqual(safe_basename(".."), "download.bin")

        with tempfile.TemporaryDirectory() as td:
            p_url = self.store.put_blob("/safe", b"abc")
            t_safe = {"name": "../../evil.sh", "mimeType": "text/plain", "size": 3, "url": p_url, "credentials": "omit"}
            _, path1 = download_target_bytes(t_safe, allow_loopback_http=True, dest_dir=Path(td))
            assert path1 is not None
            self.assertEqual(path1.name, "evil.sh")
            self.assertEqual(path1.parent, Path(td))
            self.assertEqual(stat.S_IMODE(os.stat(path1).st_mode) & 0o111, 0)
            with self.assertRaises(FileExistsError):
                download_target_bytes(t_safe, allow_loopback_http=True, dest_dir=Path(td))

        record_event(
            "test_06_target_validation_subset_and_red_lines",
            {"rejectedTargetCases": len(bad_cases), "redirectFollowed": False, "noOverwriteEnforced": True},
        )

    def test_07_content_encoding_vs_size_abort_and_digest(self) -> None:
        """Gzip Content-Encoding verifies decoded size/digest; overflow aborts mid-stream; bad digest discards."""
        payload = b"A" * 16384
        url = self.store.put_blob("/gz", payload, mime="text/plain", gzip=True)
        http_trace: list[dict] = []

        data, _ = download_target_bytes(
            {
                "name": "a.txt",
                "mimeType": "text/plain",
                "size": len(payload),
                "digest": {"algorithm": "sha-256", "value": sha256_b64url(payload)},
                "url": url,
                "credentials": "omit",
            },
            allow_loopback_http=True,
            accept_gzip=True,
            http_trace=http_trace,
        )
        self.assertEqual(data, payload)
        self.assertLess(http_trace[0]["wireBytes"], 500)
        self.assertEqual(http_trace[0]["decodedBytes"], 16384)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(IntegrityError) as cm_ovf:
                download_target_bytes(
                    {
                        "name": "bomb.txt",
                        "mimeType": "text/plain",
                        "size": 1024,
                        "url": url,
                        "credentials": "omit",
                    },
                    allow_loopback_http=True,
                    accept_gzip=True,
                    dest_dir=Path(td),
                )
            self.assertIn("exceeded declared size", str(cm_ovf.exception))
            self.assertEqual(list(Path(td).iterdir()), [])

        tampered_url = self.store.put_blob("/tampered", b"B" * 16, mime="text/plain")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(IntegrityError) as cm_dg:
                download_target_bytes(
                    {
                        "name": "t.txt",
                        "mimeType": "text/plain",
                        "size": 16,
                        "digest": {"algorithm": "sha-256", "value": sha256_b64url(b"A" * 16)},
                        "url": tampered_url,
                        "credentials": "omit",
                    },
                    allow_loopback_http=True,
                    dest_dir=Path(td),
                )
            self.assertIn("digest mismatch", str(cm_dg.exception))
            self.assertEqual(list(Path(td).iterdir()), [])

        record_event(
            "test_07_content_encoding_vs_size_abort_and_digest",
            {
                "gzipWireBytes": http_trace[0]["wireBytes"],
                "gzipDecodedBytes": http_trace[0]["decodedBytes"],
                "overflowAbortedNoFileWritten": True,
                "sameSizeTamperCaughtByDigest": True,
            },
        )

    def test_08_parallel_range_206_download_and_retry(self) -> None:
        """Parallel RFC 9110 Range 206 DOWNLOAD chunks (separate from #18 chunked uploads).

        Reassembles chunks by index; does not force an out-of-order completion schedule.
        """
        payload = bytes((i * 37 + 13) % 256 for i in range(65536))
        url = self.store.put_blob("/chunked", payload, mime="application/octet-stream")
        self.store.fail_range_once("/chunked", "bytes=16384-32767")
        http_trace: list[dict] = []

        target = {
            "name": "video.bin",
            "mimeType": "application/octet-stream",
            "size": len(payload),
            "digest": {"algorithm": "sha-256", "value": sha256_b64url(payload)},
            "url": url,
            "credentials": "omit",
        }
        assembled = download_target_parallel_ranges(
            target, chunk_size=16384, max_workers=4, allow_loopback_http=True, http_trace=http_trace
        )
        self.assertEqual(assembled, payload)
        statuses = [r["status"] for r in http_trace]
        self.assertIn(503, statuses)
        self.assertEqual(statuses.count(206), 4)

        bad_cr_url = self.store.put_blob("/bad-cr", b"X" * 32, corrupt_content_range=True)
        with self.assertRaises(IntegrityError):
            download_target_parallel_ranges(
                {"mimeType": "application/octet-stream", "size": 32, "url": bad_cr_url, "credentials": "omit"},
                chunk_size=16,
                max_workers=2,
                allow_loopback_http=True,
            )

        record_event(
            "test_08_parallel_range_206_download_and_retry",
            {"chunks": 4, "transient503Retried": True, "httpRequests": len(http_trace), "corruptContentRangeRejected": True},
        )

    def test_09_strict_numeric_bool_and_fallback_hygiene(self) -> None:
        """Boolean-vs-integer size validation (Python bool is int trap) and non-ext client fallback."""
        self.assertFalse(is_strict_nonneg_int(True))
        self.assertFalse(is_strict_nonneg_int(False))
        self.assertFalse(is_strict_nonneg_int(-1))
        self.assertFalse(is_strict_nonneg_int(12.5))
        self.assertTrue(is_strict_nonneg_int(0))

        for bad_size in (True, False, -1, 12.5, "1024"):
            with self.assertRaises(TargetRejectedError):
                validate_download_target(
                    {
                        "mimeType": "application/octet-stream",
                        "size": bad_size,
                        "url": "https://cdn.example.com/x",
                        "credentials": "omit",
                    }
                )

        raw_res = {
            "resultType": "complete",
            "isError": False,
            "content": [{"type": "text", "text": "Exported q3-orders.csv."}],
            "_meta": {
                EXT_ID: {
                    "downloads": [
                        {
                            "name": "q3-orders.csv",
                            "mimeType": "text/csv",
                            "size": 100,
                            "url": "https://cdn.example.com/signed?sig=synthetic",
                            "credentials": "omit",
                        }
                    ]
                }
            },
        }
        self.assertNotIn("sig=synthetic", json.dumps(raw_res["content"]))
        fallback = strip_targets_for_model(raw_res)
        self.assertFalse(fallback.is_error)
        self.assertEqual(fallback.content[0].text, "Exported q3-orders.csv.")
        self.assertIsNone(fallback.meta)

        record_event(
            "test_09_strict_numeric_bool_and_fallback_hygiene",
            {"boolRejectedAsSize": True, "urlAbsentFromContent": True, "fallbackContentPreserved": True},
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
