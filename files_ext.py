"""Minimal subset helpers for MCP File Uploads & Downloads extension
(`io.modelcontextprotocol/files`, experimental-ext-file-uploads @ de5d3fb0)
and `ext-tasks` 2026-07-28 `CompletedTask.result` shapes (PR #25).

NOTE (scope): This is a local test subset, NOT a full conformance implementation.
Not covered: full RFC 3339 edge cases, strict base64url alphabet/length checks,
complete WHATWG forbidden-header coverage, IANA special-purpose connect-address
blocking (spec L718-725), Range reuse of expiresAt/credentials/path helpers,
`Targets` rule 5 `form` uploads, TLS/HTTPS, SDK `ClientSession` transport, and
`notifications/tasks`.

Runs on official Python `mcp` SDK 2.4.1 (`mcp==2.4.1`) with stdlib HTTP only.
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import os
import posixpath
import re
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp import types as mcp_types

EXT_ID = "io.modelcontextprotocol/files"

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ALLOWED_DOWNLOAD_KEYS = frozenset(
    {"name", "mimeType", "size", "digest", "url", "path", "headers", "credentials", "expiresAt", "_meta"}
)
_ALLOWED_DIGEST_KEYS = frozenset({"algorithm", "value"})
_FORBIDDEN_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "accept-charset",
        "accept-encoding",
        "access-control-request-headers",
        "access-control-request-method",
        "connection",
        "content-length",
        "date",
        "dnt",
        "expect",
        "host",
        "keep-alive",
        "origin",
        "referer",
        "set-cookie",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "via",
    }
)
_FORBIDDEN_INCLUDE_OR_PATH_HEADERS = frozenset(
    {
        "forwarded",
        "x-original-url",
        "x-rewrite-url",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
    }
)


class FileExtError(ValueError):
    """Raised when a target, capability, or downloaded payload violates the spec."""


class TargetRejectedError(FileExtError):
    pass


class TransferFailedError(FileExtError):
    pass


class IntegrityError(FileExtError):
    pass


class TargetExpiredError(FileExtError):
    pass


def sha256_b64url(data: bytes) -> str:
    """Base64url (no padding) SHA-256 digest per Downloads spec."""
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def is_strict_nonneg_int(value: Any) -> bool:
    """True only for non-negative ints; rejects booleans (Python isinstance(True, int) trap)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def parse_rfc3339(value: str) -> dt.datetime:
    if not isinstance(value, str) or not value:
        raise TargetRejectedError("expiresAt must be a non-empty RFC 3339 string")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = dt.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise TargetRejectedError("expiresAt must include timezone offset")
    return parsed.astimezone(dt.timezone.utc)


def origin_of(url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlsplit(url)
    port = p.port
    if port is None:
        port = 443 if p.scheme == "https" else 80
    return (p.scheme.lower(), (p.hostname or "").lower(), port)


def is_loopback_host(hostname: str | None) -> bool:
    return (hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}


def validate_headers(headers: Any, *, is_path_or_include: bool) -> dict[str, str]:
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise TargetRejectedError("headers must be an object")
    clean: dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise TargetRejectedError("header names and values must be strings")
        if not _HEADER_NAME_RE.match(k) or "\r" in v or "\n" in v or "\x00" in v:
            raise TargetRejectedError(f"invalid RFC 9110 header: {k!r}")
        kl = k.lower()
        if kl in _FORBIDDEN_HEADERS or kl.startswith("proxy-") or kl.startswith("sec-"):
            raise TargetRejectedError(f"forbidden request header: {k}")
        if is_path_or_include and (kl in _FORBIDDEN_INCLUDE_OR_PATH_HEADERS or kl.startswith("x-forwarded-")):
            raise TargetRejectedError(f"header disallowed on path/include target: {k}")
        clean[k] = v
    return clean


def strip_nulls(obj: dict[str, Any]) -> dict[str, Any]:
    """Per Targets section: a member whose value is null is treated as absent."""
    return {k: v for k, v in obj.items() if v is not None}


def validate_download_target(
    raw: dict[str, Any],
    *,
    mcp_endpoint: str | None = None,
    transport: str = "http",
    allow_loopback_http: bool = False,
    allowlist_origins: set[tuple[str, str, int]] | None = None,
) -> dict[str, Any]:
    """Validate a DownloadTarget against Targets rules 1-5 and Downloads fields."""
    if not isinstance(raw, dict):
        raise TargetRejectedError("target must be an object")

    target = strip_nulls(raw)

    unknown = set(target.keys()) - _ALLOWED_DOWNLOAD_KEYS
    if unknown:
        raise TargetRejectedError(f"unknown target member(s): {sorted(unknown)}")

    has_url = "url" in target
    has_path = "path" in target
    if has_url == has_path:
        raise TargetRejectedError("target must have exactly one of url or path")

    mime_type = target.get("mimeType")
    if not isinstance(mime_type, str) or not mime_type:
        raise TargetRejectedError("mimeType must be a non-empty string")

    size = target.get("size")
    if not is_strict_nonneg_int(size):
        raise TargetRejectedError(f"size must be a non-negative integer (got {type(size).__name__}: {size!r})")

    creds = target.get("credentials")
    if creds not in ("omit", "include"):
        raise TargetRejectedError("credentials must be 'omit' or 'include'")

    if "name" in target and not isinstance(target["name"], str):
        raise TargetRejectedError("name must be a string")

    if "digest" in target:
        dg = target["digest"]
        if not isinstance(dg, dict):
            raise TargetRejectedError("digest must be an object")
        dg_clean = strip_nulls(dg)
        if set(dg_clean.keys()) != _ALLOWED_DIGEST_KEYS:
            raise TargetRejectedError("digest must contain exactly algorithm and value")
        if dg_clean["algorithm"] != "sha-256":
            raise TargetRejectedError(f"unsupported digest algorithm: {dg_clean['algorithm']!r}")
        if not isinstance(dg_clean["value"], str) or "=" in dg_clean["value"] or not dg_clean["value"]:
            raise TargetRejectedError("digest value must be unpadded base64url string")

    if "expiresAt" in target:
        parse_rfc3339(target["expiresAt"])

    if transport == "stdio" and (has_path or creds != "omit"):
        raise TargetRejectedError("stdio transport allows only url targets with credentials='omit'")

    if has_url:
        url = target["url"]
        if not isinstance(url, str):
            raise TargetRejectedError("url must be a string")
        parsed = urllib.parse.urlsplit(url)
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise TargetRejectedError("url must not contain userinfo")
        if parsed.scheme.lower() == "https":
            if not parsed.hostname:
                raise TargetRejectedError("https url missing hostname")
        elif parsed.scheme.lower() == "http" and allow_loopback_http and is_loopback_host(parsed.hostname):
            pass
        else:
            raise TargetRejectedError(f"disallowed url scheme/host: {parsed.scheme}://{parsed.hostname}")

        if allowlist_origins is not None and origin_of(url) not in allowlist_origins:
            raise TargetRejectedError(f"target origin not in operator allowlist: {origin_of(url)}")

        if creds == "include":
            if not mcp_endpoint:
                raise TargetRejectedError("credentials='include' requires canonical mcp_endpoint")
            if origin_of(url) != origin_of(mcp_endpoint):
                raise TargetRejectedError("credentials='include' url must match MCP server origin")
    else:
        path = target["path"]
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            raise TargetRejectedError(f"invalid path target: {path!r}")
        segs = path.split("/")[1:]
        if not segs or any(s in ("", ".", "..") or not _SEGMENT_RE.match(s) for s in segs):
            raise TargetRejectedError(f"invalid path segments: {path!r}")
        if not mcp_endpoint:
            raise TargetRejectedError("path target requires mcp_endpoint")
        ep = urllib.parse.urlsplit(mcp_endpoint)
        if ep.scheme.lower() == "http" and not (allow_loopback_http and is_loopback_host(ep.hostname)):
            raise TargetRejectedError("path target over http disallowed without loopback/allowlist")

    validate_headers(target.get("headers"), is_path_or_include=(has_path or creds == "include"))
    return target


def resolve_target_url(target: dict[str, Any], mcp_endpoint: str | None = None) -> str:
    if "url" in target:
        return target["url"]
    if not mcp_endpoint:
        raise TargetRejectedError("mcp_endpoint required to resolve path target")
    ep = urllib.parse.urlsplit(mcp_endpoint)
    base_path = ep.path.rstrip("/")
    joined_path = base_path + target["path"]
    return urllib.parse.urlunsplit((ep.scheme, ep.netloc, joined_path, ep.query, ""))


def safe_basename(untrusted_name: str | None) -> str:
    """Reduce an untrusted name to a safe single filename with no path traversal."""
    if not untrusted_name:
        return "download.bin"
    # Normalize both POSIX and Windows separators.
    normalized = untrusted_name.replace("\\", "/")
    base = posixpath.basename(normalized).strip()
    base = base.replace("\x00", "")
    if not base or base in (".", ".."):
        return "download.bin"
    return base


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Per spec: Clients MUST NOT follow redirects, and MUST treat 3xx as failed transfer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect forbidden ({msg})", headers, fp)


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirectHandler())


def _save_non_executable_no_overwrite(dest_dir: Path, filename: str, data: bytes) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    target_path = dest_dir / safe_basename(filename)
    if target_path.exists():
        raise FileExistsError(f"refusing to overwrite existing file: {target_path.name}")
    fd, tmp_name = tempfile.mkstemp(dir=dest_dir, prefix=".mcp-dl-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp_name, stat.S_IRUSR | stat.S_IWUSR)  # 0o600, no execute bit
        os.link(tmp_name, target_path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return target_path


def download_target_bytes(
    target: dict[str, Any],
    *,
    mcp_endpoint: str | None = None,
    mcp_bearer_token: str | None = None,
    allow_loopback_http: bool = False,
    allowlist_origins: set[tuple[str, str, int]] | None = None,
    now: dt.datetime | None = None,
    accept_gzip: bool = False,
    dest_dir: Path | None = None,
    http_trace: list[dict[str, Any]] | None = None,
) -> tuple[bytes, Path | None]:
    """Fetch a single DownloadTarget enforcing expiry, no-redirect, no-auth-discovery,
    Content-Encoding decoded size abort, and optional SHA-256 digest check.
    """
    t = validate_download_target(
        target,
        mcp_endpoint=mcp_endpoint,
        allow_loopback_http=allow_loopback_http,
        allowlist_origins=allowlist_origins,
    )
    current = now or dt.datetime.now(dt.timezone.utc)
    if "expiresAt" in t:
        exp = parse_rfc3339(t["expiresAt"])
        if current >= exp:
            raise TargetExpiredError(f"target expired at {t['expiresAt']} (now={current.isoformat()})")

    url = resolve_target_url(t, mcp_endpoint)
    req_headers: dict[str, str] = dict(t.get("headers") or {})
    if t["credentials"] == "include" and mcp_bearer_token:
        req_headers["Authorization"] = f"Bearer {mcp_bearer_token}"
    req_headers["Accept-Encoding"] = "gzip" if accept_gzip else "identity"

    req = urllib.request.Request(url, headers=req_headers, method="GET")
    opener = _build_opener()
    try:
        resp = opener.open(req, timeout=10)
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            e.close()
        except Exception:
            pass
        if http_trace is not None:
            http_trace.append({"method": "GET", "path": urllib.parse.urlsplit(url).path, "status": code})
        if 300 <= code < 400:
            raise TransferFailedError(f"redirect {code} rejected per spec") from e
        if code in (401, 403):
            raise TransferFailedError(f"HTTP {code} rejected; auth discovery forbidden") from e
        raise TransferFailedError(f"HTTP {code} transfer failed") from e

    with resp:
        status = resp.status
        content_encoding = (resp.headers.get("Content-Encoding") or "").lower().strip()
        if status != 200:
            raise TransferFailedError(f"unexpected HTTP status {status}")

        expected_size = t["size"]
        raw_buf = bytearray()
        if content_encoding == "gzip":
            # Stream-decompress with hard bound (expected_size + 1) to abort on bomb/overflow.
            import zlib

            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            decoded_buf = bytearray()
            while True:
                chunk = resp.read(1024)
                if not chunk:
                    break
                raw_buf.extend(chunk)
                remaining = (expected_size + 1) - len(decoded_buf)
                out = decompressor.decompress(chunk, max_length=remaining)
                decoded_buf.extend(out)
                if len(decoded_buf) > expected_size:
                    raise IntegrityError(f"decoded bytes exceeded declared size {expected_size}; aborted")
            tail = decompressor.flush()
            decoded_buf.extend(tail)
            if len(decoded_buf) > expected_size:
                raise IntegrityError(f"decoded bytes exceeded declared size {expected_size}; aborted")
            data = bytes(decoded_buf)
        else:
            decoded_buf = bytearray()
            while True:
                chunk = resp.read(1024)
                if not chunk:
                    break
                decoded_buf.extend(chunk)
                if len(decoded_buf) > expected_size:
                    raise IntegrityError(f"received bytes exceeded declared size {expected_size}; aborted")
            data = bytes(decoded_buf)
            raw_buf = decoded_buf

        if http_trace is not None:
            http_trace.append(
                {
                    "method": "GET",
                    "path": urllib.parse.urlsplit(url).path,
                    "status": status,
                    "contentEncoding": content_encoding or "identity",
                    "wireBytes": len(raw_buf),
                    "decodedBytes": len(data),
                }
            )

    if len(data) != expected_size:
        raise IntegrityError(f"size mismatch: got {len(data)}, expected {expected_size}")

    if "digest" in t:
        actual = sha256_b64url(data)
        expected = t["digest"]["value"]
        if actual != expected:
            raise IntegrityError(f"sha-256 digest mismatch: got {actual}, expected {expected}")

    saved = None
    if dest_dir is not None:
        saved = _save_non_executable_no_overwrite(dest_dir, t.get("name"), data)
    return data, saved


def download_target_parallel_ranges(
    target: dict[str, Any],
    *,
    chunk_size: int = 16384,
    max_workers: int = 4,
    max_retries_per_chunk: int = 2,
    allow_loopback_http: bool = False,
    http_trace: list[dict[str, Any]] | None = None,
) -> bytes:
    """Download a target using parallel RFC 9110 Range (206) requests with identity encoding
    and single-chunk retry, then verify total size and SHA-256 digest.
    """
    t = validate_download_target(target, allow_loopback_http=allow_loopback_http)
    total = t["size"]
    url = t["url"]
    ranges = [(s, min(s + chunk_size - 1, total - 1)) for s in range(0, total, chunk_size)]

    def fetch_range(idx_range: tuple[int, tuple[int, int]]) -> tuple[int, bytes]:
        idx, (start, end) = idx_range
        expected_len = end - start + 1
        opener = _build_opener()
        last_err: Exception | None = None
        for attempt in range(1, max_retries_per_chunk + 2):
            hdrs = dict(t.get("headers") or {})
            hdrs["Range"] = f"bytes={start}-{end}"
            hdrs["Accept-Encoding"] = "identity"  # Ranges apply to bytes as sent!
            req = urllib.request.Request(url, headers=hdrs, method="GET")
            try:
                with opener.open(req, timeout=10) as resp:
                    if resp.status != 206:
                        raise TransferFailedError(f"expected 206 Partial Content, got {resp.status}")
                    cr = resp.headers.get("Content-Range", "")
                    expected_cr = f"bytes {start}-{end}/{total}"
                    if cr != expected_cr:
                        raise IntegrityError(f"Content-Range mismatch: got {cr!r}, expected {expected_cr!r}")
                    if (resp.headers.get("Content-Encoding") or "").lower() not in ("", "identity"):
                        raise IntegrityError("unexpected Content-Encoding on Range 206 response")
                    body = resp.read(expected_len + 1)
                    if len(body) != expected_len:
                        raise IntegrityError(f"chunk {idx} size mismatch: {len(body)} != {expected_len}")
                    if http_trace is not None:
                        http_trace.append(
                            {
                                "method": "GET",
                                "path": urllib.parse.urlsplit(url).path,
                                "chunk": idx,
                                "attempt": attempt,
                                "range": f"bytes={start}-{end}",
                                "status": resp.status,
                                "bytes": len(body),
                            }
                        )
                    return idx, body
            except urllib.error.HTTPError as e:
                code = e.code
                try:
                    e.close()
                except Exception:
                    pass
                if http_trace is not None:
                    http_trace.append(
                        {
                            "method": "GET",
                            "path": urllib.parse.urlsplit(url).path,
                            "chunk": idx,
                            "attempt": attempt,
                            "range": f"bytes={start}-{end}",
                            "status": code,
                        }
                    )
                last_err = e
                if code in (500, 502, 503, 504) and attempt <= max_retries_per_chunk:
                    continue
                raise TransferFailedError(f"chunk {idx} failed with HTTP {code}") from e
        raise TransferFailedError(f"chunk {idx} exhausted retries: {last_err}")

    parts: dict[int, bytes] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(fetch_range, (i, r)) for i, r in enumerate(ranges)]
        for fut in concurrent.futures.as_completed(futures):
            idx, body = fut.result()
            parts[idx] = body

    assembled = b"".join(parts[i] for i in range(len(ranges)))
    if len(assembled) != total:
        raise IntegrityError(f"assembled size mismatch: {len(assembled)} != {total}")
    if "digest" in t and sha256_b64url(assembled) != t["digest"]["value"]:
        raise IntegrityError("assembled sha-256 digest mismatch")
    return assembled


def strip_targets_for_model(call_tool_result: dict[str, Any]) -> mcp_types.CallToolResult:
    """Validate result as official mcp.types.CallToolResult and strip files _meta before model sees it."""
    parsed = mcp_types.CallToolResult.model_validate(call_tool_result)
    clean_meta = dict(parsed.meta or {})
    clean_meta.pop(EXT_ID, None)
    return parsed.model_copy(update={"meta": clean_meta or None})


def validate_ext_tasks_2026_get_task_result(obj: dict[str, Any]) -> None:
    """Validate a subset of `ext-tasks` schema/2026-07-28 `GetTaskResult`.

    Required fields per `source_ro/ext_tasks_schema_20260728.ts`:
    - `resultType`: "complete"
    - `taskId`, `createdAt`, `lastUpdatedAt`: strings
    - `status`: one of working | input_required | completed | failed | cancelled
    - `ttlMs`: integer milliseconds or null (NOT legacy `ttl`)
    - optional `pollIntervalMs`: integer milliseconds (NOT legacy `pollInterval`)
    - `result`: object when `status == "completed"`
    """
    if not isinstance(obj, dict):
        raise FileExtError("GetTaskResult must be an object")
    if "ttl" in obj or "pollInterval" in obj:
        raise FileExtError("legacy 2025-11-25 fields (ttl/pollInterval) are not part of ext-tasks 2026-07-28")
    if obj.get("resultType") != "complete":
        raise FileExtError(f"GetTaskResult.resultType must be 'complete', got {obj.get('resultType')!r}")
    for key in ("taskId", "createdAt", "lastUpdatedAt"):
        if not isinstance(obj.get(key), str) or not obj.get(key):
            raise FileExtError(f"GetTaskResult.{key} must be a non-empty string")
    status = obj.get("status")
    if status not in ("working", "input_required", "completed", "failed", "cancelled"):
        raise FileExtError(f"invalid task status: {status!r}")
    if "ttlMs" not in obj:
        raise FileExtError("GetTaskResult.ttlMs is required in ext-tasks 2026-07-28")
    ttl_ms = obj["ttlMs"]
    if ttl_ms is not None and not is_strict_nonneg_int(ttl_ms):
        raise FileExtError(f"GetTaskResult.ttlMs must be non-negative int or null, got {ttl_ms!r}")
    if "pollIntervalMs" in obj and not is_strict_nonneg_int(obj["pollIntervalMs"]):
        raise FileExtError(f"GetTaskResult.pollIntervalMs must be non-negative int, got {obj['pollIntervalMs']!r}")
    if status == "completed" and not isinstance(obj.get("result"), dict):
        raise FileExtError("CompletedTask.result must be an object")


def extract_downloads_from_task_get(task_get_response: dict[str, Any]) -> tuple[mcp_types.CallToolResult, list[dict[str, Any]]]:
    """Extract tool result and DownloadTarget list from an ext-tasks 2026-07-28 `tasks/get` response.

    Note: official Python `mcp` SDK 2.4.1's `GetTaskResult` explicitly targets
    2025-11-25 only (expects legacy `ttl`, rejects valid `ttlMs` objects, and
    drops `result`/`resultType` on mixed objects). Validating `task["result"]`
    directly as `CallToolResult` only parses the inner tool result — it does not
    implement the full 2026-07-28 task protocol or lifecycle.
    """
    validate_ext_tasks_2026_get_task_result(task_get_response)
    if task_get_response.get("status") != "completed":
        return (
            mcp_types.CallToolResult(content=[]),
            [],
        )
    inner = task_get_response.get("result")
    assert isinstance(inner, dict)
    call_result = mcp_types.CallToolResult.model_validate(inner)
    ext_meta = (call_result.meta or {}).get(EXT_ID) or {}
    downloads = list(ext_meta.get("downloads") or [])
    return call_result, downloads
