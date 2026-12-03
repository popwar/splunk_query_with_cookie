#!/usr/bin/env python3
"""Query Splunk logs using Splunk Web browser session cookies.

This script connects to Splunk Web's internal splunkd proxy endpoint
(`/en-US/splunkd/__raw/...`) using your authenticated browser cookies
(e.g., `splunkd_8443`, `session_id_8443`, `splunkweb_csrf_token_8443`),
without requiring a separate Splunk REST API token.

Uses only the Python standard library (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple


class SplunkError(Exception):
    """Base exception for Splunk client errors."""


class SplunkAuthError(SplunkError):
    """Raised when session cookies are missing, expired, or rejected."""


class SplunkSearchError(SplunkError):
    """Raised when a Splunk search job fails or returns an API error."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent silent redirects to SSO/login pages so auth expiry is caught cleanly."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_spl(query: str) -> str:
    """Ensure an SPL query starts with `search ` or a leading pipe `|`."""
    stripped = query.strip()
    if not stripped:
        raise ValueError("SPL query must not be empty.")
    if stripped.startswith("|") or re.match(r"^search(\s|$)", stripped, re.IGNORECASE):
        return stripped
    return f"search {stripped}"


def parse_cookie_header(header_value: str) -> Dict[str, str]:
    """Parse a raw HTTP Cookie header string into a dict."""
    cookies: Dict[str, str] = {}
    cleaned = header_value.strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    for part in cleaned.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        value = value.strip()
        if name:
            cookies[name] = value
    return cookies


def parse_netscape_cookies(text: str, domain_filter: Optional[str] = None) -> Dict[str, str]:
    """Parse a Netscape HTTP Cookie File (`cookies.txt`) into a dict.

    If `domain_filter` is provided (e.g. `splunk.example.com`), only cookies
    whose domain matches `domain_filter` are included.
    """
    cookies: Dict[str, str] = {}
    norm_host = domain_filter.lower().lstrip(".") if domain_filter else None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Some exporters prefix HttpOnly cookies with `#HttpOnly_`
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_") :]
        elif line.startswith("#"):
            continue

        parts = line.split("\t")
        if len(parts) < 7:
            continue

        cookie_domain = parts[0].strip().lower().lstrip(".")
        name = parts[5].strip()
        value = parts[6].strip()

        if norm_host and not (
            norm_host == cookie_domain or norm_host.endswith("." + cookie_domain)
        ):
            continue

        if name:
            cookies[name] = value

    return cookies


def load_cookies_from_file(
    file_path: str | Path,
    domain_filter: Optional[str] = None,
) -> Dict[str, str]:
    """Load cookies from JSON dict, Cookie-Editor JSON list, Netscape cookies.txt, or raw header."""
    path = Path(file_path)
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"Cookie file is empty: {path}")

    # 1. Try JSON (either {"name": "value"} or [{"name": ..., "value": ..., "domain": ...}])
    if text.startswith("{") or text.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in cookie file {path}: {exc}") from exc

        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if v is not None}

        if isinstance(data, list):
            cookies: Dict[str, str] = {}
            norm_host = domain_filter.lower().lstrip(".") if domain_filter else None
            for item in data:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                value = item.get("value")
                if not name or value is None:
                    continue
                cookie_domain = str(item.get("domain", "")).lower().lstrip(".")
                if norm_host and cookie_domain and not (
                    norm_host == cookie_domain or norm_host.endswith("." + cookie_domain)
                ):
                    continue
                cookies[str(name)] = str(value)
            return cookies

        raise ValueError(f"Unsupported JSON structure in cookie file: {path}")

    # 2. Try Netscape cookies.txt format (tab-separated, 7 columns)
    if "\t" in text:
        parsed = parse_netscape_cookies(text, domain_filter=domain_filter)
        if parsed:
            return parsed

    # 3. Fallback: raw `Cookie:` header string
    parsed = parse_cookie_header(text)
    if parsed:
        return parsed

    raise ValueError(f"Could not parse cookies from {path}")


def detect_csrf_token(cookies: Dict[str, str], port: Optional[int] = None) -> Optional[str]:
    """Extract `splunkweb_csrf_token_<port>` from loaded cookies."""
    if port is not None:
        exact_key = f"splunkweb_csrf_token_{port}"
        if exact_key in cookies and cookies[exact_key]:
            return cookies[exact_key]

    for name, value in cookies.items():
        if name.startswith("splunkweb_csrf_token_") and value:
            return value
    return None


class SplunkCookieClient:
    """Client for querying Splunk through Splunk Web's `/splunkd/__raw/` proxy."""

    def __init__(
        self,
        base_url: str,
        cookies: Dict[str, str],
        *,
        locale: str = "en-US",
        app: Optional[str] = None,
        owner: str = "-",
        verify_ssl: bool = True,
        ca_bundle: Optional[str] = None,
        timeout: float = 60.0,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(
                f"Invalid base_url '{base_url}'. Expected e.g. 'https://splunk.company.com:8443'."
            )

        self.base_url = f"{parsed.scheme}://{parsed.netloc}"
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.locale = locale.strip("/") or "en-US"
        self.app = app.strip("/") if app else None
        self.owner = owner.strip("/") or "-"
        self.timeout = timeout
        self.cookies = dict(cookies)

        if not self.cookies:
            raise SplunkAuthError("No cookies provided.")

        self.csrf_token = detect_csrf_token(self.cookies, port=self.port)
        self._opener = self._build_opener(verify_ssl=verify_ssl, ca_bundle=ca_bundle)

    @staticmethod
    def _build_opener(verify_ssl: bool, ca_bundle: Optional[str]) -> urllib.request.OpenerDirector:
        handlers: List[Any] = [_NoRedirectHandler()]
        if not verify_ssl:
            ctx = ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        elif ca_bundle:
            ctx = ssl.create_default_context(cafile=ca_bundle)
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        return urllib.request.build_opener(*handlers)

    @property
    def _service_prefix(self) -> str:
        if self.app:
            return f"servicesNS/{urllib.parse.quote(self.owner, safe='')}/{urllib.parse.quote(self.app, safe='')}"
        return "services"

    def _endpoint_url(self, path: str, query_params: Optional[Dict[str, Any]] = None) -> str:
        clean_path = path.lstrip("/")
        url = f"{self.base_url}/{self.locale}/splunkd/__raw/{self._service_prefix}/{clean_path}"
        if query_params:
            encoded = urllib.parse.urlencode(
                {k: v for k, v in query_params.items() if v is not None},
                doseq=True,
            )
            if encoded:
                url = f"{url}?{encoded}"
        return url

    def _build_headers(self, method: str, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        cookie_header = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        headers: Dict[str, str] = {
            "Cookie": cookie_header,
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"{self.base_url}/{self.locale}/app/{self.app or 'search'}/search",
            "Origin": self.base_url,
        }
        if self.csrf_token:
            headers["X-Splunk-Form-Key"] = self.csrf_token
        elif method.upper() in ("POST", "PUT", "DELETE"):
            raise SplunkAuthError(
                "Missing CSRF token cookie (e.g. `splunkweb_csrf_token_8443`). "
                "Splunk Web requires `X-Splunk-Form-Key` for POST/DELETE requests."
            )
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        query_params: Optional[Dict[str, Any]] = None,
        form_data: Optional[Dict[str, Any]] = None,
        stream: bool = False,
    ) -> Any:
        url = self._endpoint_url(path, query_params=query_params)
        body_bytes: Optional[bytes] = None
        extra_headers: Dict[str, str] = {}

        if form_data is not None:
            filtered = {k: v for k, v in form_data.items() if v is not None}
            body_bytes = urllib.parse.urlencode(filtered, doseq=True).encode("utf-8")
            extra_headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"

        headers = self._build_headers(method, extra_headers=extra_headers)
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())

        try:
            resp = self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            status = exc.code
            location = exc.headers.get("Location", "") if exc.headers else ""
            raw_err = ""
            try:
                raw_err = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            if status in (301, 302, 303, 307, 308):
                raise SplunkAuthError(
                    f"HTTP {status} redirect to '{location}'. "
                    "Your Splunk/SSO session cookies have likely expired; please re-export them from your browser."
                ) from exc
            if status in (401, 403):
                raise SplunkAuthError(
                    f"HTTP {status} authentication/CSRF failure. "
                    "Check that `splunkd_<port>`, `session_id_<port>`, and `splunkweb_csrf_token_<port>` "
                    f"are current and valid. Server response: {raw_err[:500]}"
                ) from exc
            raise SplunkSearchError(
                f"Splunk API returned HTTP {status}: {raw_err[:1000]}"
            ) from exc
        except urllib.error.URLError as exc:
            raise SplunkError(f"Failed to connect to {self.base_url}: {exc.reason}") from exc

        if stream:
            return resp

        try:
            content_type = resp.headers.get("Content-Type", "")
            raw_body = resp.read().decode("utf-8", errors="replace")
        finally:
            resp.close()

        if "text/html" in content_type.lower() or raw_body.lstrip().startswith("<!DOCTYPE") or raw_body.lstrip().startswith("<html"):
            raise SplunkAuthError(
                "Received HTML instead of JSON (likely a Splunk or SSO login page). "
                "Your session cookies may have expired or require additional SSO cookies."
            )

        if not raw_body.strip():
            return {}

        try:
            return json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise SplunkSearchError(
                f"Expected JSON from Splunk but got: {raw_body[:500]}"
            ) from exc

    def test_auth(self) -> Dict[str, Any]:
        """Verify that the cookies authenticate successfully by fetching current user context."""
        data = self._request("GET", "authentication/current-context", query_params={"output_mode": "json"})
        entries = data.get("entry") or []
        if not entries:
            raise SplunkAuthError("Authentication check returned no user context.")
        return entries[0].get("content", {})

    def create_search_job(
        self,
        query: str,
        *,
        earliest_time: Optional[str] = None,
        latest_time: Optional[str] = None,
        status_buckets: int = 0,
        max_time: Optional[int] = None,
        extra_params: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Create an asynchronous Splunk search job and return its `sid`."""
        payload: Dict[str, Any] = {
            "search": normalize_spl(query),
            "output_mode": "json",
            "exec_mode": "normal",
            "status_buckets": status_buckets,
        }
        if earliest_time:
            payload["earliest_time"] = earliest_time
        if latest_time:
            payload["latest_time"] = latest_time
        if max_time is not None:
            payload["max_time"] = max_time
        if extra_params:
            payload.update(extra_params)

        data = self._request("POST", "search/jobs", form_data=payload)
        sid = data.get("sid")
        if not sid:
            messages = data.get("messages")
            raise SplunkSearchError(f"Failed to create search job (no SID returned). Details: {messages or data}")
        return str(sid)

    def get_job_status(self, sid: str) -> Dict[str, Any]:
        """Retrieve status metadata for an existing search job."""
        data = self._request(
            "GET",
            f"search/jobs/{urllib.parse.quote(sid, safe='')}",
            query_params={"output_mode": "json"},
        )
        entries = data.get("entry") or []
        if not entries:
            raise SplunkSearchError(f"Job '{sid}' status response contained no entry.")
        return entries[0].get("content", {})

    def wait_for_job(
        self,
        sid: str,
        *,
        poll_interval: float = 1.0,
        max_wait: Optional[float] = None,
        progress_callback=None,
    ) -> Dict[str, Any]:
        """Poll a search job until it completes or fails."""
        start = time.monotonic()
        while True:
            status = self.get_job_status(sid)
            if progress_callback:
                progress_callback(status)

            if status.get("isFailed"):
                messages = status.get("messages") or []
                raise SplunkSearchError(f"Search job '{sid}' failed: {messages}")

            if status.get("isDone"):
                return status

            if max_wait is not None and (time.monotonic() - start) >= max_wait:
                raise SplunkSearchError(f"Timed out waiting for search job '{sid}' after {max_wait}s.")

            time.sleep(poll_interval)

    def iter_job_results(
        self,
        sid: str,
        *,
        endpoint: str = "results",
        page_size: int = 1000,
        limit: Optional[int] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Yield result records from a completed search job using pagination."""
        if endpoint not in ("results", "events"):
            raise ValueError("endpoint must be 'results' or 'events'.")
        if page_size <= 0:
            raise ValueError("page_size must be positive.")

        offset = 0
        yielded = 0
        encoded_sid = urllib.parse.quote(sid, safe="")

        while True:
            fetch_count = page_size
            if limit is not None:
                remaining = limit - yielded
                if remaining <= 0:
                    break
                fetch_count = min(fetch_count, remaining)

            data = self._request(
                "GET",
                f"search/jobs/{encoded_sid}/{endpoint}",
                query_params={
                    "output_mode": "json",
                    "count": fetch_count,
                    "offset": offset,
                },
            )
            batch = data.get("results") or []
            if not batch:
                break

            for row in batch:
                yield row
                yielded += 1
                if limit is not None and yielded >= limit:
                    return

            if len(batch) < fetch_count:
                break
            offset += len(batch)

    def delete_job(self, sid: str) -> None:
        """Delete a search job on Splunk to free server resources."""
        encoded_sid = urllib.parse.quote(sid, safe="")
        try:
            self._request("DELETE", f"search/jobs/{encoded_sid}", query_params={"output_mode": "json"})
        except SplunkError:
            # Best-effort cleanup; ignore if the job already expired or user lacks delete permission.
            pass

    def search(
        self,
        query: str,
        *,
        earliest_time: Optional[str] = None,
        latest_time: Optional[str] = None,
        endpoint: str = "results",
        page_size: int = 1000,
        limit: Optional[int] = None,
        poll_interval: float = 1.0,
        max_wait: Optional[float] = None,
        keep_job: bool = False,
        progress_callback=None,
    ) -> List[Dict[str, Any]]:
        """Run a full search job (create -> wait -> paginate results -> cleanup)."""
        sid = self.create_search_job(
            query,
            earliest_time=earliest_time,
            latest_time=latest_time,
        )
        try:
            self.wait_for_job(
                sid,
                poll_interval=poll_interval,
                max_wait=max_wait,
                progress_callback=progress_callback,
            )
            return list(
                self.iter_job_results(
                    sid,
                    endpoint=endpoint,
                    page_size=page_size,
                    limit=limit,
                )
            )
        finally:
            if not keep_job:
                self.delete_job(sid)

    def iter_export(
        self,
        query: str,
        *,
        earliest_time: Optional[str] = None,
        latest_time: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Stream search results via `/search/jobs/export` (avoids the 50k `maxresultrows` cap)."""
        payload: Dict[str, Any] = {
            "search": normalize_spl(query),
            "output_mode": "json",
        }
        if earliest_time:
            payload["earliest_time"] = earliest_time
        if latest_time:
            payload["latest_time"] = latest_time

        resp = self._request("POST", "search/jobs/export", form_data=payload, stream=True)
        yielded = 0
        try:
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" in content_type.lower():
                raise SplunkAuthError(
                    "Received HTML from export endpoint (likely a login page). "
                    "Your session cookies may have expired."
                )

            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if line.startswith("<!DOCTYPE") or line.startswith("<html"):
                    raise SplunkAuthError(
                        "Received HTML login page instead of NDJSON export stream."
                    )
                obj = json.loads(line)
                # Export stream can emit preview chunks; skip preview rows.
                if obj.get("preview") is True:
                    continue
                if "result" in obj and isinstance(obj["result"], dict):
                    yield obj["result"]
                    yielded += 1
                    if limit is not None and yielded >= limit:
                        return
        finally:
            resp.close()


def write_results(
    rows: Iterable[Dict[str, Any]],
    output_format: str,
    out_stream: io.TextIOBase,
) -> int:
    """Write query results in `json`, `jsonl`, `csv`, or `raw` format."""
    count = 0

    if output_format == "jsonl":
        for row in rows:
            out_stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            count += 1
        return count

    if output_format == "raw":
        for row in rows:
            raw_val = row.get("_raw")
            if raw_val is None:
                out_stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            else:
                out_stream.write(str(raw_val) + "\n")
            count += 1
        return count

    materialized = list(rows)
    count = len(materialized)

    if output_format == "json":
        json.dump(materialized, out_stream, ensure_ascii=False, indent=2)
        out_stream.write("\n")
        return count

    if output_format == "csv":
        if not materialized:
            return 0
        fieldnames: List[str] = []
        seen = set()
        for row in materialized:
            for key in row.keys():
                if key not in seen:
                    seen.add(key)
                    fieldnames.append(key)
        writer = csv.DictWriter(out_stream, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in materialized:
            flat_row = {
                k: (json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v)
                for k, v in row.items()
            }
            writer.writerow(flat_row)
        return count

    raise ValueError(f"Unsupported output format: {output_format}")


def _resolve_cookies(args: argparse.Namespace, host: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}

    if args.cookies_file:
        cookies.update(load_cookies_from_file(args.cookies_file, domain_filter=host if not args.no_domain_filter else None))

    env_cookie_header = os.environ.get("SPLUNK_COOKIE_HEADER")
    if env_cookie_header:
        cookies.update(parse_cookie_header(env_cookie_header))

    if args.cookie_header:
        cookies.update(parse_cookie_header(args.cookie_header))

    # Optional individual cookie flags (convenient for quick tests)
    port_suffix = args.cookie_port
    if args.splunkd_cookie:
        cookies[f"splunkd_{port_suffix}"] = args.splunkd_cookie
    if args.session_id_cookie:
        cookies[f"session_id_{port_suffix}"] = args.session_id_cookie
    if args.csrf_token_cookie:
        cookies[f"splunkweb_csrf_token_{port_suffix}"] = args.csrf_token_cookie

    return cookies


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Query Splunk logs using Splunk Web session cookies."
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("SPLUNK_URL"),
        required=not bool(os.environ.get("SPLUNK_URL")),
        help="Splunk Web base URL, e.g. https://splunk.company.com:8443 (or set SPLUNK_URL).",
    )
    parser.add_argument(
        "--cookies-file",
        default=os.environ.get("SPLUNK_COOKIES_FILE"),
        help="Path to cookies file (JSON dict, Cookie-Editor JSON array, Netscape cookies.txt, or raw header).",
    )
    parser.add_argument(
        "--cookie-header",
        help="Raw HTTP Cookie header string (or set SPLUNK_COOKIE_HEADER env var).",
    )
    parser.add_argument("--splunkd-cookie", help="Value of splunkd_<port> cookie.")
    parser.add_argument("--session-id-cookie", help="Value of session_id_<port> cookie.")
    parser.add_argument("--csrf-token-cookie", help="Value of splunkweb_csrf_token_<port> cookie.")
    parser.add_argument(
        "--cookie-port",
        type=int,
        default=8443,
        help="Port suffix used with --splunkd-cookie / --session-id-cookie / --csrf-token-cookie (default: 8443).",
    )
    parser.add_argument(
        "--no-domain-filter",
        action="store_true",
        help="Do not filter cookies by hostname when reading cookies.txt or Cookie-Editor JSON.",
    )
    parser.add_argument(
        "--test-auth",
        action="store_true",
        help="Only verify that the cookies authenticate successfully, then exit.",
    )
    parser.add_argument(
        "-q",
        "--query",
        help="SPL query string (e.g. 'index=main error | head 20').",
    )
    parser.add_argument(
        "--query-file",
        help="Read the SPL query from a text file instead of --query.",
    )
    parser.add_argument(
        "--earliest",
        default="-24h@h",
        help="Splunk earliest_time modifier (default: -24h@h). Pass '' to omit.",
    )
    parser.add_argument(
        "--latest",
        default="now",
        help="Splunk latest_time modifier (default: now). Pass '' to omit.",
    )
    parser.add_argument(
        "--mode",
        choices=("job", "export"),
        default="job",
        help="'job' (default, async create/poll/paginate) or 'export' (streaming, no 50k cap).",
    )
    parser.add_argument(
        "--endpoint",
        choices=("results", "events"),
        default="results",
        help="For --mode job, fetch from /results (default) or /events.",
    )
    parser.add_argument("--app", help="Optional Splunk app namespace (e.g. search).")
    parser.add_argument("--owner", default="-", help="Optional Splunk owner namespace (default: -).")
    parser.add_argument("--locale", default="en-US", help="Splunk Web locale prefix (default: en-US).")
    parser.add_argument("--page-size", type=int, default=1000, help="Results per page in job mode (default: 1000).")
    parser.add_argument("--limit", type=int, help="Maximum number of rows to retrieve.")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Seconds between job status polls (default: 1.0).")
    parser.add_argument("--max-wait", type=float, default=300.0, help="Max seconds to wait for job completion (default: 300).")
    parser.add_argument("--timeout", type=float, default=60.0, help="HTTP request timeout in seconds (default: 60).")
    parser.add_argument("--keep-job", action="store_true", help="Do not delete the Splunk search job after fetching results.")
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "jsonl", "csv", "raw"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument("-o", "--output", help="Write output to file instead of stdout.")
    parser.add_argument("--ca-bundle", help="Path to corporate CA certificate bundle (.pem/.crt).")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (use only if corporate CA bundle is unavailable).",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress progress messages on stderr.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    parsed_url = urllib.parse.urlparse(args.url)
    host = parsed_url.hostname or ""

    try:
        cookies = _resolve_cookies(args, host=host)
        client = SplunkCookieClient(
            base_url=args.url,
            cookies=cookies,
            locale=args.locale,
            app=args.app,
            owner=args.owner,
            verify_ssl=not args.insecure,
            ca_bundle=args.ca_bundle,
            timeout=args.timeout,
        )

        if args.test_auth:
            ctx = client.test_auth()
            username = ctx.get("username", "unknown")
            roles = ctx.get("roles", [])
            print(json.dumps({"authenticated": True, "username": username, "roles": roles}, indent=2))
            return 0

        query = args.query
        if args.query_file:
            query = Path(args.query_file).read_text(encoding="utf-8")
        if not query or not query.strip():
            parser.error("Provide an SPL query via --query / --query-file, or use --test-auth.")

        earliest = args.earliest if args.earliest != "" else None
        latest = args.latest if args.latest != "" else None

        def on_progress(status: Dict[str, Any]) -> None:
            if args.quiet:
                return
            state = status.get("dispatchState", "UNKNOWN")
            pct = float(status.get("doneProgress", 0.0)) * 100.0
            results_so_far = status.get("resultCount", 0)
            print(
                f"\r[Splunk] state={state} progress={pct:5.1f}% results={results_so_far}",
                end="",
                file=sys.stderr,
                flush=True,
            )

        if args.mode == "export":
            rows_iter: Iterable[Dict[str, Any]] = client.iter_export(
                query,
                earliest_time=earliest,
                latest_time=latest,
                limit=args.limit,
            )
        else:
            rows_iter = client.search(
                query,
                earliest_time=earliest,
                latest_time=latest,
                endpoint=args.endpoint,
                page_size=args.page_size,
                limit=args.limit,
                poll_interval=args.poll_interval,
                max_wait=args.max_wait,
                keep_job=args.keep_job,
                progress_callback=on_progress,
            )
            if not args.quiet:
                print("", file=sys.stderr)

        if args.output:
            out_path = Path(args.output)
            with out_path.open("w", encoding="utf-8", newline="") as fh:
                total = write_results(rows_iter, args.output_format, fh)
            if not args.quiet:
                print(f"[Splunk] Wrote {total} rows to {out_path}", file=sys.stderr)
        else:
            total = write_results(rows_iter, args.output_format, sys.stdout)
            if not args.quiet:
                print(f"[Splunk] Retrieved {total} rows.", file=sys.stderr)

        return 0
    except SplunkError as exc:
        print(f"[Error] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[Splunk] Cancelled by user.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
