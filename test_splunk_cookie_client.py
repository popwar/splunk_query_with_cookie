#!/usr/bin/env python3
"""Unit and in-memory HTTP integration tests for splunk_cookie_client.py."""

from __future__ import annotations

import email.message
import io
import json
import tempfile
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Dict, Tuple

import splunk_cookie_client as scc


VALID_COOKIES = {
    "splunkd_8443": "valid-splunkd-key",
    "session_id_8443": "valid-session-id",
    "splunkweb_csrf_token_8443": "valid-csrf-token",
}


class _MockHTTPResponse(io.BytesIO):
    """Minimal urllib response object supporting read(), iteration, headers, and close()."""

    def __init__(self, body: bytes, status: int = 200, headers: Dict[str, str] | None = None) -> None:
        super().__init__(body)
        self.status = status
        self.code = status
        msg = email.message.Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg


class MockSplunkOpener:
    """In-memory mock of Splunk Web's `/en-US/splunkd/__raw/` proxy."""

    def __init__(self) -> None:
        self.poll_count = 0
        self.deleted_sids = []
        self.last_search_form: Dict[str, str] = {}
        self.last_url: str = ""
        self.force_mode: str | None = None  # None | "redirect" | "html" | "fail_job"
        self.rows = [
            {"_time": "2026-12-03T01:00:00Z", "host": "web-01", "_raw": "ERROR timeout on db"},
            {"_time": "2026-12-03T01:01:00Z", "host": "web-02", "_raw": "WARN retrying request"},
            {"_time": "2026-12-03T01:02:00Z", "host": "web-03", "_raw": "ERROR connection refused"},
            {"_time": "2026-12-03T01:03:00Z", "host": "web-04", "_raw": "INFO recovered"},
            {"_time": "2026-12-03T01:04:00Z", "host": "web-05", "_raw": "ERROR disk full"},
        ]

    @staticmethod
    def _headers_msg(headers: Dict[str, str]) -> email.message.Message:
        msg = email.message.Message()
        for k, v in headers.items():
            msg[k] = v
        return msg

    def _http_error(self, url: str, code: int, body: bytes, headers: Dict[str, str]) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(
            url=url,
            code=code,
            msg=f"HTTP {code}",
            hdrs=self._headers_msg(headers),
            fp=io.BytesIO(body),
        )

    def _json_response(self, payload: dict, status: int = 200) -> _MockHTTPResponse:
        raw = json.dumps(payload).encode("utf-8")
        return _MockHTTPResponse(raw, status=status, headers={"Content-Type": "application/json; charset=utf-8"})

    def open(self, req, timeout=None):
        self.last_url = req.full_url
        method = req.get_method().upper()
        headers = {k.lower(): v for k, v in req.header_items()}

        if self.force_mode == "redirect":
            raise self._http_error(
                req.full_url,
                302,
                b"",
                {"Location": "/en-US/account/login"},
            )
        if self.force_mode == "html":
            return _MockHTTPResponse(
                b"<!DOCTYPE html><html><body>Splunk Login</body></html>",
                status=200,
                headers={"Content-Type": "text/html; charset=utf-8"},
            )

        cookies = scc.parse_cookie_header(headers.get("cookie", ""))
        if (
            cookies.get("splunkd_8443") != VALID_COOKIES["splunkd_8443"]
            or cookies.get("session_id_8443") != VALID_COOKIES["session_id_8443"]
        ):
            raise self._http_error(
                req.full_url,
                401,
                json.dumps({"messages": [{"type": "FATAL", "text": "Unauthorized"}]}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )

        if headers.get("x-requested-with") != "XMLHttpRequest":
            raise self._http_error(
                req.full_url,
                403,
                json.dumps({"messages": [{"type": "ERROR", "text": "Missing X-Requested-With"}]}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )

        if method in ("POST", "PUT", "DELETE"):
            csrf_cookie = cookies.get("splunkweb_csrf_token_8443")
            csrf_header = headers.get("x-splunk-form-key")
            if not csrf_cookie or csrf_header != csrf_cookie:
                raise self._http_error(
                    req.full_url,
                    401,
                    json.dumps({"messages": [{"type": "ERROR", "text": "Invalid form key"}]}).encode("utf-8"),
                    {"Content-Type": "application/json"},
                )

        parsed = urllib.parse.urlparse(req.full_url)
        qs = urllib.parse.parse_qs(parsed.query)

        if method == "GET":
            if parsed.path.endswith("/authentication/current-context"):
                return self._json_response(
                    {"entry": [{"content": {"username": "alice", "roles": ["user", "power"]}}]}
                )

            if parsed.path.endswith("/search/jobs/1700000000.42"):
                self.poll_count += 1
                if self.force_mode == "fail_job":
                    return self._json_response(
                        {
                            "entry": [
                                {
                                    "content": {
                                        "dispatchState": "FAILED",
                                        "isDone": True,
                                        "isFailed": True,
                                        "messages": [{"type": "FATAL", "text": "Invalid SPL syntax"}],
                                    }
                                }
                            ]
                        }
                    )
                is_done = self.poll_count >= 2
                return self._json_response(
                    {
                        "entry": [
                            {
                                "content": {
                                    "dispatchState": "DONE" if is_done else "RUNNING",
                                    "isDone": is_done,
                                    "isFailed": False,
                                    "doneProgress": 1.0 if is_done else 0.5,
                                    "resultCount": len(self.rows) if is_done else 2,
                                }
                            }
                        ]
                    }
                )

            if parsed.path.endswith("/search/jobs/1700000000.42/results"):
                offset = int(qs.get("offset", ["0"])[0])
                count = int(qs.get("count", ["1000"])[0])
                return self._json_response({"results": self.rows[offset : offset + count]})

        if method == "POST":
            body = (req.data or b"").decode("utf-8")
            self.last_search_form = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}

            if parsed.path.endswith("/search/jobs"):
                return self._json_response({"sid": "1700000000.42"}, status=201)

            if parsed.path.endswith("/search/jobs/export"):
                lines = [
                    json.dumps({"preview": True, "result": {"_raw": "SHOULD_BE_SKIPPED"}}),
                    *[json.dumps({"preview": False, "result": row}) for row in self.rows],
                ]
                raw = ("\n".join(lines) + "\n").encode("utf-8")
                return _MockHTTPResponse(raw, status=200, headers={"Content-Type": "application/json; charset=utf-8"})

        if method == "DELETE":
            sid = parsed.path.rsplit("/", 1)[-1]
            self.deleted_sids.append(sid)
            return self._json_response({"messages": [{"type": "INFO", "text": "Deleted"}]})

        raise self._http_error(req.full_url, 404, b'{"error":"not found"}', {"Content-Type": "application/json"})


class TestCookieParsingAndHelpers(unittest.TestCase):
    def test_normalize_spl(self):
        self.assertEqual(scc.normalize_spl("index=main error"), "search index=main error")
        self.assertEqual(scc.normalize_spl("search index=main"), "search index=main")
        self.assertEqual(scc.normalize_spl("SEARCH index=main"), "SEARCH index=main")
        self.assertEqual(scc.normalize_spl("| tstats count where index=main"), "| tstats count where index=main")
        with self.assertRaises(ValueError):
            scc.normalize_spl("   ")

    def test_parse_cookie_header(self):
        hdr = "Cookie: splunkd_8443=abc==; session_id_8443=def; splunkweb_csrf_token_8443=xyz"
        parsed = scc.parse_cookie_header(hdr)
        self.assertEqual(parsed["splunkd_8443"], "abc==")
        self.assertEqual(parsed["session_id_8443"], "def")
        self.assertEqual(parsed["splunkweb_csrf_token_8443"], "xyz")

    def test_load_cookies_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. JSON dict
            dict_file = tmp_path / "dict.json"
            dict_file.write_text(json.dumps(VALID_COOKIES), encoding="utf-8")
            self.assertEqual(scc.load_cookies_from_file(dict_file), VALID_COOKIES)

            # 2. Cookie-Editor JSON list with domain filtering
            list_file = tmp_path / "list.json"
            list_file.write_text(
                json.dumps(
                    [
                        {"name": "splunkd_8443", "value": "v1", "domain": ".splunk.corp.local"},
                        {"name": "other", "value": "v2", "domain": "other.example.com"},
                    ]
                ),
                encoding="utf-8",
            )
            loaded = scc.load_cookies_from_file(list_file, domain_filter="app.splunk.corp.local")
            self.assertEqual(loaded, {"splunkd_8443": "v1"})

            # 3. Netscape cookies.txt including #HttpOnly_
            netscape_file = tmp_path / "cookies.txt"
            netscape_file.write_text(
                "# Netscape HTTP Cookie File\n"
                "#HttpOnly_.splunk.corp.local\tTRUE\t/\tTRUE\t0\tsplunkd_8443\tk1\n"
                "splunk.corp.local\tFALSE\t/\tTRUE\t0\tsplunkweb_csrf_token_8443\tk2\n"
                "unrelated.com\tFALSE\t/\tTRUE\t0\tignored\tk3\n",
                encoding="utf-8",
            )
            loaded_ns = scc.load_cookies_from_file(netscape_file, domain_filter="splunk.corp.local")
            self.assertEqual(
                loaded_ns,
                {"splunkd_8443": "k1", "splunkweb_csrf_token_8443": "k2"},
            )

    def test_write_results_formats(self):
        sample = [
            {"_time": "t1", "host": "h1", "_raw": "line 1"},
            {"_time": "t2", "host": "h2", "_raw": "line 2", "extra": ["a", "b"]},
        ]

        buf = io.StringIO()
        self.assertEqual(scc.write_results(sample, "json", buf), 2)
        self.assertEqual(len(json.loads(buf.getvalue())), 2)

        buf = io.StringIO()
        self.assertEqual(scc.write_results(sample, "jsonl", buf), 2)
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 2)

        buf = io.StringIO()
        self.assertEqual(scc.write_results(sample, "raw", buf), 2)
        self.assertEqual(buf.getvalue().strip().splitlines(), ["line 1", "line 2"])

        buf = io.StringIO()
        self.assertEqual(scc.write_results(sample, "csv", buf), 2)
        csv_lines = buf.getvalue().strip().splitlines()
        self.assertEqual(csv_lines[0], "_time,host,_raw,extra")
        self.assertEqual(len(csv_lines), 3)


class TestSplunkCookieClientIntegration(unittest.TestCase):
    def _make_client(self, cookies: Dict[str, str] = VALID_COOKIES, app: str | None = None) -> Tuple[scc.SplunkCookieClient, MockSplunkOpener]:
        client = scc.SplunkCookieClient("https://splunk.company.com:8443", cookies, app=app)
        opener = MockSplunkOpener()
        client._opener = opener
        return client, opener

    def test_auth_and_paginated_search_job(self):
        client, opener = self._make_client(app="search")
        ctx = client.test_auth()
        self.assertEqual(ctx["username"], "alice")
        self.assertIn("/en-US/splunkd/__raw/servicesNS/-/search/authentication/current-context", opener.last_url)

        rows = client.search(
            "index=main error",
            earliest_time="-1h",
            latest_time="now",
            page_size=2,
            poll_interval=0.0,
        )
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["host"], "web-01")
        self.assertEqual(rows[-1]["host"], "web-05")
        self.assertEqual(opener.last_search_form["search"], "search index=main error")
        self.assertEqual(opener.last_search_form["earliest_time"], "-1h")
        self.assertEqual(opener.deleted_sids, ["1700000000.42"])

    def test_streaming_export_mode(self):
        client, opener = self._make_client()
        rows = list(client.iter_export("| makeresults", limit=3))
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["host"] for r in rows], ["web-01", "web-02", "web-03"])
        self.assertEqual(opener.last_search_form["search"], "| makeresults")

    def test_expired_redirect_and_html_login_detection(self):
        client, opener = self._make_client()

        opener.force_mode = "redirect"
        with self.assertRaises(scc.SplunkAuthError):
            client.test_auth()

        opener.force_mode = "html"
        with self.assertRaises(scc.SplunkAuthError):
            client.test_auth()

    def test_missing_or_bad_csrf_rejected(self):
        bad_cookies = {
            "splunkd_8443": VALID_COOKIES["splunkd_8443"],
            "session_id_8443": VALID_COOKIES["session_id_8443"],
        }
        client, _ = self._make_client(cookies=bad_cookies)
        with self.assertRaises(scc.SplunkAuthError):
            client.create_search_job("index=main")

    def test_invalid_session_cookie_rejected(self):
        bad_cookies = dict(VALID_COOKIES, splunkd_8443="expired-key")
        client, _ = self._make_client(cookies=bad_cookies)
        with self.assertRaises(scc.SplunkAuthError):
            client.test_auth()

    def test_failed_search_job_raises(self):
        client, opener = self._make_client()
        opener.force_mode = "fail_job"
        with self.assertRaises(scc.SplunkSearchError):
            client.search("index=main | badcmd", poll_interval=0.0)


if __name__ == "__main__":
    unittest.main()
