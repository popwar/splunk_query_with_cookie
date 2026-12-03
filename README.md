# Splunk Cookie Client

A zero-dependency Python 3 client and CLI for querying Splunk logs using Splunk Web session cookies (`splunkd_8443`, `session_id_8443`, `splunkweb_csrf_token_8443`) when Splunk REST API tokens are not available.

## How It Works

Splunk Web proxies authenticated requests to `splunkd` under `/<locale>/splunkd/__raw/...` (for example `/en-US/splunkd/__raw/services/search/jobs`).

To authenticate through this proxy, the script sends:
- Your session cookies (`splunkd_<port>`, `session_id_<port>`, `splunkweb_csrf_token_<port>`, plus any reverse-proxy/SSO cookies if present in your cookie export)
- `X-Splunk-Form-Key: <splunkweb_csrf_token_<port>>` (required by Splunk Web's CSRF protection for `POST`/`DELETE`)
- `X-Requested-With: XMLHttpRequest`

## Quick Start

### 1. Prepare Your Cookies

Copy `cookies.example.json` to `cookies.json` and fill in your cookie values from your browser, **or** export directly using a browser extension:
- **JSON key-value object** (`cookies.json`, like `cookies.example.json`)
- **Cookie-Editor / EditThisCookie JSON array** (`[{"name": ..., "value": ..., "domain": ...}]`)
- **Netscape `cookies.txt`** (e.g. from "Get cookies.txt LOCALLY")
- **Raw `Cookie` header** via `--cookie-header` or `SPLUNK_COOKIE_HEADER`

> **Tip:** If your company puts Splunk behind SSO or a load balancer (Okta, SAML, F5, AWS ALB, etc.), exporting **all** cookies for the Splunk domain (`cookies.txt` or Cookie-Editor JSON) is usually more reliable than copying only the three Splunk cookies.

### 2. Verify Authentication

```powershell
python splunk_cookie_client.py `
  --url https://splunk.company.com:8443 `
  --cookies-file cookies.json `
  --test-auth
```

### 3. Run a Search Query

```powershell
# Default: async search job -> poll -> paginated JSON output
python splunk_cookie_client.py `
  --url https://splunk.company.com:8443 `
  --cookies-file cookies.json `
  --query "index=main error | head 50" `
  --earliest "-4h" `
  --latest "now" `
  --format json `
  --output results.json

# Export raw log lines
python splunk_cookie_client.py `
  --url https://splunk.company.com:8443 `
  --cookies-file cookies.json `
  --query "index=app_logs level=ERROR" `
  --format raw `
  --limit 200

# Streaming export mode (avoids Splunk's 50,000 maxresultrows job cap)
python splunk_cookie_client.py `
  --url https://splunk.company.com:8443 `
  --cookies-file cookies.json `
  --mode export `
  --query "index=app_logs | stats count by host" `
  --format csv `
  --output host_counts.csv
```

### Corporate TLS Certificates

If your Splunk server uses an internal corporate CA, pass `--ca-bundle path/to/corp-ca.pem` (recommended). Only use `--insecure` as a last resort for troubleshooting.

## Using as a Python Module

```python
from splunk_cookie_client import SplunkCookieClient, load_cookies_from_file

cookies = load_cookies_from_file("cookies.json")
client = SplunkCookieClient(
    base_url="https://splunk.company.com:8443",
    cookies=cookies,
    app="search",  # optional: use app-scoped saved fields/macros
)

print(client.test_auth())

rows = client.search(
    "index=main error | head 20",
    earliest_time="-1h",
    latest_time="now",
)
for row in rows:
    print(row.get("_time"), row.get("_raw"))
```

## Notes & Security

- **Session expiration:** Splunk Web cookies expire after inactivity or session timeout. If you see an authentication/redirect error, refresh Splunk Web in your browser and re-export the cookies.
- **Keep cookies private:** Treat exported cookies like passwords. Never commit `cookies.json` or `cookies.txt` to version control (they are listed in `.gitignore`).
- **Company policy:** Make sure automated querying via Splunk Web complies with your organization's acceptable-use policy and be mindful of search load/rate limits.
