import re
import secrets
from urllib.parse import urlparse, urljoin, urlencode, parse_qsl, urlunparse

TIMEOUT = 6
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")

SECURITY_HEADERS = [
    ("Content-Security-Policy", "MEDIUM",
     "No Content-Security-Policy header. The browser has no rules about which scripts may run, which makes cross-site scripting easier to exploit.",
     "Add a Content-Security-Policy header, for example: default-src 'self'."),
    ("X-Frame-Options", "MEDIUM",
     "No X-Frame-Options header. Other sites may be able to load this page inside a hidden frame (clickjacking).",
     "Add X-Frame-Options: DENY, or use the CSP directive frame-ancestors 'none'."),
    ("X-Content-Type-Options", "LOW",
     "No X-Content-Type-Options header. Browsers may guess file types, which can turn uploads into scripts.",
     "Add X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "LOW",
     "No Referrer-Policy header. Full page addresses may leak to other sites when users click links.",
     "Add Referrer-Policy: strict-origin-when-cross-origin."),
    ("Permissions-Policy", "LOW",
     "No Permissions-Policy header. Browser features such as camera and location are not restricted.",
     "Add a Permissions-Policy header that disables features you do not use."),
]

SQL_ERRORS = re.compile(
    r"(sqlite3\.OperationalError|unrecognized token|SQL syntax.*MySQL|"
    r"You have an error in your SQL|ORA-\d{5}|PostgreSQL.*ERROR|"
    r"SQLSTATE\[|Unclosed quotation mark|psycopg2\.errors)",
    re.IGNORECASE,
)

SENSITIVE_PATHS = [
    ("/.git/HEAD", "HIGH", "Exposed Git repository",
     "Your source code history may be downloadable by anyone.",
     "Block access to the .git folder in your web server config and remove it from the live site.",
     lambda r: r.text.strip().startswith("ref:")),
    ("/.env", "CRITICAL", "Exposed .env file",
     "A file that normally holds passwords and API keys can be downloaded.",
     "Move secrets outside the web root, block dotfiles, and rotate any exposed keys.",
     lambda r: "=" in r.text and "<html" not in r.text.lower()),
    ("/phpinfo.php", "MEDIUM", "phpinfo page exposed",
     "The page reveals server configuration details useful to attackers.",
     "Delete phpinfo.php from the production server.",
     lambda r: "phpinfo()" in r.text),
    ("/server-status", "LOW", "Server status page exposed",
     "Apache status information is public.",
     "Restrict /server-status to trusted IP addresses.",
     lambda r: "Apache Server Status" in r.text),
]


def finding(severity, title, detail, fix, url=""):
    return {"severity": severity, "title": title, "detail": detail, "fix": fix, "url": url}


def is_local(url):
    return urlparse(url).hostname in LOCAL_HOSTS


def check_headers(resp, url):
    out = []
    for name, severity, detail, fix in SECURITY_HEADERS:
        if name not in resp.headers:
            out.append(finding(severity, "Missing header: " + name, detail, fix, url))
    if url.startswith("https://") and "Strict-Transport-Security" not in resp.headers:
        out.append(finding(
            "MEDIUM", "Missing header: Strict-Transport-Security",
            "Browsers are not told to always use HTTPS for this site.",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.", url))
    return out


def check_disclosure(resp, url):
    out = []
    server = resp.headers.get("Server", "")
    if any(ch.isdigit() for ch in server):
        out.append(finding(
            "LOW", "Server version disclosed",
            "The Server header reveals software and version: " + server,
            "Hide version numbers in your web server configuration.", url))
    powered = resp.headers.get("X-Powered-By")
    if powered:
        out.append(finding(
            "LOW", "Technology disclosed (X-Powered-By)",
            "The X-Powered-By header reveals: " + powered,
            "Remove the X-Powered-By header.", url))
    return out


def check_cookies(resp, url):
    out = []
    try:
        raw_cookies = resp.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        raw_cookies = []
    for cookie in raw_cookies:
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        missing = []
        if "httponly" not in low:
            missing.append("HttpOnly")
        if url.startswith("https://") and "secure" not in low:
            missing.append("Secure")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            severity = "MEDIUM" if "HttpOnly" in missing else "LOW"
            out.append(finding(
                severity, "Cookie '" + name + "' missing flags",
                "Missing: " + ", ".join(missing) + ". Scripts or other sites may be able to read or misuse this cookie.",
                "Set the HttpOnly, Secure and SameSite flags on session cookies.", url))
    return out


def check_transport(url):
    if url.startswith("http://") and not is_local(url):
        return [finding(
            "MEDIUM", "Site served over HTTP",
            "Traffic is not encrypted, so passwords and cookies can be intercepted.",
            "Enable HTTPS and redirect all HTTP traffic to it.", url)]
    return []


def check_sensitive_paths(fetch, base_url):
    out = []
    for path, severity, title, detail, fix, test in SENSITIVE_PATHS:
        resp = fetch(urljoin(base_url, path))
        if resp is not None and resp.status_code == 200 and test(resp):
            out.append(finding(severity, title, detail, fix, urljoin(base_url, path)))
    return out


def check_forms(soup, page_url):
    out = []
    for form in soup.find_all("form"):
        method = (form.get("method") or "get").lower()
        action = urljoin(page_url, form.get("action") or page_url)
        inputs = form.find_all("input")
        if method == "post":
            has_token = any(
                re.search(r"csrf|token|authenticity", i.get("name") or "", re.IGNORECASE)
                for i in inputs)
            if not has_token:
                out.append(finding(
                    "MEDIUM", "POST form without CSRF token",
                    "A form that changes data has no anti-forgery token, so other sites may be able to submit it for a logged-in user.",
                    "Add a per-session CSRF token to every state-changing form (for example Flask-WTF).",
                    action))
        has_password = any((i.get("type") or "").lower() == "password" for i in inputs)
        if has_password and action.startswith("http://") and not is_local(action):
            out.append(finding(
                "HIGH", "Password form submits over HTTP",
                "Passwords are sent without encryption.",
                "Serve the form and its action over HTTPS only.", action))
    return out


def inject(url, param, value):
    parts = urlparse(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query[param] = value
    return urlunparse(parts._replace(query=urlencode(query)))


def collect_targets(pages):
    """Find (url, parameter) pairs we can safely test with GET requests."""
    targets, seen = [], set()

    def add(url, param):
        key = (urlparse(url).path, param)
        if key not in seen:
            seen.add(key)
            targets.append((url, param))

    for page_url, _resp, soup in pages:
        for param, _ in parse_qsl(urlparse(page_url).query, keep_blank_values=True):
            add(page_url, param)
        for form in soup.find_all("form"):
            if (form.get("method") or "get").lower() != "get":
                continue
            action = urljoin(page_url, form.get("action") or page_url)
            fields = {}
            for i in form.find_all("input"):
                kind = (i.get("type") or "text").lower()
                if i.get("name") and kind in ("text", "search", "email", "number", "url"):
                    fields[i.get("name")] = i.get("value") or "test"
            if fields:
                base = action.split("?")[0] + "?" + urlencode(fields)
                for name in fields:
                    add(base, name)
    return targets[:25]


def check_reflected_xss(fetch, targets):
    out = []
    for url, param in targets:
        marker = "ws" + secrets.token_hex(3)
        payload = marker + '"><i>'
        resp = fetch(inject(url, param, payload))
        if resp is not None and payload in resp.text:
            out.append(finding(
                "HIGH", "Reflected XSS in parameter '" + param + "'",
                "Input sent in the '" + param + "' parameter is echoed back as raw HTML, so an attacker could run scripts in a victim's browser.",
                "Escape all user input before putting it in HTML (use template auto-escaping) and add a Content-Security-Policy.",
                urlparse(url).path))
    return out


def check_sqli(fetch, targets):
    out = []
    for url, param in targets:
        current = dict(parse_qsl(urlparse(url).query, keep_blank_values=True)).get(param, "1")
        resp = fetch(inject(url, param, current + "'"))
        if resp is not None and SQL_ERRORS.search(resp.text):
            out.append(finding(
                "HIGH", "Possible SQL injection in parameter '" + param + "'",
                "Adding a single quote to '" + param + "' caused a database error message to appear.",
                "Use parameterized queries (placeholders) for every database call, and never show raw database errors to users.",
                urlparse(url).path))
    return out