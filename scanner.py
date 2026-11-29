import random
import string
from collections import deque
from urllib.parse import urlparse, urljoin, urldefrag

import requests
from bs4 import BeautifulSoup

import checks
from checks import TIMEOUT

MAX_PAGES = 12
USER_AGENT = "WebScan/1.0 (educational security scanner)"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2}


def grade(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


class Scanner:
    def __init__(self, start_url):
        self.start_url = start_url
        self.host = urlparse(start_url).netloc
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        self.requests_made = 0

    def fetch(self, url):
        """GET a URL and follow up to 3 redirects, but never leave the target host."""
        for _ in range(4):
            if urlparse(url).netloc != self.host:
                return None
            try:
                resp = self.session.get(url, timeout=TIMEOUT, allow_redirects=False)
            except requests.RequestException:
                return None
            self.requests_made += 1
            location = resp.headers.get("Location")
            if resp.status_code in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                continue
            return resp
        return None

    def crawl(self):
        pages = []
        queue = deque([self.start_url])
        seen = {self.start_url}
        while queue and len(pages) < MAX_PAGES:
            url = queue.popleft()
            resp = self.fetch(url)
            if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
                continue
            soup = BeautifulSoup(resp.text, "html.parser")
            pages.append((resp.url, resp, soup))
            for tag in soup.find_all("a", href=True):
                link, _ = urldefrag(urljoin(resp.url, tag["href"]))
                if urlparse(link).netloc == self.host and link not in seen:
                    seen.add(link)
                    queue.append(link)
        return pages

    @staticmethod
    def dedupe(findings):
        unique, seen = [], set()
        for f in findings:
            if f["title"].startswith("Cookie"):
                key = f["title"]
            else:
                key = (f["title"], f["url"])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def scan(self):
        pages = self.crawl()
        if not pages:
            raise ValueError(
                "Could not load any web page from that address. "
                "Check the URL and make sure the site is running.")

        first_url, first_resp, _ = pages[0]
        findings = []
        findings += checks.check_transport(first_url)
        findings += checks.check_headers(first_resp, first_url)
        findings += checks.check_disclosure(first_resp, first_url)
        for url, resp, _soup in pages:
            findings += checks.check_cookies(resp, url)
        for url, _resp, soup in pages:
            findings += checks.check_forms(soup, url)

        # Skip exposed-file checks if the site answers 200 for pages that do not exist
        junk = "/" + "".join(random.choices(string.ascii_lowercase, k=12))
        junk_resp = self.fetch(urljoin(first_url, junk))
        if junk_resp is not None and junk_resp.status_code != 200:
            findings += checks.check_sensitive_paths(self.fetch, first_url)

        targets = checks.collect_targets(pages)
        findings += checks.check_reflected_xss(self.fetch, targets)
        findings += checks.check_sqli(self.fetch, targets)

        findings = self.dedupe(findings)
        findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])

        counts = {level: 0 for level in SEVERITY_ORDER}
        for f in findings:
            counts[f["severity"]] += 1
        score = max(0, 100 - sum(PENALTY[f["severity"]] for f in findings))

        return {
            "target": self.start_url,
            "pages_scanned": len(pages),
            "requests_made": self.requests_made,
            "counts": counts,
            "score": score,
            "grade": grade(score),
            "findings": findings,
        }