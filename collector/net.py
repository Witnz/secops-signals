"""HTTPS-only fetching with retries, a size cap and an on-disk cache.

If a source fails, its last good copy is used and the source is reported as stale, so one bad source never
stops a run or empties the output.
"""
import gzip
import hashlib
import io
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

UA = "secops-signals/1.0 (security feed aggregator)"
MAX_BYTES = 250_000_000


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirect to a non-HTTPS address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(HttpsOnly)


class Fetcher:
    def __init__(self, cache_dir, now=None, tries=4):
        self.dir = Path(cache_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.now = now or time.time()
        self.tries = tries
        self.status = {}
        self.lookups = {}
        self.lock = threading.Lock()

    def _download(self, url, meta):
        headers = {"User-Agent": UA, "Accept-Encoding": "gzip", "Accept": "application/json" if "/cvrf/" in url else "*/*"}  # MSRC answers in XML otherwise
        if meta.get("etag") and meta.get("url") == url:
            headers["If-None-Match"] = meta["etag"]
        req = urllib.request.Request(url, headers=headers)
        if url.startswith("https://api.github.com/") and os.environ.get("GITHUB_TOKEN"):
            req.add_unredirected_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])  # rate limit only
        with _opener.open(req, timeout=30) as r:
            body = r.read(MAX_BYTES + 1)
            if r.headers.get("Content-Encoding") == "gzip" and len(body) <= MAX_BYTES:
                body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError("response is too large")
            return body, r.headers.get("ETag")

    def prune(self):
        """Per-CVE and dated lookups go after 3 days, everything else after 14 without a successful fetch."""
        for m in self.dir.glob("*.json"):
            body = m.with_suffix("")
            if len(m.stem) != 24 or not body.exists():
                continue
            meta = json.loads(m.read_text())
            days = 3 if re.search(r"first\.org|cveawg|cvrf", meta["url"]) else 14
            if self.now - meta["ok"] > days * 86400:
                m.unlink()
                body.unlink()

    def settle(self, name):
        """Judge a source asked many times by its whole record, not by its last answer."""
        good, total = self.lookups.get(name, (0, 0))
        self.status[name] = {"ok": total == 0 or good / total >= 0.9, "at": self.now, "error": f"{total - good} of {total} lookups failed"}
        if self.status[name]["ok"]:
            del self.status[name]["error"]

    def get(self, name, url, min_age=0, check=None, key=None):
        body = self._get(name, url, min_age, check, key)
        with self.lock:
            good, total = self.lookups.get(name, (0, 0))
            self.lookups[name] = (good + bool(body), total + 1)
        return body

    def _get(self, name, url, min_age, check, key):
        """Bytes of url, or None. min_age: reuse a cached copy younger than this many seconds.
        check(body) raises if the body is not usable, so an error page never replaces a good copy.
        key: cache name for addresses that change every day (date ranges)."""
        if not url.lower().startswith("https://"):
            raise ValueError("only https sources are allowed")
        key = hashlib.sha256((key or url).encode()).hexdigest()[:24]
        body_f, meta_f = self.dir / key, self.dir / (key + ".json")
        meta = json.loads(meta_f.read_text()) if meta_f.exists() and body_f.exists() else {}
        if meta and self.now - meta["ok"] < min_age:
            self.status[name] = {"ok": True, "at": meta["ok"]}
            return body_f.read_bytes()
        err = ""
        for i in range(self.tries):
            try:
                body, etag = self._download(url, meta)
                if check:
                    check(body)
                body_f.write_bytes(body)
                meta_f.write_text(json.dumps({"ok": self.now, "etag": etag, "url": url}))
                self.status[name] = {"ok": True, "at": self.now}
                return body
            except urllib.error.HTTPError as e:
                if e.code == 304 and meta:
                    meta_f.write_text(json.dumps({**meta, "ok": self.now}))
                    self.status[name] = {"ok": True, "at": self.now}
                    return body_f.read_bytes()
                err = f"HTTP {e.code}"
                if e.code in (400, 401, 403, 404, 410):
                    break
            except Exception as e:  # network, size, gzip or check failure
                err = type(e).__name__ + (f": {e}" if isinstance(e, ValueError) else "")
            time.sleep(0.6 * (i + 1))
        self.status[name] = {"ok": False, "at": meta.get("ok"), "error": err[:120]}
        return body_f.read_bytes() if meta else None
