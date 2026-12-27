"""Cleaning and parsing of untrusted feed content. Nothing here keeps markup."""
import html
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import defusedxml.ElementTree as ET

CVE = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.I)
_TAG = re.compile(r"<[^>]*>")
_BAD = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def clean(s, limit=300):
    s = html.unescape(_TAG.sub(" ", html.unescape(s or "")))
    s = re.sub(r"\s+", " ", _BAD.sub(" ", _TAG.sub(" ", s))).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def safe_url(u):
    try:
        p = urlsplit((u or "").strip())
        if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
            return ""
        q = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if not k.lower().startswith("utm_")]
        out = urlunsplit(("https", p.netloc, p.path, urlencode(q), ""))
        return "" if len(out) > 600 or re.search(r"[\s<>\"'`\\]", out) else out
    except ValueError:
        return ""


def cves_in(s):
    return sorted({f"CVE-{y}-{n}" for y, n in CVE.findall(s or "")})


def to_ts(s):
    s = (s or "").strip()
    if not s:
        return None
    for parse in (parsedate_to_datetime, lambda v: datetime.fromisoformat(v.replace("Z", "+00:00"))):
        try:
            d = parse(s)
            return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp())
        except (ValueError, TypeError, IndexError, OverflowError):
            continue
    return None


def _local(tag):
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def parse_feed(body):
    """RSS 2.0, RSS 1.0 (RDF) and Atom -> dicts. 'body' is used for CVE and indicator extraction only."""
    root = ET.fromstring(body.lstrip(b"\xef\xbb\xbf \t\r\n"))
    if _local(root.tag) not in ("rss", "rdf", "feed"):
        raise ValueError("not a feed")
    items = []
    for el in root.iter():
        if _local(el.tag) not in ("item", "entry"):
            continue
        f, link = {}, ""
        for ch in el:
            n = _local(ch.tag)
            if n == "link" and ch.get("href"):
                if ch.get("rel", "alternate") == "alternate" or not link:
                    link = ch.get("href")
                continue
            t = "".join(ch.itertext())
            if n == "link" and t.strip():
                link = t
            elif n not in f:
                f[n] = t
        title = clean(f.get("title") or f.get("description") or f.get("content") or "", 220)
        raw = " ".join(f.get(k) or "" for k in ("title", "guid", "description", "summary", "content", "encoded"))
        ts = next((t for t in (to_ts(f.get(k)) for k in ("pubdate", "published", "date", "updated")) if t), None)
        items.append({"title": title, "url": safe_url(link), "ts": ts, "cves": cves_in(raw + " " + link),
                      "body": clean(raw, 6000), "extra": {k: v for k, v in f.items() if k in ("hypescore", "rank")}})
    return items
