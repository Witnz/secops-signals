"""Cleaning and parsing of untrusted feed content. Nothing here keeps markup."""
import html
import json
import re
from collections import Counter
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


# What sites add below an article: headlines of other articles, share links, footers. Everything from the first of these on is dropped.
_TAIL = re.compile(r"\b(?:Related (?:Posts?|Articles?|Stories|Reading|Content|News)\s*:|You (?:may|might) also (?:like|be interested)|Recommended (?:Reading|Articles?)\s*:|Also Read\s*:|Found this article interesting|Follow us on\b"
                   r"|The post .{5,300}? appeared first on\b|\(c\) SANS Internet Storm Center)", re.I | re.S)
_LINK = re.compile(r"https?://\S+")


def main_part(s):
    """Feed text without the filler below it. The start is kept whatever it says."""
    m = _TAIL.search(s, 40)
    return s[: m.start()] if m else s


def scrub(articles):
    """Remove what a source repeats in article after article, and the headlines of its other articles."""
    by = {}
    for a in articles:
        by.setdefault(a["source"], []).append(a)
    for rows in by.values():
        titles = {a["title"] for a in rows if len(a["title"]) > 30}
        seen = Counter()
        for a in rows:
            own = a["title"]
            for t in titles:
                if t != own and t in a["body"] and t not in own:
                    a["body"] = a["body"].replace(t, " ")
            w = a["body"].split()
            seen.update({" ".join(w[i:i + 5]) for i in range(len(w) - 4)})
        stock = {p for p, n in seen.items() if len(rows) >= 6 and n >= max(4, 0.4 * len(rows))}
        for a in rows if stock else ():
            w = a["body"].split()
            drop = {j for i in range(len(w) - 4) if " ".join(w[i:i + 5]) in stock for j in range(i, i + 5)}
            a["body"] = " ".join(x for j, x in enumerate(w) if j not in drop)
    return articles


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
    if isinstance(s, (int, float)) and not isinstance(s, bool):
        return int(s / 1000 if s > 1e11 else s) if 0 < s < 1e14 else None
    s = str(s or "").strip()
    if re.fullmatch(r"\d{10}|\d{13}", s):
        return to_ts(int(s))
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


def pick(obj, path):
    """Value at a dotted path such as "data.items.0.name"; None if it is not there."""
    for k in path.split("."):
        if isinstance(obj, list) and k.isdigit() and int(k) < len(obj):
            obj = obj[int(k)]
        elif isinstance(obj, dict):
            obj = obj.get(k)
        else:
            return None
    return obj


def field(obj, spec):
    """spec: a path, a template with {paths} in it, or a list of either, of which the first that gives a value is used."""
    for s in [spec] if isinstance(spec, str) else spec or []:
        if "{" in s:
            parts = {p: pick(obj, p) for p in re.findall(r"\{([^{}]+)\}", s)}
            if any(v in (None, "") for v in parts.values()):
                continue
            return re.sub(r"\{([^{}]+)\}", lambda m: str(parts[m.group(1)]), s)
        v = pick(obj, s)
        if v not in (None, "", [], {}):
            return v
    return None


# Without any field settings a JSON source is read as JSON Feed (jsonfeed.org).
JSON_FEED = {"items": "items", "title": "title", "link": ["url", "external_url", "id"], "date": ["date_published", "date_modified"], "body": ["summary", "content_text", "content_html"], "labels": "tags"}


def parse_json(body, x):
    """Any JSON API that returns a list of things -> the same dicts as parse_feed. x: the source's settings."""
    x, root = {**JSON_FEED, **x}, json.loads(body)
    rows = pick(root, x["items"]) if x["items"] else root
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        raise ValueError(f"no list at '{x['items']}'")
    items = []
    for r in rows[:2000]:
        if not isinstance(r, dict) or any(pick(r, k) not in (v if isinstance(v, list) else [v]) for k, v in x.get("where", {}).items()):
            continue
        title, link = str(field(r, x["title"]) or ""), str(field(r, x["link"]) or "")
        bodies = [field(r, b) for b in ([x["body"]] if isinstance(x["body"], str) else x["body"])]
        raw = " ".join([title, *(b if isinstance(b, str) else json.dumps(b, ensure_ascii=False) for b in bodies if b)])
        labels = field(r, x["labels"]) or []
        items.append({"title": clean(title, 220), "url": safe_url(link), "ts": to_ts(field(r, x["date"])), "cves": cves_in(raw + " " + link), "body": clean(raw, 6000), "extra": {},
                      "labels": label_list(labels if isinstance(labels, list) else [labels])})
    if rows and not any(i["title"] and i["url"] for i in items) and not x.get("where"):
        raise ValueError("no item has both a title and a link")
    return items


def label_list(values):
    """The source's own categories, tidied."""
    out = [clean(v, 40).lower() for v in values if isinstance(v, str)]
    return list(dict.fromkeys(v for v in out if 1 < len(v) and v not in ("uncategorized", "blog", "news", "security", "cybersecurity", "cyber security", "featured")))[:8]


def parse(body, x):
    return parse_json(body, x) if x.get("type") == "json" else parse_feed(body)


def parse_feed(body):
    """RSS 2.0, RSS 1.0 (RDF) and Atom -> dicts. 'body' is used for CVE and indicator extraction only."""
    root = ET.fromstring(body.lstrip(b"\xef\xbb\xbf \t\r\n"))
    if _local(root.tag) not in ("rss", "rdf", "feed"):
        raise ValueError("not a feed")
    items = []
    for el in root.iter():
        if _local(el.tag) not in ("item", "entry"):
            continue
        f, link, labels = {}, "", []
        for ch in el:
            n = _local(ch.tag)
            if n == "link" and ch.get("href"):
                if ch.get("rel", "alternate") == "alternate" or not link:
                    link = ch.get("href")
                continue
            t = "".join(ch.itertext())
            if n == "category":
                labels.append(ch.get("label") or ch.get("term") or t)
            if n == "link" and t.strip():
                link = t
            elif n not in f:
                f[n] = t
        title = clean(f.get("title") or f.get("description") or f.get("content") or "", 220)
        full = [main_part(clean(f.get(k), 200_000)) for k in ("description", "summary", "content", "encoded")]
        full = [t for i, t in enumerate(full) if t and not any(t[:150] in o for j, o in enumerate(full) if j != i and (len(o), j) > (len(t), i))]  # often the same text twice
        raw = " ".join([title, f.get("guid") or "", *full])
        ts = next((t for t in (to_ts(f.get(k)) for k in ("pubdate", "published", "date", "updated")) if t), None)
        items.append({"title": title, "url": safe_url(link), "ts": ts, "cves": cves_in(raw + " " + link),
                      "body": clean(" ".join([title, *full]), 6000), "extra": {k: v for k, v in f.items() if k in ("hypescore", "rank")}, "labels": label_list(labels)})
    return items
