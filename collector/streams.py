"""Streams that are not news feeds. Each one is optional: if it is missing or malformed, the run goes on without it."""
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import text

DAY = 86400
GH = "https://api.github.com/advisories?per_page=100&sort=published&direction=desc&type="
STATUS_PAGES = {
    "Atlassian": "https://status.atlassian.com", "Claude": "https://status.claude.com", "Cloudflare": "https://www.cloudflarestatus.com",
    "DigitalOcean": "https://status.digitalocean.com", "Discord": "https://discordstatus.com", "Dropbox": "https://status.dropbox.com",
    "GitHub": "https://www.githubstatus.com", "npm": "https://status.npmjs.org", "OpenAI": "https://status.openai.com",
    "Python": "https://status.python.org", "Zoom": "https://www.zoomstatus.com",
}
DEBIAN = ("bookworm", "trixie", "forky", "sid")


def month(now, back):
    d = datetime.fromtimestamp(now, timezone.utc)
    y, m = divmod(d.year * 12 + d.month - 1 - back, 12)
    return f"{y}-{datetime(2000, m + 1, 1):%b}"


def jobs(now, need):
    """name -> (url, minimum seconds between downloads, check, cache key)"""
    out = {
        "GitHub advisories": (GH + "reviewed", 0, need(list), None),
        "GitHub malware": (GH + "malware", 0, need(list), None),
        "ransomware.live": ("https://api.ransomware.live/v2/recentvictims", 1500, need(list), None),
        "SANS infocon": ("https://isc.sans.edu/api/infocon?json", 0, need(dict), None),
        "SANS top ports": ("https://isc.sans.edu/api/topports/records/40?json", 3 * 3600, need(dict), None),
        "endoflife.date": ("https://endoflife.date/api/v1/products/full", 20 * 3600, need(dict), None),
        "Debian tracker": ("https://security-tracker.debian.org/tracker/data/json", 6 * 3600, need(dict, 1000), None),
        "Bluesky": ("https://api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=CVE&limit=100&sort=latest", 0, need(dict), None),
        "Bluesky this year": (f"https://api.bsky.app/xrpc/app.bsky.feed.searchPosts?q=CVE-{month(now, 0)[:4]}&limit=100&sort=latest", 0, need(dict), "bsky-year"),
        "Mastodon #cve": ("https://mastodon.social/api/v1/timelines/tag/cve?limit=40", 0, need(list), None),
        "Mastodon #vulnerability": ("https://mastodon.social/api/v1/timelines/tag/vulnerability?limit=40", 0, need(list), None),
    }
    for back in (0, 1):
        m = month(now, back)
        out[f"MSRC {m}"] = (f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{m}", 6 * 3600, need(dict), None)
    for name, base in STATUS_PAGES.items():
        out["status:" + name] = (base + "/api/v2/summary.json", 0, need(dict), None)
    return out


def safely(fn):
    """A changed or broken upstream format must cost one stream, not the run."""
    def wrapped(*a, **k):
        try:
            return fn(*a, **k)
        except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
            print(f"  stream {fn.__name__} skipped: {type(e).__name__}: {str(e)[:80]}")
            return fn.__annotations__["return"]()
    return wrapped


def _j(raw, name):
    return json.loads(raw[name]) if raw.get(name) else None


@safely
def msrc(raw, now) -> dict:
    """Microsoft's own verdict per CVE: exploited, publicly disclosed, exploitation more likely."""
    out = {}
    for back in (1, 0):
        for v in (_j(raw, f"MSRC {month(now, back)}") or {}).get("Vulnerability", []):
            t = next((x["Description"].get("Value") or "" for x in v.get("Threats", []) if x.get("Type") == 1), "")
            if text.CVE.fullmatch(v.get("CVE", "")) and t:
                out[v["CVE"]] = {"exploited": "Exploited:Yes" in t, "disclosed": "Publicly Disclosed:Yes" in t,
                                 "likely": "Exploitation More Likely" in t or "Exploitation Detected" in t}
    return out


@safely
def debian(raw, cves) -> dict:
    out = {}
    for pkg, rows in (_j(raw, "Debian tracker") or {}).items():
        for c in cves & rows.keys():
            rel = {}
            for name in DEBIAN:
                r = rows[c].get("releases", {}).get(name)
                if r:
                    rel[name] = {"status": text.clean(r.get("status"), 20), "fixed": text.clean(r.get("fixed_version"), 60)}
            if rel:
                out.setdefault(c, {})[text.clean(pkg, 60)] = rel
    return out


@safely
def social(raw, cache, now) -> dict:
    """Distinct Bluesky and Mastodon accounts that named a CVE. Counting accounts, not posts, blunts bots that repeat themselves."""
    store_f = Path(cache) / "social.json"
    store = json.loads(store_f.read_text(encoding="utf-8")) if store_f.exists() else {}
    for name in ("Bluesky", "Bluesky this year"):
        for p in (_j(raw, name) or {}).get("posts", []):
            cves = text.cves_in((p.get("record") or {}).get("text"))
            ts = min(text.to_ts(p.get("indexedAt")) or 0, int(now))
            if cves:
                store[p["uri"]] = [ts, p["author"]["did"], cves]
    for name in ("Mastodon #cve", "Mastodon #vulnerability"):
        for p in _j(raw, name) or []:
            cves = text.cves_in(text.clean(p.get("content"), 6000))
            if cves:
                store[p["uri"]] = [min(text.to_ts(p.get("created_at")) or 0, int(now)), p["account"]["url"], cves]
    store = {u: v for u, v in store.items() if now - v[0] < 7 * DAY}
    store_f.write_text(json.dumps(store), encoding="utf-8")
    who = {}
    for _, did, cves in store.values():
        for c in cves:
            who.setdefault(c, set()).add(did)
    return {c: len(v) for c, v in who.items()}


@safely
def supply_chain(raw) -> dict:
    def rows(name):
        out = []
        for a in _j(raw, name) or []:
            if a.get("withdrawn_at"):
                continue
            pk = [(v.get("package") or {}, v) for v in a.get("vulnerabilities") or []]
            out.append({"id": a["ghsa_id"], "cve": a.get("cve_id"), "title": text.clean(a.get("summary"), 180), "severity": text.clean(a.get("severity"), 12),
                        "ecosystem": text.clean(pk[0][0].get("ecosystem"), 20) if pk else "", "packages": sorted({text.clean(p.get("name"), 90) for p, _ in pk})[:6],
                        "fixed": text.clean(str(pk[0][1].get("first_patched_version") or ""), 40) if pk else "", "ts": text.to_ts(a.get("published_at")), "url": text.safe_url(a.get("html_url"))})
        return out
    return {"malware": rows("GitHub malware"), "advisories": rows("GitHub advisories")}


@safely
def ransomware(raw, cache, now) -> dict:
    """Totals only. Victims' names are deliberately not published."""
    store_f = Path(cache) / "ransomware.json"
    store = json.loads(store_f.read_text(encoding="utf-8")) if store_f.exists() else {}
    for v in _j(raw, "ransomware.live") or []:
        ts = text.to_ts(v.get("discovered") or v.get("attackdate"))
        if ts:
            store[f"{v.get('group')}|{v.get('victim')}"] = [min(ts, int(now)), text.clean(v.get("group"), 40), text.clean(v.get("activity"), 50), text.clean(v.get("country"), 4)]
    store = {k: v for k, v in store.items() if now - v[0] < 30 * DAY}
    store_f.write_text(json.dumps(store), encoding="utf-8")
    week = [v for v in store.values() if now - v[0] < 7 * DAY]

    def top(i):
        return [{"name": n, "count": c} for n, c in Counter(v[i] for v in week if v[i] and v[i] != "Not Found").most_common(12)]
    return {"since": min((v[0] for v in store.values()), default=None), "week": len(week), "day": sum(now - v[0] < DAY for v in week), "groups": top(1), "sectors": top(2), "countries": top(3)}


@safely
def internet(raw, state, now) -> dict:
    """What the internet is being scanned for. A port is unusual when it is well above its own recent average."""
    hist, today = state.setdefault("ports", {}), datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")
    rows = {str(int(r["targetport"])): int(r["records"]) for r in (_j(raw, "SANS top ports") or {}).values() if isinstance(r, dict) and "targetport" in r}
    if rows:
        hist[today] = rows
    for d in sorted(hist)[:-15]:
        del hist[d]
    past, out = [h for d, h in hist.items() if d != today], []
    for port, n in rows.items():
        seen = [h[port] for h in past if port in h]
        usual = sum(seen) / len(seen) if len(seen) >= 4 else None
        out.append({"port": int(port), "records": n, "ratio": round(n / usual, 1) if usual else None, "new": len(past) >= 4 and not seen})
    return {"infocon": text.clean((_j(raw, "SANS infocon") or {}).get("status"), 10), "ports": sorted(out, key=lambda r: -r["records"])}


@safely
def providers(raw, pages=None) -> list:
    out = []
    for name, base in (pages or STATUS_PAGES).items():
        j = _j(raw, "status:" + name)
        if j and "status" in j:
            out.append({"name": name, "level": text.clean(j["status"].get("indicator"), 12), "text": text.clean(j["status"].get("description"), 80), "url": base,
                        "incidents": [{"title": text.clean(i.get("name"), 140), "ts": text.to_ts(i.get("updated_at"))} for i in (j.get("incidents") or [])[:4]]})
    return out


@safely
def eol(raw, now) -> list:
    """Every product's releases that end within a year or ended in the last one."""
    out = []
    for p in (_j(raw, "endoflife.date") or {}).get("result", []):
        for r in p.get("releases", []):
            ts = text.to_ts(r.get("eolFrom"))
            if ts and abs(ts - now) < 366 * DAY:
                out.append({"product": p["name"], "label": text.clean(p.get("label"), 60), "release": text.clean(r.get("label") or r["name"], 60), "eol": r["eolFrom"],
                            "days": round((ts - now) / DAY), "latest": text.clean((r.get("latest") or {}).get("name"), 40)})
    return sorted(out, key=lambda r: r["eol"])


def cves_in_titles(rows):
    return {c for r in rows for c in ([r["cve"]] if r.get("cve") and re.fullmatch(r"CVE-\d{4}-\d{4,7}", r["cve"]) else [])}
