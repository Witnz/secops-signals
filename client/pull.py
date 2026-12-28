"""Fetch the published data, verify it, apply YOUR private watchlist, and write one file for a dashboard.

  python pull.py --repo https://github.com/OWNER/REPO.git --watchlist watchlist.json --out secops.json
  python pull.py --dir ../out --watchlist watchlist.json --out secops.json

Add --views views.json for lists of your own, see views.py.
Add --feeds feeds.json to read feeds of your own from this machine too (needs requirements.txt, see private.py).

Standard library only without --feeds. The watchlist never leaves this machine: matching happens here, not in the collector.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

import views

FILES = ("signals.json", "stories.json", "upcoming.json", "recent.json", "status.json", "supply_chain.json", "ransomware.json", "internet.json", "providers.json", "eol.json")
OPTIONAL = ("events.json",)  # not in data published by older versions
IMPORTANCE = {"critical": 1.25, "normal": 1.0, "low": 0.75}
SEEN_IN = {"product": 1.0, "text": 0.7}  # listed as affected, or only mentioned in the description
MAX_AGE_H = 3


def load(folder):
    folder = Path(folder)
    man = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if man.get("version") != 1:
        raise SystemExit("unsupported data version")
    out = {}
    for name in FILES + tuple(n for n in OPTIONAL if n in man["files"]):
        body = (folder / name).read_bytes()
        if hashlib.sha256(body).hexdigest() != man["files"][name]["sha256"]:
            raise SystemExit(f"checksum mismatch in {name}; keeping the previous output")
        out[name[:-5]] = json.loads(body)
    return out


def fetch(repo, branch):
    if not repo.startswith("https://"):
        raise SystemExit("only https repositories are allowed")
    tmp = tempfile.TemporaryDirectory(prefix="secops-")
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "clone", "--quiet", "--depth", "1",
                    "--single-branch", "--branch", branch, "--", repo, tmp.name], check=True, timeout=180, env=env)
    return tmp


def norm(s):
    return " " + re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip() + " "


class Watchlist:
    def __init__(self, items):
        self.items = [(w["name"], [norm(t) for t in w["terms"]], IMPORTANCE[w.get("importance", "normal")], [norm(t) for t in w.get("not", [])]) for w in items]
        self.debian = sorted({r for w in items for r in w.get("debian", [])})
        self.eol = {e: w["name"] for w in items for e in w.get("eol", [])}
        self.packages = [(w["name"], [p.lower() for p in w.get("packages", [])]) for w in items]
        self.vendors = [(w["name"], [norm(v) for v in w.get("vendors", [])]) for w in items]

    def match(self, product_text, free_text=""):
        """[(name, relevance)], best first."""
        p, t, out = norm(product_text), norm(free_text), []
        for name, terms, weight, never in self.items:
            where = "product" if any(x in p for x in terms) else "text" if any(x in t for x in terms) and not any(x in t for x in never) else None
            if where:
                out.append((name, weight * SEEN_IN[where]))
        return sorted(out, key=lambda m: -m[1])

    def vendor(self, text):
        """Advance notices name only the vendor, so they are matched on that."""
        t = norm(text)
        return next((n for n, vs in self.vendors if any(v in t for v in vs)), None)


def safe(u):
    return u if isinstance(u, str) and re.fullmatch(r"https://[^\s<>\"'`\\]{3,600}", u) else ""


def cve_text(r):
    vendors = r.get("vendors") or []
    return " | ".join([*vendors, *(f"{v} {p}" for v in vendors[:3] for p in r.get("products") or []), *(r.get("products") or [])])


def build(d, watch, now, saved=()):
    cves = []
    for r in d["signals"]:
        m = watch.match(cve_text(r), " | ".join([r["title"], r["desc"], *(a["title"] for a in r["articles"])]))
        rel = m[0][1] if m else 0
        cves.append({**r, "mine": [n for n, _ in m][:3], "priority": round(min(100, r["threat"] * rel)), "url": "https://vulnerability.circl.lu/vuln/" + r["id"],
                     "why_text": " · ".join(r["why"][:5]), "epss_pct": round((r["epss"] or 0) * 100), "outlet_count": r["outlets"]})
    slim = ("id", "title", "url", "threat", "priority", "momentum", "confidence", "stage", "mine", "why_text", "epss_pct", "cvss", "hype", "sightings_week",
            "kev_due", "outlet_count", "parts", "tech", "tech_class", "weakness", "attack", "actors", "malware", "sectors", "last_evidence", "pocs", "social", "msrc_likely", "msrc_disclosed", "debian")

    def rows(rs, n):
        return [{k: r.get(k) for k in slim} for r in rs[:n]]
    mine = [r for r in cves if r["mine"]]
    act = sorted((r for r in mine if r["stage"] == "exploited"), key=lambda r: (-r["priority"], -r["momentum"]))
    act = [r for r in act if now - (r["last_evidence"] or 0) < 45 * 86400 and (r["kev_due"] or "9999") > time.strftime("%Y-%m-%d", time.gmtime(now - 180 * 86400))]
    heat = sorted((r for r in cves if r["stage"] == "heating" or (r["momentum"] >= 12 and not r["mine"])), key=lambda r: (-bool(r["mine"]), -r["momentum"]))

    mine_ids = {r["id"]: r["mine"] for r in mine}

    def whose(s):
        return s.get("mine", []) + ([n for n, _ in watch.match("", " | ".join([s["title"], *(a["title"] for a in s["articles"])]))] or [n for c in s["cves"][:3] for n in mine_ids.get(c, [])])
    st = []
    for s in d["stories"]:
        m = whose(s)
        st.append({**{k: s[k] for k in ("title", "source", "heat", "last", "count", "early", "tags", "cves", "vuln", "outlets")}, "kind": s.get("kind", "other"), "threat": s.get("threat", 0),
                   **{k: s.get(k, []) for k in ("tech", "tech_class", "weakness", "actors", "malware", "sectors", "regions", "groups", "labels")}, "url": safe(s["url"]), "mine": sorted(set(m))[:2],
                   "outlet_count": len(s["outlets"]), "rank": s["heat"] + (12 if m else 0),
                   "articles": [{**a, "url": safe(a["url"])} for a in s["articles"][:6] if safe(a["url"])]})
    st = sorted((s for s in st if s["url"]), key=lambda s: -s["rank"])

    ev = []
    for e in d.get("events", []):
        m, ch = whose(e), e.get("changed") or {}
        ev.append({**e, "url": safe(e["url"]), "mine": sorted(set(m))[:2], "outlet_count": len(e["outlets"]), "rank": e["heat"] + (12 if m else 0), "changed_at": ch.get("at"), "changed_step": ch.get("step"),
                   "timeline": [{**t, "url": safe(t["url"])} for t in e["timeline"]], "articles": [{**a, "url": safe(a["url"])} for a in e["articles"][:6] if safe(a["url"])]})
    ev = sorted((e for e in ev if e["url"]), key=lambda e: -e["rank"])

    # Exploited according to someone, but not (yet) in CISA's catalogue: the head start.
    ahead = sorted((r for r in cves if r["stage"] == "exploited" and not r["kev"] and now - (r["published_ts"] or 0) < 365 * 86400), key=lambda r: (-bool(r["mine"]), -r["threat"]))
    # Yours, not exploited, but serious: everything else about your products that the lists above would miss.
    watch_mine = sorted((r for r in cves if r["mine"] and r["stage"] != "exploited" and (not r["cvss"] or r["cvss"] >= 7 or r["momentum"]) and now - (r["published_ts"] or now) < 45 * 86400), key=lambda r: (-r["priority"], -(r["cvss"] or 0)))
    likely = sorted((r for r in cves if r["stage"] != "exploited" and (r["msrc_likely"] or r["msrc_disclosed"]) and r["mine"]), key=lambda r: (-r["priority"], -r["threat"]))
    # Tracked CVEs that Debian lists as still open in a release you name in the watchlist ("debian": ["trixie"]).
    unfixed = [{"id": r["id"], "title": r["title"], "threat": r["threat"], "url": "https://security-tracker.debian.org/tracker/" + r["id"], "package": p, "release": rel}
               for r in cves for p, rels in r["debian"].items() for rel in watch.debian if rels.get(rel, {}).get("status") == "open"]

    chain = d["supply_chain"]
    pkgs = {p: n for n, ps in watch.packages for p in ps}
    hits = [{**a, "url": safe(a["url"]), "mine": next(pkgs[p.lower()] for p in a["packages"] if p.lower() in pkgs)} for a in chain.get("malware", []) + chain.get("advisories", [])
            if any(p.lower() in pkgs for p in a["packages"])]
    eco = {}
    for a in chain.get("malware", []):
        eco[a["ecosystem"] or "other"] = eco.get(a["ecosystem"] or "other", 0) + 1

    known, fresh, extra = {r["id"] for r in d["signals"]}, [], {}
    for r in sorted(d["recent"], key=lambda r: (-(r["cvss"] or 0), -(r["published"] or 0))):
        m = watch.match("", r["desc"])
        if not m or r["id"] in known or (r["cvss"] is not None and r["cvss"] < 7):
            continue
        extra[m[0][0]] = extra.get(m[0][0], 0) + 1
        if extra[m[0][0]] <= 3:  # one noisy product must not fill the list
            fresh.append({"id": r["id"], "title": r["desc"][:140], "cvss": r["cvss"], "published": r["published"], "mine": m[0][0], "url": "https://nvd.nist.gov/vuln/detail/" + r["id"]})
    up = [{"title": u["title"], "url": safe(u["url"]), "ts": u["ts"], "mine": m} for u in d["upcoming"] if (m := watch.vendor(u["title"]))]
    everything = {"cves": cves, "stories": st, "events": ev}
    age_h = (now - d["status"]["generated"]) / 3600
    return {
        "generated": d["status"]["generated"], "stale": age_h > MAX_AGE_H, "sources_ok": d["status"]["sources_ok"], "sources_total": d["status"]["sources_total"],
        "failed": [s["name"] for s in d["status"]["sources"] if not s["ok"]],
        "counts": {"act": len(act), "exploited": sum(r["stage"] == "exploited" for r in cves), "heating": len(heat), "stories": len(st), "events": len(ev), "articles": d["status"]["articles"], "cves": len(cves), "new": len(d["recent"])},
        "views": views.run(saved, everything, now), "facets": views.facets(everything),
        "act": rows(act, 12), "board": rows(cves, 15), "heating": rows(heat, 10),
        "ahead_of_kev": rows(ahead, 12), "mine_watch": rows(watch_mine, 25), "likely_next": rows(likely, 12), "debian_open": sorted(unfixed, key=lambda r: -r["threat"])[:15],
        "talked": rows(sorted((r for r in cves if r["social"]), key=lambda r: -r["social"]), 10),
        "eol": [{**e, "mine": watch.eol[e["product"]]} for e in d["eol"] if e["product"] in watch.eol],
        "providers": sorted((p for p in d["providers"] if p["level"] != "none"), key=lambda p: p["name"]), "providers_total": len(d["providers"]),
        "ransomware": d["ransomware"], "internet": {**d["internet"], "ports": d["internet"].get("ports", [])[:10], "unusual": [p for p in d["internet"].get("ports", []) if p["new"] or (p["ratio"] or 0) >= 2]},
        "supply_chain": {"mine": hits[:10], "malware": [{**a, "url": safe(a["url"])} for a in chain.get("malware", [])[:10]], "malware_by_ecosystem": eco,
                         "critical": [{**a, "url": safe(a["url"])} for a in chain.get("advisories", []) if a["severity"] == "critical"][:10]},
        "hype": rows(sorted((r for r in cves if r["hype"]), key=lambda r: -r["hype"]), 10),
        "sighted": rows(sorted((r for r in cves if r["sightings_week"]), key=lambda r: -r["sightings_week"]), 10),
        "events": ev[:20], "events_mine": [e for e in ev if e["mine"]][:12], "incidents": [e for e in ev if e["type"] != "vulnerability"][:15],
        "events_moved": sorted((e for e in ev if e["changed_at"] and now - e["changed_at"] < 2 * 86400), key=lambda e: (-bool(e["mine"]), -e["changed_at"], -e["rank"]))[:15],
        "stories": [s for s in st if s["vuln"] or s["cves"]][:20], "news": [s for s in st if not (s["vuln"] or s["cves"])][:12],
        "early": sorted((s for s in st if s["early"] and s["vuln"]), key=lambda s: -s["last"])[:10],
        "fresh": fresh[:12], "fresh_more": sum(extra.values()) - len(fresh[:12]), "upcoming": sorted(up, key=lambda u: -(u["ts"] or 0))[:10],
    }


def main():
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo")
    src.add_argument("--dir")
    ap.add_argument("--branch", default="data")
    ap.add_argument("--watchlist", required=True)
    ap.add_argument("--views", help="your saved filters")
    ap.add_argument("--feeds", help="private feed list, fetched from this machine")
    ap.add_argument("--cache", help="cache for --feeds; default: .feeds-cache beside the list")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    saved = json.loads(Path(a.views).read_text(encoding="utf-8")) if a.views else []
    watch = Watchlist(json.loads(Path(a.watchlist).read_text(encoding="utf-8")))
    tmp = fetch(a.repo, a.branch) if a.repo else None
    try:
        data = load(tmp.name if tmp else a.dir)
    finally:
        if tmp:
            tmp.cleanup()
    if a.feeds:
        import private
        private.merge(data, json.loads(Path(a.feeds).read_text(encoding="utf-8")), a.cache or Path(a.feeds).parent / ".feeds-cache", time.time())
    res, out = build(data, watch, time.time(), saved), Path(a.out)
    part = out.with_name(out.name + ".part")
    part.write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")
    part.replace(out)  # readers never see a half-written file
    for v in res["views"].values():
        print(f"  view {v['name']}: {v['count']}")
    print("counts", res["counts"], "| new for you", len(res["fresh"]), "| upcoming", len(res["upcoming"]), "| stale" if res["stale"] else "")


if __name__ == "__main__":
    main()
