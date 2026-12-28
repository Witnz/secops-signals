"""Collect every source, join by CVE, score, group the news, and write the output tree.

  python -m collector.main --out out --cache .cache [--state previous/state.json]
"""
import argparse
import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import enrich, events as eventlog, score, stories, streams, text
from .net import Fetcher

ROOT = Path(__file__).parent.parent
DAY = 86400
NEWS_DAYS = 14
MAX_CVES = 800
POC = "https://pocindex.io/"
CIRCL = "https://vulnerability.circl.lu/api/"
NVD_PAGES = 6
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def day(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


def js(body):
    return json.loads(body) if body else None


def need(kind, minimum=1):
    def check(body):
        j = json.loads(body)
        if not isinstance(j, kind) or len(j) < minimum:
            raise ValueError("unexpected content")
    return check


def feed_ok(body):
    text.parse_feed(body)


def source_ok(x):
    return lambda body: text.parse(body, x)


def source_url(x, now):
    """Addresses may contain {today}, {week} (a week ago) and {year}."""
    return x["url"].replace("{today}", day(now)).replace("{week}", day(now - 7 * DAY)).replace("{year}", day(now)[:4])


def euvd_ts(s):
    try:
        return int(datetime.strptime(re.sub(r"\s+", " ", s), "%b %d, %Y, %I:%M:%S %p").replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, TypeError):
        return None


def fetch_all(f, feeds, now):
    week, today = day(now - 7 * DAY), day(now)
    jobs = {
        "PoC Index": (POC + "CVE_list.json", 3 * 3600, need(list, 50000), None),
        "PoC Index CVSS": (POC + "cve_metadata.json", 6 * 3600, need(dict, 50000), None),
        "PoC Index EPSS": (POC + "epss.json", 6 * 3600, need(dict, 50000), None),
        "CISA KEV": ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 0, need(dict), None),
        "ENISA EUVD": ("https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities", 0, need(list), None),
        "CIRCL sightings": (f"{CIRCL}stats/vulnerability/most_sighted?limit=1000&date_from={week}", 0, need(list), "circl-week"),
        "CIRCL exploited": (f"{CIRCL}stats/vulnerability/most_sighted?limit=1000&sighting_type=exploited&date_from={week}", 0, need(list), "circl-exploited"),
        "CVEmon": ("https://cvemon.intruder.io/rss/cvetrends/latest", 0, feed_ok, None),
    }
    for i in range(NVD_PAGES):
        jobs[f"NVD page {i + 1}"] = (f"{NVD}?pubStartDate={week}T00:00:00.000&pubEndDate={today}T23:59:59.000&resultsPerPage=1000&startIndex={i * 1000}",
                                     3600, need(dict), f"nvd-{i}")
    jobs.update(streams.jobs(now, need))
    for x in feeds:
        jobs["feed:" + x["name"]] = (source_url(x, now), x.get("every", 0), source_ok(x), x["name"] + x["url"] if "{" in x["url"] else None)
    for c in enrich.CLUSTERS:
        jobs["MISP " + c] = (f"{enrich.GALAXY}{c}.json", 20 * 3600, need(dict), None)

    def run(kv):
        name, (url, age, check, key) = kv
        if name.startswith("NVD page"):
            time.sleep(6 * (int(name[-1]) - 1))
        return name, f.get(name, url, age, check, key)
    with ThreadPoolExecutor(16) as ex:
        return dict(ex.map(run, jobs.items()))


def load_articles(raw, feeds, cache, now):
    """Feeds only hold their newest entries, so seen articles are kept in the cache until they age out."""
    store_f = Path(cache) / "articles.json"
    store = json.loads(store_f.read_text(encoding="utf-8")) if store_f.exists() else {}
    undated_f = Path(cache) / "undated.json"
    undated = json.loads(undated_f.read_text(encoding="utf-8")) if undated_f.exists() else {}
    advisories, upcoming = [], []
    for x in feeds:
        body = raw.get("feed:" + x["name"])
        if not body:
            continue
        try:
            items = text.parse(body, x)
        except Exception:  # an old cached copy that no longer parses
            continue
        # Items without a date: remember when each address was first seen. What a source already listed when it was added (0) is not news.
        before = undated.get(x["name"])
        dates = {it["url"]: (before.get(it["url"], int(now)) if before is not None else 0) for it in items if not it["ts"]}
        if dates or before is not None:
            undated[x["name"]] = dates
        for it in items:
            if not it["title"] or not it["url"]:
                continue
            if x["group"] == "upcoming":
                upcoming.append(it)
                continue
            if x["group"] == "advisory":
                advisories.append(it)
                continue
            ts = min(it["ts"] or dates[it["url"]], int(now))
            if now - ts <= NEWS_DAYS * DAY:
                store[it["url"]] = {"title": it["title"], "url": it["url"], "ts": ts, "cves": it["cves"], "body": it["body"][:2500], "labels": it["labels"],
                                    "source": x["name"], "group": x["group"], "weight": x["weight"]}
    names = {x["name"] for x in feeds}  # a feed taken off the list goes at once
    store = {u: a for u, a in store.items() if now - a["ts"] <= NEWS_DAYS * DAY and a["source"] in names}
    listing = {x["name"] for x in feeds if x.get("listing")}
    for a in store.values():
        a["listing"] = a["source"] in listing
    store_f.write_text(json.dumps(store), encoding="utf-8")
    text.scrub(store.values())
    undated_f.write_text(json.dumps(undated), encoding="utf-8")
    return enrich.tag_names([stories.annotate(dict(a)) for a in store.values()], enrich.load_names(raw)), advisories, upcoming


def nvd_recent(raw):
    out = {}
    for i in range(NVD_PAGES):
        for v in (js(raw.get(f"NVD page {i + 1}")) or {}).get("vulnerabilities", []):
            c = v["cve"]
            if c.get("vulnStatus") == "Rejected":
                continue
            best = 0.0
            for rows in (c.get("metrics") or {}).values():
                for m in rows:
                    best = max(best, (m.get("cvssData") or {}).get("baseScore") or 0)
            desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
            out[c["id"]] = {"id": c["id"], "desc": text.clean(re.sub(r"^In the Linux kernel, the following vulnerability has been resolved:", "Linux kernel:", desc), 320), "cvss": best or None, "published": text.to_ts(c["published"])}
    return out


def ssvc_of(f, cve):
    j = js(f.get("CVE.org", f"https://cveawg.mitre.org/api/cve/{cve}", 20 * 3600, need(dict), None)) or {}
    c = j.get("containers", {})
    val, options = "", {}
    for a in c.get("adp", []):
        for m in a.get("metrics", []):
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o["content"].get("options", []):
                    val = opt.get("Exploitation", val)
                    options.update(opt)
    aff = [(text.clean(a.get("vendor"), 60), text.clean(a.get("product"), 90)) for a in c.get("cna", {}).get("affected", [])]
    title = text.clean(c.get("cna", {}).get("title"), 160)
    return {"facts": enrich.cve(c, options, " | ".join([title, *(f"{v} {p}" for v, p in aff[:25])])), "ssvc": val, "vendors": sorted({v for v, _ in aff if v and v != "n/a"}), "products": sorted({p for _, p in aff if p and p != "n/a"})[:25],
            "title": title, "published": text.to_ts(j.get("cveMetadata", {}).get("datePublished"))}


def epss_history(f, cves, now):
    """Score now and a week ago, 40 CVEs per request."""
    out, chunks = {}, [cves[i:i + 40] for i in range(0, len(cves), 40)]

    def run(ch):
        key = "epss-" + hashlib.sha256((day(now) + ",".join(ch)).encode()).hexdigest()[:20]
        return js(f.get("FIRST EPSS", f"https://api.first.org/data/v1/epss?cve={','.join(ch)}&scope=time-series", 12 * 3600, need(dict), key))
    with ThreadPoolExecutor(4) as ex:
        for j in ex.map(run, chunks):
            for d in (j or {}).get("data", []):
                old = [p for p in d.get("time-series", []) if p["date"] <= day(now - 7 * DAY)]
                out[d["cve"]] = (float(d["epss"]), float(old[0]["epss"]) if old else None)
    return out


KINDS = {"nuclei": "nuclei", "metasploit": "msf", "exploitdb": "edb", "vulhub": "vulhub", "poc": "poc"}


def track(state, poc, now):
    """Remember when each exploit kind was first seen. 0 = already there when tracking began, so it is not news."""
    seen, base, year = state.setdefault("seen", {}), "seen" not in state or not state["seen"], datetime.fromtimestamp(now, timezone.utc).year
    for c, r in poc.items():
        recent = int(c[4:8]) >= year - 1
        for kind, field in KINDS.items():
            if r.get(field) and (recent or kind in ("nuclei", "metasploit")):
                seen.setdefault(c, {}).setdefault(kind, 0 if base else int(now))
    return seen


def remember(state, found, now):
    """Who said a CVE is exploited, and when that was first seen. Sources only list recent cases, so this must outlive them.
    found: {source: CVEs}. 0 = already so when tracking of that source began."""
    known = state.setdefault("exploited", {})
    for source, cves in found.items():
        rows = known.get(source)
        known[source] = {**{c: (int(now) if rows is not None else 0) for c in cves}, **(rows or {})}
    return known


def remember_ssvc(state, cve, value, now):
    """CISA's assessment is only news when it changes: a first look at an old CVE is not."""
    rows = state.setdefault("ssvc", {})
    old = rows.get(cve)
    if value == "active" and (old is None or old == "other"):
        rows[cve] = 0 if old is None else int(now)
    elif value != "active" and old is None:
        rows[cve] = "other"
    return rows.get(cve)


def build(raw, f, feeds, state, cache, now):
    articles, advisories, upcoming = load_articles(raw, feeds, cache, now)
    poc = {r["cve"]: r for r in js(raw["PoC Index"]) or [] if text.CVE.fullmatch(r.get("cve", ""))}
    meta, epss = js(raw["PoC Index CVSS"]) or {}, js(raw["PoC Index EPSS"]) or {}
    seen = track(state, poc, now)
    kev = {v["cveID"]: v for v in (js(raw["CISA KEV"]) or {}).get("vulnerabilities", [])}
    euvd = {}
    for v in js(raw["ENISA EUVD"]) or []:
        for c in text.cves_in(v.get("aliases")):
            euvd[c] = v
    week = {r["vulnerability"].upper(): r["count"] for r in js(raw["CIRCL sightings"]) or []}
    circl_x = {r["vulnerability"].upper(): r["count"] for r in js(raw["CIRCL exploited"]) or []}
    hype = {}
    for it in text.parse_feed(raw["CVEmon"]) if raw["CVEmon"] else []:
        m = re.search(r"Hype Score:\s*(\d+)", it["body"])
        for c in text.cves_in(it["title"]):
            hype[c] = int(it["extra"].get("hypescore") or (m.group(1) if m else 0))
    recent = nvd_recent(raw)
    ms, talk, chain = streams.msrc(raw, now), streams.social(raw, cache, now), streams.supply_chain(raw)
    adv = {c: it for it in advisories for c in it["cves"]}

    in_news = {}
    for a in articles:
        if not a["digest"]:
            for c in a["cves"]:
                in_news.setdefault(c, []).append(a)

    # Which CVEs are worth a full record: anything with fresh evidence, most evidence first.
    found = {n: cs for n, cs in (("euvd", euvd), ("circl_exploited", {c for c in circl_x if text.CVE.fullmatch(c)}), ("msrc_exploited", {c for c, v in ms.items() if v["exploited"]})) if cs}
    said = remember(state, found, now)
    year = datetime.fromtimestamp(now, timezone.utc).year
    rank = {}

    def add(cs, w):
        for c in cs:
            if text.CVE.fullmatch(c):
                rank[c] = rank.get(c, 0) + w
    add((c for c, v in kev.items() if now - (text.to_ts(v["dateAdded"]) or 0) < 60 * DAY), 50)
    add((c for c, v in euvd.items() if now - (euvd_ts(v.get("exploitedSince")) or 0) < 60 * DAY), 40)
    add((c for c, ks in seen.items() if any(t and now - t < NEWS_DAYS * DAY for t in ks.values())), 20)
    add((c for c, r in poc.items() if (r.get("nuclei") or r.get("msf")) and now - (text.to_ts(r.get("published")) or 0) < 60 * DAY), 20)
    add(hype, 30)
    add((c for c, v in ms.items() if v["exploited"]), 40)
    add((c for c, v in ms.items() if v["disclosed"] or v["likely"]), 12)
    add(sorted(talk, key=talk.get, reverse=True)[:80], 12)
    add((c for rows in said.values() for c, t in rows.items() if int(c[4:8]) >= year - 1 and now - t < 60 * DAY), 25)
    add((c for c in circl_x if text.CVE.fullmatch(c) and int(c[4:8]) >= year - 1), 25)  # new and exploited, however few the sightings
    add(sorted(circl_x, key=circl_x.get, reverse=True)[:150], 10)
    add(sorted(week, key=week.get, reverse=True)[:150], 10)
    for c, arts in in_news.items():
        add([c], 6 * len({a["source"] for a in arts}))
    top = sorted(rank, key=lambda c: (-rank[c], c))[:MAX_CVES]

    with ThreadPoolExecutor(8) as ex:
        detail = dict(zip(top, ex.map(lambda c: ssvc_of(f, c), top)))
    f.settle("CVE.org")

    hist = epss_history(f, sorted(top), now)
    f.settle("FIRST EPSS")
    deb = streams.debian(raw, set(top))

    out = []
    for c in top:
        p, d, k, e, n = poc.get(c, {}), detail[c], kev.get(c), euvd.get(c), recent.get(c, {})
        arts = sorted(in_news.get(c, []), key=lambda a: -a["ts"])
        cvss = [row[1] for row in (meta.get(c) or {}).get("cvss", []) if str(row[0]).startswith(("3", "4"))]
        cur, old = hist.get(c, ((epss.get(c) or [None])[0], None))
        s = seen.get(c, {})
        published = text.to_ts(p.get("published")) or n.get("published") or d["published"]
        events = [("kev", text.to_ts(k["dateAdded"]) if k else None), ("euvd", euvd_ts(e.get("exploitedSince")) if e else None), ("published", published)]
        ssvc = remember_ssvc(state, c, d["ssvc"].lower(), now) if d["ssvc"] else state.get("ssvc", {}).get(c)
        if int(c[4:8]) >= year - 1:  # for older CVEs a new sighting is background noise
            events += [(kind, said.get(kind, {}).get(c)) for kind in ("circl_exploited", "msrc_exploited")]
        events.append(("ssvc_active", ssvc if isinstance(ssvc, int) else None))
        if not (e and euvd_ts(e.get("exploitedSince"))):
            events.append(("euvd", said.get("euvd", {}).get(c)))
        events += [(kind, t) for kind, t in s.items()] + [("article", a["ts"]) for a in arts]
        if c in hype:
            events.append(("trending", int(now)))
        if cur is not None and old is not None and cur - old >= 0.1:
            events.append(("epss_jump", int(now - DAY)))
        events = [(kind, t) for kind, t in events if t]
        rec = {
            "id": c, "title": text.clean(p.get("title") or d["title"] or (k or {}).get("vulnerabilityName") or (adv.get(c) or {}).get("title") or p.get("desc") or n.get("desc") or "", 160),
            "desc": text.clean(p.get("desc") or n.get("desc") or (e or {}).get("description") or (k or {}).get("shortDescription") or "", 400),
            "vendors": d["vendors"] or p.get("vendor") or ([k["vendorProject"]] if k else []),
            "products": d["products"] or (p.get("product") or [])[:25] or ([k["product"]] if k else []),
            "cvss": max(cvss, default=None) or n.get("cvss") or (e or {}).get("baseScore"), "epss": cur, "epss_week_ago": old,
            "kev": bool(k), "kev_added": k["dateAdded"] if k else None, "kev_due": k.get("dueDate") if k else None,
            "ransomware": bool(k and k.get("knownRansomwareCampaignUse") == "Known"), "euvd": c in said.get("euvd", {}),
            "msrc_exploited": c in said.get("msrc_exploited", {}), "msrc_disclosed": ms.get(c, {}).get("disclosed", False), "msrc_likely": ms.get(c, {}).get("likely", False),
            "social": talk.get(c, 0), "debian": deb.get(c, {}),
            "circl_exploited": circl_x.get(c, 0) or int(c in said.get("circl_exploited", {})), "sightings_week": week.get(c, 0), "ssvc_active": isinstance(ssvc, int), "ssvc_poc": d["ssvc"].lower() == "poc",
            "nuclei": bool(p.get("nuclei")), "metasploit": bool(p.get("msf")), "exploitdb": bool(p.get("edb")), "vulhub": bool(p.get("vulhub")), "pocs": len(p.get("poc") or []),
            "hype": hype.get(c, 0), "outlets": len({a["source"] for a in arts}), "published_ts": published,
            # Honeypots see old bugs scanned for ever: that is background noise, so it only keeps a recent CVE fresh.
            "last_evidence": max([t for _, t in events] + ([int(now - DAY)] if circl_x.get(c) and now - (published or 0) < score.F["freshness"]["background_after_days"] * DAY else []), default=None),
            "events": sorted(({"kind": kind, "ts": t} for kind, t in events if kind not in ("article", "trending")), key=lambda v: -v["ts"])[:10],
            "articles": [{q: a[q] for q in ("title", "url", "source", "ts")} for a in arts[:8]], **d["facts"],
        }
        if not rec["tech"]:  # sparse record: fall back on the words we have
            rec["tech"], rec["tech_class"] = enrich.tech_of(" | ".join([rec["title"], *rec["vendors"], *rec["products"][:5]]))
        for q in ("actors", "malware", "sectors"):
            rec[q] = sorted({t for a in arts if len(a["cves"]) <= 3 for t in a[q]})[:6]
        rec.update(score.threat(rec, now))
        rec["momentum"] = score.momentum(events, now)
        rec["stage"] = score.stage(rec)
        out.append(rec)
    out.sort(key=lambda r: (-r["threat"], -r["momentum"], r["id"]))

    threat = {r["id"]: r["threat"] for r in out}
    facts = {r["id"]: r for r in out}
    groups = stories.cluster(articles)
    st = [stories.publishable(s, now, threat) for s in groups + stories.digests(articles)]
    happened = {id(g): e for g, e in eventlog.build(groups, state.setdefault("events", {}), facts, now)}
    for g, s in zip(groups, st):
        s["event"] = happened[id(g)]["id"] if id(g) in happened else None
    for s in st:  # a story is also about the products of the CVEs it names
        for q in ("tech", "tech_class"):
            s[q] = list(dict.fromkeys(s[q] + [t for c in s["cves"][:3] if c in facts for t in facts[c][q]]))[:6]
        s["weakness"] = sorted({t for c in s["cves"][:3] if c in facts for t in facts[c]["weakness"]})
        s["threat"] = max((threat.get(c, 0) for c in s["cves"]), default=0)
    ev = [eventlog.publishable(g, happened[id(g)], s) for g, s in zip(groups, st) if id(g) in happened]
    ev.sort(key=lambda e: (-e["heat"], e["id"]))
    st = sorted((s for s in st if s["heat"] > 0), key=lambda s: (-s["heat"], s["id"]))[:600]
    up = [{"title": u["title"], "url": u["url"], "ts": u["ts"], "body": text.clean(u["body"], 260)} for u in upcoming]
    fresh = sorted(recent.values(), key=lambda r: -(r["published"] or 0))
    extra = {"supply_chain.json": chain, "ransomware.json": streams.ransomware(raw, cache, now), "internet.json": streams.internet(raw, state, now),
             "events.json": ev, "providers.json": streams.providers(raw), "eol.json": streams.eol(raw, now)}
    return out, st, up, fresh, len(articles), extra


def write(out_dir, name, obj):
    body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    (out_dir / name).write_bytes(body)
    return {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out")
    ap.add_argument("--cache", default=".cache")
    ap.add_argument("--state")
    a = ap.parse_args()
    now, out_dir = time.time(), Path(a.out)
    feeds = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    state_f = Path(a.state or out_dir / "state.json")
    state = json.loads(state_f.read_text(encoding="utf-8")) if state_f.exists() else {}
    f = Fetcher(a.cache, now)
    raw = fetch_all(f, feeds, now)
    if not f.status["CISA KEV"]["ok"]:  # CISA's own mirror
        raw["CISA KEV"] = f.get("CISA KEV", "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", 0, need(dict)) or raw["CISA KEV"]
    if not raw["CISA KEV"] or not raw["PoC Index"]:
        raise SystemExit("a core source has never been fetched; nothing written")
    cves, st, up, fresh, n_articles, extra = build(raw, f, feeds, state, a.cache, now)
    if not cves or not st:
        raise SystemExit("empty result; nothing written")
    f.prune()
    ok = sum(1 for s in f.status.values() if s["ok"])
    status = {"generated": int(now), "sources_ok": ok, "sources_total": len(f.status), "articles": n_articles, "cves": len(cves), "stories": len(st),
              "sources": [{"name": n.removeprefix("feed:").replace("status:", "status page: "), **s} for n, s in sorted(f.status.items(), key=lambda kv: (kv[1]["ok"], kv[0]))]}
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {n: write(out_dir, n, o) for n, o in (("signals.json", cves), ("stories.json", st), ("upcoming.json", up), ("recent.json", fresh),
                                                  ("status.json", status), ("state.json", state), *extra.items())}
    write(out_dir, "manifest.json", {"version": 1, "generated": int(now), "files": files})
    print(f"{len(cves)} CVEs, {len(st)} stories from {n_articles} articles, {len(fresh)} new CVEs, {ok}/{len(f.status)} sources")
    for s in status["sources"]:
        if not s["ok"]:
            print("  failed:", s["name"], s["error"], "(using the last good copy)" if s["at"] else "(no copy yet)")


if __name__ == "__main__":
    main()
