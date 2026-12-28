"""Feeds you would rather not name in public: fetched and parsed on this machine, then joined to the downloaded stories.

They get the collector's own treatment (HTTPS only, hardened XML parsing, markup removed, last good copy kept),
and they count as evidence for the CVEs they name, as they would in the collector.
"""
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from collector import enrich, events, main as collector, match, score, stories, streams  # noqa: E402
from collector.net import Fetcher  # noqa: E402


def merge(data, feeds, cache, now):
    pages = {x["name"]: x["url"].rstrip("/") for x in feeds if x["group"] == "status"}
    feeds = [x for x in feeds if x["group"] != "status"]
    if bad := [x["name"] for x in feeds if x["group"] not in stories.GROUPS]:
        raise SystemExit(f"unknown group for: {', '.join(bad)}")
    f = Fetcher(cache, now, tries=2)
    jobs = [("feed:" + x["name"], collector.source_url(x, now), x.get("every", 0), collector.source_ok(x), x["name"] + x["url"] if "{" in x["url"] else None) for x in feeds]
    jobs += [("status:" + n, u + "/api/v2/summary.json", 0, collector.need(dict)) for n, u in pages.items()]
    with ThreadPoolExecutor(8) as ex:
        raw = dict(zip([j[0] for j in jobs], ex.map(lambda j: f.get(*j), jobs)))
    f.prune()

    articles, _, _ = collector.load_articles(raw, feeds, cache, now)
    product = {x["name"]: x.get("product") for x in feeds}
    articles = [a for a in articles if a["source"] in product]  # a feed taken off the list goes at once
    for a in articles:
        a["listing"] = True  # too few articles to tell names from ordinary words: among themselves only a shared CVE joins them
        p = product[a["source"]]
        if p and p.lower() not in a["title"].lower():  # release feeds often give only a version number
            a["title"] = f"{p}: {a['title']}"

    named = {}
    for a in articles:
        if not a["digest"]:
            for c in a["cves"]:
                named.setdefault(c, []).append(a)
    for r in data["signals"]:
        if arts := named.get(r["id"]):
            r["articles"] = sorted(r["articles"] + [{k: a[k] for k in ("title", "url", "source", "ts")} for a in arts], key=lambda a: -a["ts"])[:8]
            r["outlets"] += len({a["source"] for a in arts})
            r["last_evidence"] = max([r["last_evidence"] or 0] + [a["ts"] for a in arts])
            r.update(score.threat(r, now))
            r["momentum"] = max(r["momentum"], score.momentum([(e["kind"], e["ts"]) for e in r["events"]] + [("article", a["ts"]) for a in r["articles"]], now))
            r["stage"] = score.stage(r)
    data["signals"].sort(key=lambda r: (-r["threat"], -r["momentum"], r["id"]))

    threat = {r["id"]: r["threat"] for r in data["signals"]}
    def same(old, new, articles):
        """The same few CVEs, or two names of the public story in one of your headlines."""
        return len(old["cves"]) <= 5 and set(old["cves"]) & set(new["cves"]) or any(len(match.keys(a["title"]) & set(old.get("names", [])[:6])) >= 2 for a in articles)

    for s in stories.cluster(articles) + stories.digests(articles):
        new = stories.publishable(s, now, threat)
        new["weakness"], new["threat"] = [], max((threat.get(c, 0) for c in new["cves"]), default=0)
        new["mine"] = sorted({product[o] for o in new["outlets"] if product[o]})
        for e in data.get("events", []):
            if not s["articles"][0]["digest"] and same(e, new, s["articles"]):
                events.extend(e, s["articles"], now)
                e.update(outlets=sorted({*e["outlets"], *new["outlets"]}), count=e["count"] + new["count"], mine=sorted({*e.get("mine", []), *new["mine"]}),
                         articles=sorted(e["articles"] + new["articles"], key=lambda a: -a["ts"])[:15])
                break
        old = next((o for o in data["stories"] if same(o, new, s["articles"])), None)
        if old is None:
            if new["heat"] > 0:
                data["stories"].append(new)
            continue
        old.update(outlets=sorted({*old["outlets"], *new["outlets"]}), count=old["count"] + new["count"], last=max(old["last"], new["last"]), heat=max(old["heat"], new["heat"]),
                   early=False, **{q: list(dict.fromkeys(old.get(q, []) + new[q]))[:6] for q in (*enrich.FIELDS, "groups", "labels")}, mine=sorted({*old.get("mine", []), *new["mine"]}), articles=sorted(old["articles"] + new["articles"], key=lambda a: -a["ts"])[:15])

    if pages:
        data["providers"] += streams.providers(raw, pages)
    st = data["status"]
    st["sources"] += [{"name": n.split(":", 1)[1] + " (private)", **s} for n, s in f.status.items()]
    st["sources_ok"] += sum(s["ok"] for s in f.status.values())
    st["sources_total"] += len(f.status)
    st["articles"] += len(articles)
