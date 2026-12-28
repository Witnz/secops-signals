"""Stories: groups of articles (match.py) with their tags (enrich.py) and how much attention they get."""
import hashlib
import math
import re
from collections import Counter

from . import enrich
from .match import cluster  # noqa: F401

VULN = re.compile(r"\bCVE-\d|vulnerab|zero-?day|0-?day|\bRCE\b|exploit|\bpatch|privilege escalation|authentication bypass|code execution|\bflaw|injection|deserializ|proof.of.concept|\bPoC\b", re.I)
DIGEST = re.compile(r"newsletter|round-?up|week in review|weekly (recap|update)|threat intelligence report|stormcast|patch tuesday|in other news|month in", re.I)
GROUPS = ("research", "news", "vendor", "national", "disclosure", "social")  # kinds of source whose articles become stories
IOC = {"hashes": re.compile(r"\b[a-f0-9]{64}\b", re.I), "defanged": re.compile(r"\b[\w-]+(?:\[\.\]|\(\.\))[\w.\[\]-]+", re.I)}


def annotate(a):
    text = a["title"] + " " + a["body"]
    enrich.article(a)
    a["vuln"] = bool(a["cves"] or VULN.search(a["title"]))
    a["iocs"] = sum(len(set(rx.findall(text))) for rx in IOC.values())
    a["digest"] = bool(DIGEST.search(a["title"])) or len(a["cves"]) > 12  # covers everything, so it is evidence of nothing
    return a


def digests(articles):
    """Newsletters and Patch Tuesday round-ups: worth reading, so each stands alone, but linked to no CVE."""
    return [{"articles": [a], "focus": set(), "last": a["ts"]} for a in articles if a["digest"]]


def story_score(s, now, cve_threat):
    """Heat: independent outlets, weighted by kind of source, fading over days, lifted by the CVEs involved."""
    outlets = {}
    for a in s["articles"]:
        outlets[a["source"]] = max(outlets.get(a["source"], 0), a["weight"])
    spread = min(1.0, math.log1p(sum(outlets.values())) / math.log1p(7))
    fresh = 0.5 ** (max(0, now - s["last"]) / 86400 / 3)
    linked = max((cve_threat.get(c, 0) for c in s["focus"]), default=0) / 100
    return round(100 * fresh * (0.6 * spread + 0.4 * linked))


def publishable(s, now, cve_threat):
    arts = sorted(s["articles"], key=lambda a: (-a["weight"], a["ts"]))
    labels = Counter(t for a in arts for t in a.get("labels", []))
    kinds = {a["group"] for a in arts}
    outlets = sorted({a["source"] for a in arts})
    lead = s["articles"][0]  # match.py puts the most typical one first
    return {
        "id": hashlib.sha256(min(a["url"] for a in arts).encode()).hexdigest()[:12],
        "title": lead["title"], "url": lead["url"], "source": lead["source"], "heat": story_score(s, now, cve_threat),
        "first": min(a["ts"] for a in arts), "last": s["last"], "outlets": outlets, "count": len(arts),
        "early": len(outlets) == 1 and "news" not in kinds, "vuln": any(a["vuln"] for a in arts),
        "cves": sorted(s["focus"], key=lambda c: -cve_threat.get(c, 0))[:12], **enrich.merge(arts), "groups": sorted(kinds), "labels": [t for t, _ in labels.most_common(8)],
        "iocs": sum(a["iocs"] for a in arts), "names": s.get("names", []),
        "articles": [{k: a[k] for k in ("title", "url", "source", "ts")} for a in sorted(arts, key=lambda a: -a["ts"])[:15]],
    }
