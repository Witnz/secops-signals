"""Grouping articles into stories, and tagging them. No AI: word statistics, shared CVEs and word lists."""
import hashlib
import math
import re
from collections import Counter

STOP = set("""the a an and or of to in on for with by from at is are was be been as it its this that how what why when new now via into over under after
before more most using use used uses your you we our their his her they has have had can could will may not no but than then out up down about against
critical vulnerability vulnerabilities flaw flaws bug security cyber attack attacks attackers attacker hackers hacker exploit exploits exploited
exploitation exploiting patch patches patched update updates release releases advisory advisories cve remote code execution rce zero day days zeroday
microsoft google windows linux software researchers threat threats malware data week weekly december january november october 2025 2026 2027
actors actor campaign targets target targeting warns multiple high severity issues issue fixes fixed allows allow through critically actively wild says
first frequently asked questions know need everything report analysis against inside two three million users systems server servers group""".split())
VULN = re.compile(r"\bCVE-\d|vulnerab|zero-?day|0-?day|\bRCE\b|exploit|\bpatch|privilege escalation|authentication bypass|code execution|\bflaw|injection|deserializ|proof.of.concept|\bPoC\b", re.I)
DIGEST = re.compile(r"newsletter|round-?up|week in review|weekly (recap|update)|threat intelligence report|stormcast|patch tuesday|in other news|month in", re.I)
TAGS = {
    "ransomware": r"ransom", "phishing": r"phish|smish|vish", "supply chain": r"supply.chain|npm package|pypi|malicious package|dependency confusion",
    "breach": r"data breach|breach(ed|es)?\b|leak(ed|s)?\b|stolen data", "identity": r"active directory|entra|kerberos|oauth|\bmfa\b|credential",
    "cloud": r"\baws\b|azure|\bgcp\b|kubernetes|cloud", "network edge": r"fortinet|fortigate|\bvpn\b|firewall|cisco|palo alto|ivanti|citrix|sonicwall",
    "nation-state": r"\bapt\d*\b|nation.state|state.sponsored|lazarus|dprk|north korea|china-|russia-|iran-", "ai": r"\bAI\b|\bLLM|agentic|prompt injection",
    "malware": r"malware|backdoor|\bRAT\b|botnet|stealer|loader|\bworm\b|web ?shell",
}
TAGS = {k: re.compile(v, re.I) for k, v in TAGS.items()}
LEAD = ("research", "news", "vendor", "national", "disclosure", "social")  # whose headline a story uses
IOC = {"hashes": re.compile(r"\b[a-f0-9]{64}\b", re.I), "defanged": re.compile(r"\b[\w-]+(?:\[\.\]|\(\.\))[\w.\[\]-]+", re.I)}


def words(a):
    t = Counter()
    for text, weight in ((a["title"], 3), (a["body"][:900], 1)):
        for w in re.findall(r"[a-z0-9][a-z0-9.+-]{2,}", text.lower()):
            w = w.strip(".-+")
            if len(w) > 2 and w not in STOP and not w.isdigit() and not w.startswith("cve-"):
                t[w] += weight
    return t


def annotate(a):
    text, head = a["title"] + " " + a["body"], a["title"] + " " + a["body"][:350]
    a["vuln"] = bool(a["cves"] or VULN.search(a["title"]))
    a["tags"] = [k for k, rx in TAGS.items() if rx.search(head)]
    a["iocs"] = sum(len(set(rx.findall(text))) for rx in IOC.values())
    a["digest"] = bool(DIGEST.search(a["title"])) or len(a["cves"]) > 12  # covers everything, so it is evidence of nothing
    a["words"] = words(a)
    return a


def cluster(articles, threshold=0.34, window=10 * 86400):
    """Join an article to a story when the wording is close enough, or when both are about the same few CVEs."""
    articles = [a for a in articles if not a["digest"]]
    n = len(articles)
    df = Counter(w for a in articles for w in a["words"])
    out, by_cve, by_word = [], {}, {}
    for a in sorted(articles, key=lambda x: x["ts"]):
        v = {w: (1 + math.log(c)) * math.log((n + 1) / df[w]) for w, c in a["words"].items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        v = {w: x / norm for w, x in v.items()}
        focus = a["cves"] if len(a["cves"]) <= 3 else []
        cand = {i for c in focus for i in by_cve.get(c, ())}
        cand |= {i for w in sorted(v, key=v.get, reverse=True)[:8] for i in by_word.get(w, ())}
        best, best_s = None, 0.0
        for i in cand:
            s = out[i]
            if a["ts"] - s["last"] > window:
                continue
            m = math.sqrt(sum(x * x for x in s["vec"].values())) or 1.0
            sim = sum(x * s["vec"].get(w, 0) for w, x in v.items()) / m
            if set(focus) & s["focus"]:
                sim += 0.5
            if sim > best_s:
                best, best_s = i, sim
        if best is None or best_s < threshold:
            best = len(out)
            out.append({"articles": [], "vec": {}, "focus": set(), "last": a["ts"]})
        s = out[best]
        s["articles"].append(a)
        s["last"] = max(s["last"], a["ts"])
        s["focus"] |= set(focus)
        for w, x in v.items():
            s["vec"][w] = s["vec"].get(w, 0) + x
        for c in focus:
            by_cve.setdefault(c, set()).add(best)
        for w in sorted(v, key=v.get, reverse=True)[:8]:
            by_word.setdefault(w, set()).add(best)
    return out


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
    tags = Counter(t for a in arts for t in a["tags"])
    kinds = {a["group"] for a in arts}
    outlets = sorted({a["source"] for a in arts})
    lead = min(arts, key=lambda a: (LEAD.index(a["group"]), a["ts"]))
    return {
        "id": hashlib.sha256(min(a["url"] for a in arts).encode()).hexdigest()[:12],
        "title": lead["title"], "url": lead["url"], "source": lead["source"], "heat": story_score(s, now, cve_threat),
        "first": min(a["ts"] for a in arts), "last": s["last"], "outlets": outlets, "count": len(arts),
        "early": len(outlets) == 1 and "news" not in kinds, "vuln": any(a["vuln"] for a in arts),
        "cves": sorted(s["focus"], key=lambda c: -cve_threat.get(c, 0))[:12], "tags": [t for t, n in tags.most_common(3) if n * 3 >= len(arts)],
        "iocs": sum(a["iocs"] for a in arts),
        "articles": [{k: a[k] for k in ("title", "url", "source", "ts")} for a in sorted(arts, key=lambda a: -a["ts"])[:15]],
    }
