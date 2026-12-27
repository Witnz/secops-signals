"""Categories and tags. No AI: word lists (taxonomy.json), facts from the CVE record, and MISP's public lists of groups and malware."""
import json
import re
from collections import Counter
from pathlib import Path

T = json.loads((Path(__file__).parent.parent / "taxonomy.json").read_text(encoding="utf-8"))
FIELDS = ("tags", "sectors", "regions", "tech", "tech_class", "actors", "malware")
GALAXY = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/"
CLUSTERS = {"threat-actor": "actors", "ransomware": "malware", "stealer": "malware", "backdoor": "malware", "botnet": "malware", "rat": "malware", "tool": "malware"}


def _rx(terms):
    exact = [t for t in terms if t in T["case_sensitive"]]
    loose = [t for t in terms if t not in T["case_sensitive"]]
    parts = (["(?i:" + "|".join(loose) + ")"] if loose else []) + (["(?:" + "|".join(exact) + ")"] if exact else [])
    return re.compile(r"(?<![\w.-])(?:" + "|".join(parts) + r")(?!\w)")


KINDS = {k: _rx(v) for k, v in T["kinds"].items()}
LISTS = {f: {k: _rx(v) for k, v in T[key].items()} for f, key in (("tags", "topics"), ("sectors", "sectors"), ("regions", "regions"))}
TECH = {name: (cls, _rx(terms)) for cls, rows in T["tech"].items() for name, terms in rows.items()}
WEAKNESS = {f"CWE-{n}": name for name, ids in T["weakness"].items() for n in ids}
CONTEXT = re.compile(r"\b(?:" + T["name_context"] + r")\b", re.I)
FALLBACK = {"vendor": "advisory", "national": "advisory", "advisory": "advisory", "disclosure": "vulnerability", "research": "research"}


def tech_of(s):
    names = [n for n, (_, rx) in TECH.items() if rx.search(s)]
    return names, sorted({TECH[n][0] for n in names})


def article(a):
    """Tags come from the headline and opening lines: further down, feeds carry adverts and links to other stories."""
    head = a["title"] + " . " + a["body"][:450]
    a["kind"] = next((k for k, rx in KINDS.items() if rx.search(a["title"])), None) or ("vulnerability" if a["cves"] else FALLBACK.get(a["group"], "other"))
    for field, rows in LISTS.items():
        a[field] = [k for k, rx in rows.items() if rx.search(head)]
    a["tech"], a["tech_class"] = tech_of(head)
    a["actors"], a["malware"] = [], []
    return a


def load_names(raw):
    """lower-case name -> (field, name to show)"""
    out, skip = {}, set(T["name_skip"]) | {n.lower() for n in TECH}
    for cluster, field in CLUSTERS.items():
        try:
            rows = json.loads(raw.get("MISP " + cluster) or b"{}").get("values", [])
        except (ValueError, AttributeError):
            continue
        for r in rows:
            if not isinstance(r, dict):
                continue
            show = re.sub(r"\s*\((?:fake|.{1,30})\)$|\s+(?:ransomware|botnet)$", "", str(r.get("value", "")), flags=re.I).strip()
            for n in [show, *((r.get("meta") or {}).get("synonyms") or [])]:
                n = re.sub(r"\s+(?:ransomware|botnet|group|gang)$", "", str(n), flags=re.I).strip()
                key = " ".join(re.findall(r"[a-z0-9]+", n.lower()))
                if 4 <= len(key) <= 40 and len(key.split()) <= 3 and not key.isdigit() and key not in skip:
                    out.setdefault(key, (field, show))
    return out


def tag_names(articles, names):
    """Many names are ordinary words (Play, Royal, August). So a name counts only if it is well known (taxonomy.json), has an
    unmistakable shape (BlackLock, UNC1234), is several capitalised words, or stands beside a word such as 'ransomware'."""
    known = set(T["name_known"])
    for a in articles:
        s = a["title"] + " . " + a["body"][:1500]
        toks = [(m.group(), m.start(), m.end()) for m in re.finditer(r"[A-Za-z0-9]+", s)]
        found, i = Counter(), 0
        while i < len(toks):
            for n in (3, 2, 1):
                part = toks[i:i + n]
                key = " ".join(t[0].lower() for t in part)
                hit = names.get(key) if len(part) == n else None
                if not hit or not all(t[0][0].isupper() or t[0][0].isdigit() for t in part) or any(not re.fullmatch(r"[ -]?", s[x[2]:y[1]]) for x, y in zip(part, part[1:])):
                    continue
                word = part[0][0]
                shaped = n > 1 or re.search(r"[a-z][A-Z]|[A-Z]{2}[a-z]{2}|[A-Za-z]{2}\d", word)
                if key in known or shaped or CONTEXT.search(s[part[-1][2]:part[-1][2] + 14]) or CONTEXT.search(s[max(0, part[0][1] - 12):part[0][1]]):
                    found[hit] += 1
                    i += n - 1
                    break
            i += 1
        for (field, show), _ in found.most_common(12):
            if show not in a[field] and len(a[field]) < 6:
                a[field].append(show)
    return articles


def merge(arts):
    """Tags of a story: what at least a third of its articles share."""
    out = {f: [t for t, n in Counter(t for a in arts for t in a[f]).most_common(6) if n * 3 >= len(arts)] for f in FIELDS}
    out["kind"] = Counter(a["kind"] for a in arts).most_common(1)[0][0]
    return out


def cve(container, ssvc, words):
    """Facts from the CVE record: weakness, what an attacker needs, CISA's view on automation and impact. words: vendors, products, title."""
    parts = [container.get("cna", {}), *container.get("adp", [])]
    cwes = sorted({d["cweId"] for p in parts for t in p.get("problemTypes", []) for d in t.get("descriptions", []) if re.fullmatch(r"CWE-\d+", str(d.get("cweId")))})
    vec = [v["vectorString"] for p in parts for m in p.get("metrics", []) for k, v in m.items() if k.startswith("cvssV") and isinstance(v, dict) and v.get("vectorString")]
    vec = next((v for v in vec if v.startswith("CVSS:3")), vec[0] if vec else "")
    v = dict(x.split(":", 1) for x in vec.split("/") if ":" in x)
    names, cls = tech_of(words)
    need = [label for label, ok in (("remote", v.get("AV") == "N"), ("no login", v.get("PR") == "N"), ("no click", v.get("UI") == "N"), ("easy", v.get("AC") == "L")) if ok]
    if ssvc.get("Automatable", "").lower() == "yes":
        need.append("automatable")
    if ssvc.get("Technical Impact", "").lower() == "total":
        need.append("full control")
    return {"cwe": cwes[:4], "weakness": sorted({WEAKNESS[c] for c in cwes if c in WEAKNESS}), "attack": need, "tech": names, "tech_class": cls}
