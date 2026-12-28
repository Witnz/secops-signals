"""Saved filters over the data: each view becomes one ready-made list for a dashboard. Standard library only.

  {"name": "Edge devices under attack", "from": "cves", "where": {"stage": "exploited", "tech_class": "network edge"}, "limit": 10}

from:   "cves", "stories" or "events"
where:  every condition must hold. A condition is
          a value or a list      any of these; for fields that hold lists, any overlap
          true / false           set, or empty
          {"min": 60}, {"max": 5}, {"days": 7}   numbers; "days" is the age of a time field
          {"all": [...]}, {"none": [...]}        every one of these; not one of these
        "text" searches headline, description and article titles for whole words or phrases.
any:    a list of "where" blocks, of which at least one must hold
sort:   a field, highest first; "-field" for lowest first
"""
import re
from collections import Counter

FACETS = {"cves": ("stage", "mine", "tech", "tech_class", "weakness", "attack", "actors", "malware", "sectors"),
          "stories": ("kind", "mine", "tags", "tech", "tech_class", "weakness", "actors", "malware", "sectors", "regions", "groups", "outlets"),
          "events": ("type", "stage", "fix", "mine", "about", "tags", "tech", "tech_class", "weakness", "actors", "malware", "sectors", "regions", "groups", "outlets")}
SORT = {"cves": "priority", "stories": "rank", "events": "rank"}
SHOW = {"cves": ("id", "title", "url", "threat", "priority", "momentum", "stage", "mine", "why_text", "epss_pct", "cvss", "kev_due", "last_evidence", "published_ts", "tech", "tech_class", "weakness", "attack", "actors", "malware", "sectors"),
        "stories": ("title", "url", "source", "heat", "threat", "last", "kind", "tags", "tech", "tech_class", "actors", "malware", "sectors", "regions", "groups", "outlets", "cves", "mine", "early", "outlet_count", "articles"),
        "events": ("id", "type", "title", "url", "source", "stage", "fix", "kev", "timeline", "changed_at", "changed_step", "about", "heat", "threat", "first", "last", "tags", "tech", "tech_class", "actors", "malware", "sectors", "regions", "groups", "outlets", "cves", "mine", "outlet_count", "articles")}
OPS = {"min", "max", "days", "all", "none"}


def slug(s):
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def norm(s):
    return " " + re.sub(r"[^a-z0-9]+", " ", str(s).lower()).strip() + " "


def text_of(r):
    return norm(" | ".join([r.get("title") or "", r.get("desc") or "", *(a["title"] for a in r.get("articles") or [])]))


def holds(r, field, want, now):
    if field == "text":
        t = text_of(r)
        has = {w: norm(w) in t for w in ([want] if isinstance(want, str) else want.get("all", []) + want.get("none", []) if isinstance(want, dict) else want)}
        if isinstance(want, dict):
            return all(has[w] for w in want.get("all", [])) and not any(has[w] for w in want.get("none", []))
        return any(has.values())
    v = r.get(field)
    if isinstance(want, bool):
        return bool(v) == want
    have = {str(x).lower() for x in (v if isinstance(v, list) else [v]) if x is not None}
    if isinstance(want, dict):
        low = {k: {str(x).lower() for x in want[k]} for k in ("all", "none") if k in want}
        return not ("min" in want and (v is None or v < want["min"]) or "max" in want and (v is None or v > want["max"]) or "days" in want and now - (v or 0) > want["days"] * 86400
                    or low.get("all", set()) - have or low.get("none", set()) & have)
    return bool(have & {str(x).lower() for x in (want if isinstance(want, list) else [want])})


def check(view, rows):
    """A mistyped filter should be an error, not an empty list that looks like good news."""
    name = view.get("name", "?")
    if view.get("from") not in FACETS:
        raise SystemExit(f"view '{name}': \"from\" must be one of {', '.join(FACETS)}")
    if odd := set(view) - {"name", "from", "where", "any", "sort", "limit"}:
        raise SystemExit(f"view '{name}': unknown setting {', '.join(sorted(odd))}")
    known = {k for r in rows for k in r} | {"text"}
    for w in [view.get("where", {}), *view.get("any", [])]:
        for field, want in w.items():
            if rows and field not in known:
                raise SystemExit(f"view '{name}': no field '{field}'; there is {', '.join(sorted(known))}")
            if isinstance(want, dict) and (not want or set(want) - (OPS if field != "text" else {"all", "none"})):
                raise SystemExit(f"view '{name}': cannot read the condition on '{field}'")
    if rows and view.get("sort", "").lstrip("-") not in known | {""}:
        raise SystemExit(f"view '{name}': cannot sort by '{view['sort']}'")


def run(views, data, now):
    out = {}
    for v in views:
        rows = data.get(v.get("from")) or []
        check(v, rows)
        key = v.get("sort") or SORT[v["from"]]
        hits = [r for r in rows if all(holds(r, f, w, now) for f, w in v.get("where", {}).items())
                and (not v.get("any") or any(all(holds(r, f, w, now) for f, w in block.items()) for block in v["any"]))]
        hits.sort(key=lambda r: r.get(key.lstrip("-")) or 0, reverse=not key.startswith("-"))
        if slug(v["name"]) in out:
            raise SystemExit(f"two views are called '{v['name']}'")
        out[slug(v["name"])] = {"name": v["name"], "from": v["from"], "count": len(hits), "items": [{k: r.get(k) for k in SHOW[v["from"]]} for r in hits[: v.get("limit", 15)]]}
    return out


def facets(data):
    """Every value you can filter on, with how often it occurs."""
    out = {}
    for kind, fields in FACETS.items():
        out[kind] = {}
        for f in fields:
            n = Counter(x for r in data[kind] for x in (r[f] if isinstance(r.get(f), list) else [r.get(f)]) if x)
            out[kind][f] = [{"name": k, "count": c} for k, c in n.most_common(60)]
    return out
