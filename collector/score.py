"""The formulas. Pure functions: a CVE record in, numbers and the reasons behind them out."""
import json
import math
from pathlib import Path

F = json.loads((Path(__file__).parent.parent / "formulas.json").read_text(encoding="utf-8"))
DAY = 86400


def _log(n, full):
    return min(1.0, math.log1p(max(0, n)) / math.log1p(full))


def _strongest(points, extra, cap):
    """The strongest signal counts in full; every further independent one adds a little."""
    p = sorted(points, reverse=True)
    return min(cap, p[0] + extra * (len(p) - 1)) if p else 0.0


def threat(c, now):
    why = []
    e, x = F["exploited"], []
    for key, label in (("kev", "CISA KEV"), ("euvd", "ENISA exploited"), ("msrc_exploited", "Microsoft: exploited"), ("circl_exploited", "exploitation sighted"), ("ssvc_active", "CISA: active")):
        if c.get(key):
            x.append(e[key])
            why.append(label)
    exploited = _strongest(x, e["each_extra_source"], e["max"])
    if exploited and c.get("ransomware"):
        exploited = min(e["max"], exploited + e["ransomware"])
        why.append("ransomware use")

    w, x = F["weaponised"], []
    for key, label in (("metasploit", "Metasploit"), ("nuclei", "Nuclei"), ("exploitdb", "Exploit-DB"), ("vulhub", "Vulhub"), ("ssvc_poc", None)):
        if c.get(key):
            x.append(w[key])
            if label:
                why.append(label)
    if c.get("pocs"):
        x.append(w["poc_max"] * _log(c["pocs"], w["poc_full_at"]))
        why.append(f"{c['pocs']} PoC" + ("s" if c["pocs"] > 1 else ""))
    weaponised = _strongest(x, w["each_extra_kind"], w["max"])

    k = F["likelihood"]
    rise = max(0.0, (c.get("epss") or 0) - c["epss_week_ago"]) if c.get("epss_week_ago") is not None else 0.0
    likelihood = min(k["max"], k["epss"] * (c.get("epss") or 0) + k["rise"] * min(1.0, rise / k["rise_full_at"]))
    if c.get("msrc_likely"):
        likelihood = min(k["max"], likelihood + k["msrc_likely"])
        why.append("Microsoft: exploitation likely")
    if rise >= 0.1:
        why.append(f"EPSS +{round(rise * 100)}pt")

    a = F["attention"]
    attention = min(a["max"], a["outlets"] * _log(c.get("outlets") or 0, a["outlets_full_at"]) + a["hype"] * (c.get("hype") or 0) / 100
                    + a["sightings_week"] * _log(c.get("sightings_week") or 0, a["sightings_full_at"]) + a["social"] * _log(c.get("social") or 0, a["social_full_at"]))
    severity = F["severity"]["max"] * (c.get("cvss") or 0) / 10

    fr = F["freshness"]
    age = max(0.0, (now - (c.get("last_evidence") or c.get("published_ts") or now)) / DAY)
    fresh = fr["floor"] + (1 - fr["floor"]) * 0.5 ** (age / fr["half_life_days"])
    parts = {"exploited": exploited, "weaponised": weaponised, "likelihood": likelihood, "attention": attention, "severity": severity}
    return {"threat": round(sum(parts.values()) * fresh), "parts": {n: round(v, 1) for n, v in parts.items()}, "freshness": round(fresh, 2),
            "confidence": sum(1 for v in parts.values() if v > 0), "why": why}


def momentum(events, now):
    """How much new evidence arrived lately. events: [(kind, ts)]; each fades with a half-life of a few days."""
    m, best = F["momentum"], {}
    total = 0.0
    for kind, ts in events:
        if not ts or ts > now + DAY:
            continue
        v = m.get(kind, 0) * 0.5 ** (max(0, now - ts) / 3600 / m["half_life_hours"])
        if kind in ("article", "poc"):
            best.setdefault(kind, []).append(v)
        else:
            total += v
    for vals in best.values():  # many articles count, with diminishing returns
        total += sum(v / (i + 1) for i, v in enumerate(sorted(vals, reverse=True)[:12]))
    return round(min(100.0, total))


def stage(c):
    if any(c.get(k) for k in ("kev", "euvd", "msrc_exploited", "circl_exploited", "ssvc_active")):
        return "exploited"
    return "heating" if c["momentum"] >= F["stages"]["heating_momentum"] else "watch"
