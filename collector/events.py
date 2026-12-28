"""Events: a group of articles that reports something that happened. What it is, who it is about, what stage it has reached and
how it got there. Every step has a date and a link to whoever said so. No AI: facts from the CVE data first, headline wording second.

An event keeps its ID for as long as it is remembered. Grouping starts afresh on every run, so each group is compared with the events
of earlier runs by the addresses of its articles.
"""
import hashlib
import re
from collections import Counter

from . import enrich

DAY = 86400
KEEP_DAYS = 90
VULN_ORDER = ("disclosed", "exploit public", "exploited")
INCIDENT_ORDER = ("reported", "denied", "confirmed", "arrests", "resolved")
SIDE = ("no fix yet", "fix available", "in CISA KEV", "claimed")  # on the timeline, but not a stage


def _i(s):
    return re.compile(s, re.I)


TYPES = [
    ("supply chain", _i(r"supply.chain|\b(?:malicious|compromised|trojani[sz]ed|backdoored|poisoned)\b.{0,30}\b(?:packages?|extensions?|librar\w+|plugins?|npm|pypi|repos\w*)\b|\bcompromised on (?:pypi|npm)\b|\bbackdoor(?:ed)? (?:hidden )?in\b|\bCI(?:/CD)? (?:incident|breach)")),
    ("arrest", _i(r"\barrest(?:s|ed)?\b|\bindict\w*|\bsentenced\b|\bextradit\w+|\bpleads? guilty\b|\bseiz(?:es?|ed|ure)\b|\btakedown\b|\bdismantl\w+|\bbusts\b|\bcharged (?:with|over|in)\b")),
    ("theft", _i(r"\bheist\b|\bdrain(?:s|ed)\b|\b(?:steal|stole|stolen|theft)\b.{0,30}\$\d|\$\d[\d.,]*\s?(?:[kmb]\b|million|billion).{0,30}\b(?:stolen|theft|exploit)\b|\btheft of\b.{0,30}\b(?:cash|crypto|funds)\b|\bsteal\w* .{0,20}\bfunds\b")),
    ("ransomware", _i(r"\bransomware\b|\bextort\w+")),
    ("breach", _i(r"\b(?:data|security|cyber(?:security)?) (?:breach|incident)\b|\bbreach(?:es|ed)?\b.{0,60}\b(?:expos\w+|affect\w+|impact\w+|leak\w*|disclos\w+|customers?|records?|accounts)\b|\b(?:confirms?|discloses?|reports?|suffers?|admits?|denies)\b.{0,40}\b(?:breach|leak|hack|cyber.?attack|unauthori[sz]ed access)"
                  r"|\bbreach: \d+ accounts|\bcyber.?attacks?\b.{0,25}\b(?:on|against|hits?|leaves|behind)\b|\bhit by\b.{0,25}\b(?:hack|cyber.?attacks?|breach)|\bhackers? (?:steal|stole)\b|\bskimm\w+")),
    ("outage", _i(r"\boutages?\b|\bservice disruption\b|\bknocked offline\b|\bdowntime\b")),
    ("malware", _i(r"\bmalware\b|\bbackdoor\b|\bbotnet\b|\bstealer\b|\bspyware\b|\bwiper\b|\bRAT\b|\bworm\b|\btrojan\b|\bphishing (?:kit|campaign)\b")),
    ("vulnerability", enrich.KINDS["vulnerability"]),
]
NOT_FIXED = _i(r"\bun-?patched\b(?! (?:\S+ ){0,3}(?:servers?|systems?|devices?|instances?|appliances?|machines?|hosts?|installations?|customers?)\b)|\bno (?:\w+ ){0,2}(?:fix|patch|updates?)\b|\bwithout (?:an? )?(?:\w+ )?(?:fix|patch)\b|\b(?:fix(?:es)?|patch(?:es)?|updates?) (?:is |are )?(?:due|coming|pending|expected|planned|delayed)\b|\b(?:awaiting|waiting for|yet to be) (?:an? )?(?:fix\w*|patch\w*)\b|\b(?:not|never) (?:yet|be) (?:be )?(?:fixed|patched)\b")
NEUTRAL = _i(r"\b(?:before|prior to|ahead of) (?:the |an? )?(?:\w+ )?(?:patch\w*|fix\w*)\b|\bpatch tuesday\b|\bincomplete (?:fix|patch)\b|\bbypass(?:es)? (?:the )?(?:fix|patch)\b|\bfix/\S+|\b(?:is|was|are|were|has|have)(?:n[’']t| not) (?:been )?(?:patched|fixed)\b")
FIXED = _i(r"\b(?:hot)?fix(?:es|ed)?\b|\bpatch(?:es|ed)?\b|\bsecurity updates?\b|\bupgrade to\b|\brisolt[aei]\b|\baggiornament\w+ di sicurezza\b|\bactualizaci\w+ de seguridad\b|\bmises? à jour de sécurité\b|\bSicherheitsupdates?\b")
NOT_EXPLOITED = _i(r"\b(?:could|can|may|might|lets?|allows?) .{0,40}\bexploit\w*|\bnot (?:been |being |yet )?(?:\w+ )?exploited\b|\bno (?:evidence|signs?|reports?) of (?:\w+ )?exploit\w*|\bisn.t (?:\w+ )?exploit\w*|\bexploitation (?:more |less )?(?:likely|unlikely|possible)\b")
EXPLOIT_PUBLIC = _i(r"\bpublic exploits?\b|\bexploits? (?:code )?(?:released|published|available|demo)\b|\bproof.of.concept\b|\bPoC\b|\bdemonstrat\w+\b.{0,30}\battack\b|\bexploit chain\b")
EXPLOITED = _i(r"\bexploited\b|\bactive(?:ly)? exploit\w+|\bexploitation (?:in the wild|hits|of|detected|attempts?)\b|\bin the wild\b|\bunder (?:active )?attack\b|\b(?:hackers?|attackers?|threat actors?|criminals?|gangs?) (?:are )?(?:actively )?(?:exploit|abus)(?:e|es|ing)?\b"
               r"|\battacks? (?:hits?|observed|underway)\b|\bzero.day attacks?\b|\bzero.days? hit by\b|\bsfruttamento\b|\bausgenutzt\b|\bexploitées?\b|\bactivement exploit\w+|\bexplotaci[oó]n activa\b|\bto deploy\b.{0,40}\b(?:malware|ransomware|stealers?|backdoors?|web.?shells?)\b")
DENIED = _i(r"\bden(?:y|ies|ied)\b|\brefutes?\b|\bno evidence of (?:a )?(?:breach|compromise)\b")
CLAIMED = _i(r"\bclaim(?:s|ed)?\b|\balleged(?:ly)?\b|\boffered (?:on|for)\b|\bfor sale\b")
CONFIRMED = _i(r"\bconfirm(?:s|ed)?\b|\bdisclos(?:es|ed)\b|\badmits?\b|\bnotif(?:y|ies|ied)\b|\backnowledg\w+|\bwarns? (?:of|some|customers|about) .{0,40}\bbreach\b|\bcontacts? .{0,20}customers\b")
ARRESTS = TYPES[1][1]
RESOLVED = _i(r"\brestored\b|\bback online\b|\bservices? resum\w+|\brecovered from\b")
FACTS = {"kev": ("in CISA KEV", "CISA KEV"), "euvd": ("exploited", "ENISA EUVD"), "msrc_exploited": ("exploited", "Microsoft"), "circl_exploited": ("exploited", "CIRCL sightings"),
         "ssvc_active": ("exploited", "CISA SSVC"), "nuclei": ("exploit public", "Nuclei"), "metasploit": ("exploit public", "Metasploit"), "exploitdb": ("exploit public", "Exploit-DB"),
         "poc": ("exploit public", "PoC Index"), "published": ("disclosed", "CVE record")}


def said(title, vuln):
    """Steps a headline reports."""
    if vuln:
        out = []
        rest = NOT_EXPLOITED.sub(" ", title)
        if EXPLOITED.search(EXPLOIT_PUBLIC.sub(" ", rest)):
            out.append("exploited")
        if EXPLOIT_PUBLIC.search(rest):
            out.append("exploit public")
        plain = NEUTRAL.sub(" ", title)
        if NOT_FIXED.search(plain):
            out.append("no fix yet")
        elif FIXED.search(plain):
            out.append("fix available")
        return out
    if DENIED.search(title):
        return ["denied"]
    return [n for n, rx in (("confirmed", CONFIRMED), ("claimed", CLAIMED), ("arrests", ARRESTS), ("resolved", RESOLVED)) if rx.search(title)]


def subject(s):
    """The CVEs a group is about: in a headline, or in at least half the articles."""
    n = Counter(c for a in s["articles"] for c in a["cves"] if c in s["focus"])
    return sorted((c for c in n if c in s.get("in_title", ()) or n[c] * 2 >= len(s["articles"])), key=lambda c: (-n[c], c))[:5]


def type_of(s, cves):
    votes = Counter()
    for a in s["articles"]:
        t = next((t for t, rx in TYPES if rx.search(a["title"])), None)
        if t in ("malware", "breach", "ransomware") and set(a["cves"]) & set(cves) and VULNISH.search(a["title"]):
            t = "vulnerability"
        votes[t] += 1
    votes.pop(None, None)
    if not votes:
        return "vulnerability" if cves else None
    best = max(votes, key=lambda t: (votes[t], t != "vulnerability"))
    return best if votes[best] * 5 >= len(s["articles"]) * 2 else "vulnerability" if cves else None


VULNISH = _i(r"\bCVE-\d|\bflaws?\b|vulnerabilit|zero.?day|\bRCE\b")


def add(steps, step, ts, source, url, now, cve=None):
    old = steps.get(step)
    if old is None or ts < old["ts"]:
        steps[step] = {"step": step, "ts": int(ts), "source": source, "url": url, "seen": old["seen"] if old else int(ts if now is None else now), **({"cve": cve} if cve else {})}


def gather(steps, kind, articles, cves, facts, now):
    """Facts from the CVE data first; then what headlines say. now: when we learned it; None on a first run, which has no news."""
    vuln = kind == "vulnerability"
    if cves:
        for c in cves:
            for e in (facts.get(c) or {}).get("events", []):
                if e["kind"] in FACTS and e["ts"]:
                    step, who = FACTS[e["kind"]]
                    add(steps, step, e["ts"], who, "https://vulnerability.circl.lu/vuln/" + c, now, c)
            if "in CISA KEV" in steps and "exploited" not in steps:
                add(steps, "exploited", steps["in CISA KEV"]["ts"], "CISA KEV", steps["in CISA KEV"]["url"], now, c)
    told = [(a, (said(a["title"], True) if vuln or cves else []) + ([] if vuln else said(a["title"], False))) for a in articles]
    not_yet = max((a["ts"] for a, new in told if "no fix yet" in new), default=0)
    if "fix available" in steps and steps["fix available"]["ts"] <= not_yet:  # someone was too early: a later headline says there is none
        del steps["fix available"]
    for a, new in sorted(told, key=lambda x: x[0]["ts"]):
        for step in new:
            if step == "fix available" and a["ts"] <= not_yet:
                continue
            add(steps, step, a["ts"], a["source"], a["url"], now)
    if articles:
        a = min(articles, key=lambda a: a["ts"])
        first = VULN_ORDER[0] if vuln else INCIDENT_ORDER[0]
        if first not in steps and not any(t["ts"] <= a["ts"] and t["step"] in (VULN_ORDER if vuln else INCIDENT_ORDER) for t in steps.values()):
            add(steps, first, a["ts"], a["source"], a["url"], now)
    return steps


def stage(kind, steps):
    order = VULN_ORDER if kind == "vulnerability" else INCIDENT_ORDER
    return max((s for s in steps if s in order), key=order.index, default=order[0])


def fix(steps):
    return "available" if "fix available" in steps else "none yet" if "no fix yet" in steps else None


def worth_it(kind, s, steps, about):
    """Most articles are not events: opinion, research, product news and the daily stream of routine advisories."""
    if kind is None or s.get("listing"):
        return False
    outlets = len({a["source"] for a in s["articles"]})
    if kind == "vulnerability":
        return outlets >= 2 or stage(kind, steps) != "disclosed"
    if kind == "malware":
        return outlets >= 2 or any(a["malware"] for a in s["articles"])
    return bool(about or any(a["regions"] for a in s["articles"]))


def _h(url):
    return hashlib.sha256(url.encode()).hexdigest()[:12]


def _match(groups, known):
    """group number -> [event IDs], the first one to keep. Each event goes to the group that holds most of its articles."""
    where = {}
    for i, g in enumerate(groups):
        for a in g["articles"]:
            where[_h(a["url"])] = i
    mine = {}
    for eid, e in known.items():
        n = Counter(where[u] for u in e["urls"] if u in where)
        if n:
            mine.setdefault(max(n, key=lambda i: (n[i], -i)), []).append(eid)
    return {i: sorted(ids, key=lambda e: (known[e]["first"], e)) for i, ids in mine.items()}


def build(groups, known, facts, now):
    """groups from match.cluster; known: the events of earlier runs, updated in place. Returns [(group, event)]."""
    for eid in [k for k, e in known.items() if now - e["last"] > KEEP_DAYS * DAY]:
        del known[eid]
    learned = now if known else None
    subjects = [subject(g) for g in groups]
    here = {a["url"] for g in groups for a in g["articles"]}
    taken, out = _match(groups, known), []
    by_cve = {}
    for eid, e in sorted(known.items(), key=lambda kv: (kv[1]["first"], kv[0])):
        for c in e["cves"]:
            by_cve.setdefault(c, eid)
    retired = {x for e in known.values() for x in e["aliases"]}  # an ID is never given out twice
    used = {e for ids in taken.values() for e in ids}
    for i, g in enumerate(groups):
        cves, ids = subjects[i], taken.get(i, [])
        kind = type_of(g, cves)
        if not ids and kind:  # its first articles have aged out, but it is the same CVE
            old = next((by_cve[c] for c in cves if c in by_cve and by_cve[c] not in used), None)
            if old:
                ids = [old]
                used.add(old)
        prior = [known[e] for e in ids]
        if prior and (kind is None or len(prior[0]["urls"]) >= 3):  # settled: a few odd headlines do not turn a flaw into a breach
            kind = prior[0]["type"]
        elsewhere = {c for j, cs in enumerate(subjects) if j != i for c in cs}
        cves = [*cves, *dict.fromkeys(c for e in prior for c in e["cves"] if c not in cves and c not in elsewhere)][:8]
        urls = {a["url"] for a in g["articles"]}
        steps = {}
        for e in prior:
            for t in e["steps"].values():  # a step belongs to its article (or CVE); if that has moved to another group, the step goes too
                if (t["url"] in urls or t["url"] not in here) and (not t.get("cve") or t["cve"] in cves or t["cve"] not in elsewhere):
                    if t["step"] not in steps or t["ts"] < steps[t["step"]]["ts"]:
                        steps[t["step"]] = {**t, "seen": min(t["seen"], steps.get(t["step"], t)["seen"])}
        gather(steps, kind, g["articles"], cves, facts, learned)
        about = g.get("show", [])
        if not prior and not worth_it(kind, g, steps, about):
            continue
        if ids:
            eid = ids[0]
        else:
            first, n = min(g["articles"], key=lambda a: (a["ts"], a["url"]))["url"], 0
            while (eid := "ev-" + _h(first + (str(n) if n else ""))) in known or eid in retired:
                n += 1
        aliases = sorted({x for e in prior for x in e["aliases"]} | set(ids[1:]))
        old_urls = {u for e in prior for u in e["urls"]} - {_h(u) for u in here}
        for x in ids[1:]:
            del known[x]
            retired.add(x)
        known[eid] = {"type": kind, "first": min([g["first"]] + [e["first"] for e in prior]), "last": max([g["last"]] + [e["last"] for e in prior]), "cves": cves, "steps": steps,
                      "aliases": aliases, "urls": sorted(old_urls | {_h(u) for u in urls})}
        out.append((g, {"id": eid, **known[eid]}))
    return out


def extend(e, articles, now):
    """Add articles to a published event: a reader's own feeds, joined on the reader's machine."""
    steps = {s["step"]: s for s in e["timeline"]}
    gather(steps, e["type"], articles, [], {}, now)
    e.update(timeline=in_order(steps), stage=stage(e["type"], steps), fix=fix(steps), last=max([e["last"]] + [a["ts"] for a in articles]))


def in_order(steps):
    return sorted(steps.values(), key=lambda s: (s["ts"], s["step"] in SIDE))


def publishable(g, e, story):
    """story: the same group as stories.publishable gives it (headline, heat, tags, articles)."""
    steps = in_order(e["steps"])
    lead = next((a for a in g["articles"] if any(t == e["type"] and rx.search(a["title"]) for t, rx in TYPES)), g["articles"][0])
    news = [s for s in steps if s["step"] not in ("disclosed", "reported")]
    last = max(news, key=lambda s: (s["seen"], s["ts"]), default=None)
    return {**{k: v for k, v in story.items() if k not in ("id", "kind", "cves", "early", "iocs", "vuln", "names", "event")}, "id": e["id"], "title": lead["title"], "url": lead["url"], "source": lead["source"], "aliases": e["aliases"], "type": e["type"], "cves": e["cves"],
            "about": g.get("show", [])[:4], "stage": stage(e["type"], e["steps"]), "fix": fix(e["steps"]), "kev": "in CISA KEV" in e["steps"], "first": e["first"], "last": e["last"], "timeline": steps,
            "changed": {"step": last["step"], "at": last["seen"]} if last else None}
