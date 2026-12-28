"""Which articles are about the same event. No AI: names, wording and shared CVEs, compared against what is normal for each source.

Articles belong together when they share rare words, above all names (companies, products, groups). A name is recognised by how the
news itself writes the word: 'Nexi' is never written in lower case, 'breach' nearly always is.
"""
import math
import re
from collections import Counter, defaultdict

from . import enrich

P = {"title": 3.0, "body": 1.0, "name": 1.7, "names_part": 0.2, "cve": 0.45, "cve_body": 0.3, "other_cve": 0.2, "threshold": 0.3, "merge": 0.4,
     "window_days": 10, "stock": 0.3, "broad": 0.2, "broad_days": 10}
STOP = set("""the a an and or of to in on for with by from at is are was be been as it its this that how what why when new now via into over under after
before more most using use used uses your you we our their his her they has have had can could will may not no but than then out up down about against
critical vulnerability vulnerabilities flaw flaws bug security cyber attack attacks attackers attacker hackers hacker exploit exploits exploited
exploitation exploiting patch patches patched update updates release releases advisory advisories cve remote code execution rce zero day days zeroday
microsoft google windows linux software researchers threat threats malware data week weekly
actors actor campaign targets target targeting warns multiple high severity issues issue fixes fixed allows allow through critically actively wild says
first frequently asked questions know need everything report analysis against inside two three million users systems server servers group
january february march april may june july august september october november december jan feb mar apr jun jul aug sep sept oct nov dec
monday tuesday wednesday thursday friday saturday sunday today yesterday christmas eve xmas holiday merry year years month months
assisted powered driven based related early warning breaking least some other others while still just get gets let lets there here who which
breach breaches breached discloses disclosed confirms confirmed exposes exposed exposing customer customers personal hit hits alto face networks""".split())
WORD = re.compile(r"[^\W_][\w.+-]*[^\W_]|[^\W_]")
JUNK = re.compile(r"^(?:add files via upload|merge (?:pull request|branch|remote)\b.*|update \S+\.(?:md|txt|json|ya?ml)|nightly|initial commit|bump .*|(?:minor )?(?:fix|typo|cleanup|lint)\w*)$", re.I)
PREFIX = re.compile(r"^(?:\[[^\]]{2,20}\]|re:|show hn:|ask hn:|breaking:?)\s*", re.I)


def is_junk(a):
    """Commit messages and one-word posts: nothing that could be matched."""
    t = PREFIX.sub("", a["title"]).strip()
    return not a["cves"] and (bool(JUNK.match(t)) or len(WORD.findall(t)) < 2)


def words(s):
    """AI-assisted is two words, Storm-3429 is one."""
    out = []
    for w in WORD.findall(s):
        out += [w] if "-" not in w or re.search(r"\d", w) else w.split("-")
    return [w for w in out if len(w) > 2]


def key(w):
    w = w.lower()
    return w[:-1] if len(w) > 4 and w.endswith("s") and not w.endswith("ss") else w


STOP |= {key(w) for w in STOP}


def keys(title):
    """The words of a headline as they appear in a group's names."""
    return {key(w) for w in words(PREFIX.sub("", title))}


def usable(w):
    return len(w) > 2 and w not in STOP and not w.startswith("cve-") and not re.fullmatch(r"[\d.,+-]+", w)


class Matcher:
    def __init__(self, articles, p=None):
        p = self.p = {**P, **(p or {})}
        low, cap, size = Counter(), Counter(), Counter()
        t_df, b_df = defaultdict(Counter), defaultdict(Counter)
        days, seen_by, parts = defaultdict(set), defaultdict(set), {}
        self.forms = defaultdict(Counter)
        for a in articles:
            title, body = words(PREFIX.sub("", a["title"])), words(a["body"].removeprefix(a["title"])[:1200])
            for w in body:
                (cap if w[0].isupper() else low)[key(w)] += 1
            for w in title:  # headlines write everything with a capital, so only lower case tells us something
                if not w[0].isupper():
                    low[key(w)] += 1
            for w in title + body:
                self.forms[key(w)][w] += 1
            tk, bk = [key(w) for w in title], [key(w) for w in body]
            src, parts[id(a)] = a["source"], (tk, bk)
            size[src] += 1
            t_df[src].update(set(tk))
            b_df[src].update(set(bk))
            for w in set(tk):
                days[w].add(int(a["ts"] // 86400))
                seen_by[w].add(src)
        # What a source writes in headline after headline ("Risolte vulnerabilità in", "security update") says nothing about the event.
        # The same goes for a company's own name on its own blog.
        own = {a["source"]: {key(w) for w in words(a["source"])} for a in articles if a["group"] == "research"}
        stock_t = {src: own.get(src, set()) | {w for w, n in c.items() if size[src] >= 5 and n >= max(3, p["stock"] * size[src])} for src, c in t_df.items()}
        stock_b = {src: own.get(src, set()) | {w for w, n in c.items() if size[src] >= 5 and n >= max(3, p["stock"] * size[src])} for src, c in b_df.items()}
        regions = {key(w) for r in enrich.T["regions"] for w in words(r)}
        # Microsoft is in the news every day and a country says little; a product that is only in this week's headlines says a lot.
        self.broad = {w for w in days if len(days[w]) >= p["broad_days"]} | regions

        def is_name(w):
            sudden = len(seen_by[w]) >= 3 and max(days[w]) - min(days[w]) <= 4  # 'anacron', written small, suddenly in every headline
            return sudden or low[w] <= 0.15 * cap[w] or not low[w]
        raw, df = {}, Counter()
        for a in articles:
            tk, bk = parts[id(a)]
            v = Counter()
            for w in tk:
                if usable(w) and w not in stock_t[a["source"]]:
                    v[w] += p["title"]
            for w in bk[:160]:
                if usable(w) and w not in stock_b[a["source"]]:
                    v[w] += p["body"]
            raw[id(a)] = v
            df.update(set(v))
        # Shown to people only when running text writes it with a capital too: headlines capitalise everything.
        self.proper = {w for w, f in self.forms.items() if cap[w] > low[w] or any(re.search(r"\d|[a-z][A-Z]|^[A-Z]{3,}$", x) for x in f)} - regions
        self.idf = {w: math.log((len(articles) + 1) / c) for w, c in df.items()}
        self.groups, self.own = {}, {}
        for a in articles:
            v = {w: (1 + math.log(c)) * self.idf[w] * (p["name"] if is_name(w) and w not in self.broad else 1) for w, c in raw[id(a)].items()}
            norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
            self.own[id(a)] = {w: x / norm for w, x in v.items()}
            tk = set(parts[id(a)][0]) - stock_t[a["source"]]
            focus = set(a["cves"]) if len(a["cves"]) <= 3 else set()
            self.groups[id(a)] = {"articles": [a], "vec": Counter({w: x / norm for w, x in v.items()}), "names": Counter(w for w in tk if w in v and is_name(w)),
                                  "focus": focus, "in_title": {c for c in focus if c in a["title"].upper()}, "first": a["ts"], "last": a["ts"], "listing": bool(a.get("listing"))}

    def weight(self, w):
        return self.idf[w] * (self.p["broad"] if w in self.broad else 1)

    def central(self, a, g):
        """How well one article's words stand for the whole group; news and advisories put it plainer than research blogs."""
        own = self.own[id(a)]
        return sum(x * g["vec"][w] for w, x in own.items()) * (1.0 if a["group"] in ("news", "social") else 0.85)

    def similar(self, a, b):
        p = self.p
        small, big = (a, b) if len(a["vec"]) <= len(b["vec"]) else (b, a)
        cos = sum(x * big["vec"].get(w, 0) for w, x in small["vec"].items()) / ((math.sqrt(sum(x * x for x in a["vec"].values())) * math.sqrt(sum(x * x for x in b["vec"].values()))) or 1.0)
        na, nb = len(a["articles"]), len(b["articles"])
        shared = sum(self.weight(w) * min(1.0, 2 * a["names"][w] / na) * min(1.0, 2 * b["names"][w] / nb) for w in a["names"].keys() & b["names"].keys())
        least = min(sum(self.weight(w) * c / na for w, c in a["names"].items()), sum(self.weight(w) * c / nb for w, c in b["names"].items()))
        part = min(1.0, shared / least) * min(1.0, shared / 6) if shared else 0.0  # one common name is not enough
        sim = (1 - p["names_part"]) * cos + p["names_part"] * part
        both = a["focus"] & b["focus"]
        if both:  # a CVE in both headlines is the subject; one mentioned in passing needs similar wording as well
            sim += p["cve"] if both & a["in_title"] & b["in_title"] else p["cve_body"]
        elif a["focus"] and b["focus"]:
            sim -= p["other_cve"]
        return sim


def join(s, g):
    s["articles"] += g["articles"]
    s["vec"].update(g["vec"])
    s["names"].update(g["names"])
    s["focus"] |= g["focus"]
    s["in_title"] |= g["in_title"]
    s["first"], s["last"] = min(s["first"], g["first"]), max(s["last"], g["last"])
    s["listing"] = s["listing"] and g["listing"]


def cluster(articles, p=None):
    """Oldest first, each article joins the closest group or starts one; then groups that turn out to be the same are merged."""
    articles = [a for a in articles if not a["digest"] and not is_junk(a)]
    m = Matcher(articles, p)
    window = m.p["window_days"] * 86400

    def handles(g):
        """What to look a group up by. Code listings all sound alike, so for them only a shared CVE counts."""
        return set(g["focus"]) if g["listing"] else {*g["focus"], *sorted(g["vec"], key=g["vec"].get, reverse=True)[:12], *g["names"]}

    def nearest(g, out, index, least):
        best, best_s = None, least
        for i in {i for h in handles(g) for i in index[h]}:
            o = out[i]
            if o is None or o is g or g["first"] - o["last"] > window or o["first"] - g["last"] > window:
                continue
            sim = m.similar(g, o)
            if sim > best_s or sim == best_s and best is not None and i < best:
                best, best_s = i, sim
        return best

    out, index = [], defaultdict(set)
    for a in sorted(articles, key=lambda x: (x["ts"], x["url"])):
        g = m.groups[id(a)]
        i = nearest(g, out, index, m.p["threshold"])
        if i is None:
            i = len(out)
            out.append(g)
        else:
            join(out[i], g)
        for h in handles(g):
            index[h].add(i)
    for i in range(len(out)):
        g = out[i]
        if g is not None and (j := nearest(g, out, index, m.p["merge"])) is not None:
            join(out[j], g)
            out[i] = None
            for h in handles(out[j]):
                index[h].add(j)
    groups = [g for g in out if g is not None]
    for g in groups:
        n = len(g["articles"])
        best = sorted(((w, c * m.weight(w)) for w, c in g["names"].items() if c * 4 >= n), key=lambda x: (-x[1], x[0]))
        g["names"] = [w for w, _ in best[:8]]
        g["show"] = [m.forms[w].most_common(1)[0][0] for w in g["names"] if w in m.proper]
        g["articles"].sort(key=lambda a: (bool(a.get("listing")), -m.central(a, g), a["ts"], a["url"]))  # the most typical first
    return groups
