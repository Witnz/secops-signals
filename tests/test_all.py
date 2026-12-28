import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "client")]
import private  # noqa: E402
import pull  # noqa: E402
import views  # noqa: E402
from collector import enrich, main, net, score, stories, streams, text  # noqa: E402

NOW = 1_800_000_000
DAY = 86400


def art(title, source="A", cves=(), ts=NOW - 3600, group="news", weight=0.6, body=""):
    return stories.annotate({"title": title, "url": f"https://x.test/{source}/{abs(hash(title))}", "source": source, "cves": list(cves), "ts": ts,
                             "group": group, "weight": weight, "body": title + " " + body})


class Text(unittest.TestCase):
    def test_markup_is_removed_even_when_double_encoded(self):
        self.assertEqual(text.clean("&lt;script&gt;alert(1)&lt;/script&gt; <b>Hi</b>\u202e there"), "alert(1) Hi there")
        self.assertNotIn("<", text.clean("&amp;lt;img src=x onerror=y&amp;gt; ok"))

    def test_urls(self):
        for bad in ("javascript:alert(1)", "data:text/html,x", "https://u:p@h.test/", "https://h.test/\"onx", "ftp://h.test", "", None):
            self.assertEqual(text.safe_url(bad), "", bad)
        self.assertEqual(text.safe_url("http://h.test/a?utm_source=x&id=1#f"), "https://h.test/a?id=1")

    def test_feeds(self):
        rss = b'\xef\xbb\xbf<rss><channel><item\n a="1"><title>CVE-2026-12345 x</title><link>https://h.test/1</link><pubDate>Mon, 21 Dec 2026 23:05:00 GMT</pubDate></item></channel></rss>'
        atom = b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>t</title><link href="https://h.test/2"/><updated>2026-12-21T00:00:00Z</updated></entry></feed>'
        self.assertEqual(text.parse_feed(rss)[0]["cves"], ["CVE-2026-12345"])
        self.assertEqual(text.parse_feed(atom)[0]["url"], "https://h.test/2")

    def test_entity_bombs_and_html_are_refused(self):
        with self.assertRaises(Exception):
            text.parse_feed(b'<!DOCTYPE r [<!ENTITY a "b">]><rss><channel><item><title>&a;</title></item></channel></rss>')
        with self.assertRaises(ValueError):
            text.parse_feed(b"<html><body/></html>")


class JsonSources(unittest.TestCase):
    def test_fields_templates_and_fallbacks(self):
        body = json.dumps({"data": {"rows": [{"id": 7, "t": "<b>CVE-2026-1234</b> bug", "when": 1_800_000_000_000, "tags": ["Cloud", "News"], "ok": True},
                                             {"id": 8, "t": "x", "u": "https://h.test/own", "when": "2027-01-14", "ok": True}, {"id": 9, "t": "skipped", "ok": False}, "junk"]}}).encode()
        got = text.parse(body, {"type": "json", "items": "data.rows", "title": "#{id}: {t}", "link": ["u", "https://h.test/{id}"], "date": "when", "body": [], "labels": "tags", "where": {"ok": True}})
        self.assertEqual([(i["title"], i["url"]) for i in got], [("#7: CVE-2026-1234 bug", "https://h.test/7"), ("#8: x", "https://h.test/own")])
        self.assertEqual((got[0]["ts"], got[0]["cves"], got[0]["labels"]), (NOW, ["CVE-2026-1234"], ["cloud"]))

    def test_json_feed_needs_no_settings(self):
        body = json.dumps({"items": [{"title": "t", "url": "https://h.test/1", "date_published": "2027-01-14T00:00:00Z", "summary": "s"}]}).encode()
        self.assertEqual(text.parse(body, {"type": "json"})[0]["url"], "https://h.test/1")

    def test_hostile_or_changed_answers_are_refused(self):
        x = {"type": "json", "items": "", "title": "t", "link": "u", "body": []}
        for bad in (b"<html>", b'{"error": "x"}', b'[{"other": 1}]', b'[{"t": "x", "u": "javascript:alert(1)"}]'):
            with self.assertRaises(ValueError):
                text.parse(bad, x)


class Enrich(unittest.TestCase):
    names = {"play": ("malware", "Play"), "qilin": ("malware", "Qilin"), "blacklock": ("actors", "BlackLock"), "august": ("malware", "August")}

    def named(self, title):
        a = enrich.tag_names([art(title)], self.names)[0]
        return a["actors"] + a["malware"]

    def test_ordinary_words_are_not_malware(self):
        self.assertEqual(self.named("Play it safe this August, vendors say"), [])
        self.assertEqual(self.named("Play ransomware hits a port"), ["Play"])
        self.assertEqual(self.named("Qilin claims attack; BlackLock denies"), ["BlackLock", "Qilin"])

    def test_kinds_and_tags(self):
        a = art("Law firm hit by ransomware through Cisco VPN flaw")
        self.assertEqual((a["kind"], a["sectors"], a["tech"], a["tech_class"]), ("ransomware", ["legal"], ["Cisco"], ["network edge"]))
        self.assertEqual(art("Tell us what you think")["regions"], [])  # "us" is not the US
        self.assertEqual(art("A pizza recipe")["kind"], "other")

    def test_facts_from_a_cve_record(self):
        rec = {"cna": {"problemTypes": [{"descriptions": [{"cweId": "CWE-78"}]}], "metrics": [{"cvssV3_1": {"vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"}}]}}
        got = enrich.cve(rec, {"Automatable": "yes", "Technical Impact": "total"}, "Ivanti Connect Secure")
        self.assertEqual((got["weakness"], got["attack"], got["tech"]), (["command injection"], ["remote", "no login", "automatable", "full control"], ["Ivanti"]))


class Views(unittest.TestCase):
    rows = {"stories": [], "cves": [{"id": "A", "title": "Gate flaw", "threat": 80, "priority": 1, "stage": "exploited", "attack": ["remote", "no login"], "mine": [], "last_evidence": NOW - DAY},
                                    {"id": "B", "title": "Investigate", "threat": 50, "priority": 9, "stage": "watch", "attack": ["remote"], "mine": ["Gate"], "last_evidence": NOW - 9 * DAY}]}

    def ids(self, **v):
        return [r["id"] for r in views.run([{"name": "v", "from": "cves", **v}], self.rows, NOW)["v"]["items"]]

    def test_conditions(self):
        self.assertEqual(self.ids(), ["B", "A"])
        self.assertEqual(self.ids(sort="threat", limit=1), ["A"])
        for where, want in (({"stage": ["exploited", "heating"]}, ["A"]), ({"mine": True}, ["B"]), ({"mine": False}, ["A"]), ({"threat": {"min": 60}}, ["A"]), ({"last_evidence": {"days": 7}}, ["A"]),
                            ({"attack": {"all": ["remote", "no login"]}}, ["A"]), ({"attack": {"none": ["no login"]}}, ["B"]), ({"text": "gate"}, ["A"]), ({"threat": {"min": 40, "max": 60}}, ["B"])):
            self.assertEqual(self.ids(where=where), want, where)
        self.assertEqual(self.ids(any=[{"stage": "exploited"}, {"mine": True}], where={"threat": {"max": 60}}), ["B"])

    def test_mistakes_are_errors_not_empty_lists(self):
        for bad in ({"where": {"stge": "x"}}, {"where": {"threat": {"over": 5}}}, {"sort": "nope"}, {"were": {}}, {"from": "cve"}):
            with self.assertRaises(SystemExit):
                self.ids(**bad)


class Net(unittest.TestCase):
    def test_failure_keeps_the_last_good_copy(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(net.time, "sleep"):
            f = net.Fetcher(d, NOW, tries=2)
            with mock.patch.object(f, "_download", return_value=(b"good", None)):
                self.assertEqual(f.get("s", "https://h.test/"), b"good")
            with mock.patch.object(f, "_download", side_effect=OSError):
                self.assertEqual(f.get("s", "https://h.test/"), b"good")
                self.assertFalse(f.status["s"]["ok"])
                self.assertIsNone(f.get("t", "https://other.test/"))

            def bad(_):
                raise ValueError("error page")
            with mock.patch.object(f, "_download", return_value=(b"error page", None)):
                self.assertEqual(f.get("s", "https://h.test/", check=bad), b"good")

    def test_https_only(self):
        with self.assertRaises(ValueError):
            net.Fetcher(tempfile.mkdtemp()).get("s", "http://h.test/")
        with self.assertRaises(net.urllib.error.URLError):
            net.HttpsOnly().redirect_request(None, None, 302, "", {}, "http://h.test/")


class Score(unittest.TestCase):
    full = {"kev": True, "euvd": True, "circl_exploited": 9, "ssvc_active": True, "ransomware": True, "metasploit": True, "nuclei": True, "exploitdb": True,
            "vulhub": True, "pocs": 999, "epss": 1, "epss_week_ago": 0, "outlets": 50, "hype": 100, "sightings_week": 9999, "cvss": 10, "last_evidence": NOW}

    def test_bounds(self):
        self.assertEqual(score.threat(self.full, NOW)["threat"], 100)
        empty = score.threat({}, NOW)
        self.assertEqual((empty["threat"], empty["confidence"]), (0, 0))

    def test_exploited_beats_a_perfect_cvss(self):
        kev = score.threat({"kev": True, "cvss": 6, "last_evidence": NOW}, NOW)["threat"]
        self.assertGreater(kev, score.threat({"cvss": 10, "last_evidence": NOW}, NOW)["threat"])

    def test_age_lowers_but_never_erases(self):
        old = score.threat({**self.full, "last_evidence": NOW - 2000 * DAY}, NOW)["threat"]
        self.assertTrue(40 <= old <= 50, old)

    def test_momentum_fades_and_repeats_count_less(self):
        self.assertGreater(score.momentum([("kev", NOW)], NOW), score.momentum([("kev", NOW - 6 * DAY)], NOW))
        one, ten = score.momentum([("article", NOW)], NOW), score.momentum([("article", NOW)] * 10, NOW)
        self.assertTrue(one < ten < one * 5)

    def test_first_run_is_a_baseline(self):
        state, poc = {}, {"CVE-2026-1111": {"nuclei": ["x"]}}
        main.track(state, poc, NOW)
        self.assertEqual(state["seen"]["CVE-2026-1111"]["nuclei"], 0)
        poc["CVE-2026-1111"]["msf"] = ["y"]
        main.track(state, poc, NOW + 5)
        self.assertEqual(state["seen"]["CVE-2026-1111"], {"nuclei": 0, "metasploit": NOW + 5})


class Stories(unittest.TestCase):
    def test_grouping(self):
        got = stories.cluster([
            art("Quantum CatDV zero-days let hackers create admin accounts", "A", ["CVE-2026-1001"]),
            art("CISA orders urgent fixes for CatDV", "B", ["CVE-2026-1001"]),
            art("Coinbase deposit bug drains corporate funds", "A"), art("Coinbase confirms deposit bug drained corporate funds", "B"),
            art("Weekly recap: Coinbase deposit bug, CatDV and more", "C", ["CVE-2026-1001"])])
        self.assertEqual(sorted(len(s["articles"]) for s in got), [2, 2])

    def test_more_outlets_is_hotter(self):
        def heat(n):
            return max(stories.story_score(s, NOW, {}) for s in stories.cluster([art("Acme gateway takeover bug", f"S{i}", ["CVE-2026-1002"]) for i in range(n)]))
        self.assertGreater(heat(5), heat(1))


class EndToEnd(unittest.TestCase):
    """The real build and the real client, on small made-up sources."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.state = {}

    def run_once(self, now, ms=(), circl=(), feed=b"", ssvc="none"):
        names = ["PoC Index", "PoC Index CVSS", "PoC Index EPSS", "CISA KEV", "ENISA EUVD", "CIRCL sightings", "CIRCL exploited", "CVEmon"]
        raw = dict.fromkeys(names)
        raw["CIRCL exploited"] = json.dumps([{"vulnerability": c.lower(), "count": 1} for c in circl]).encode()
        raw[f"MSRC {streams.month(now, 0)}"] = json.dumps({"Vulnerability": [{"CVE": c, "Threats": [{"Type": 1, "Description": {"Value": v}}]} for c, v in ms]}).encode()
        raw["feed:F"] = feed

        def get(name, url, *a, **k):
            if name != "CVE.org":
                return None
            return json.dumps({"cveMetadata": {"datePublished": "2027-01-01T00:00:00Z"}, "containers": {"cna": {"title": "Flaw", "affected": [{"vendor": "Acme", "product": "Gate"}]},
                               "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": ssvc}]}}}]}]}}).encode()
        f = mock.Mock(get=get)
        cves, st, up, fresh, n, extra = main.build(raw, f, [{"name": "F", "group": "news", "weight": 0.6}], self.state, self.dir.name, now)
        self.state = json.loads(json.dumps(self.state))
        data = {"signals": cves, "stories": st, "upcoming": up, "recent": fresh, **{k[:-5]: v for k, v in extra.items()},
                "status": {"generated": now, "sources_ok": 1, "sources_total": 1, "articles": n, "sources": []}}
        watch = pull.Watchlist([{"name": "Gate", "terms": ["acme gate"], "not": ["wordpress"]}])
        return {c["id"]: c for c in cves}, pull.build(data, watch, now)

    def test_exploitation_is_remembered_after_the_source_forgets(self):
        self.run_once(NOW, circl=["CVE-2026-5000"])
        got, _ = self.run_once(NOW + DAY, circl=["CVE-2026-5000", "CVE-2026-5001"])
        self.assertEqual([e["kind"] for e in got["CVE-2026-5000"]["events"]], ["published"])  # baseline: not news
        self.assertIn("circl_exploited", [e["kind"] for e in got["CVE-2026-5001"]["events"]])
        got, mine = self.run_once(NOW + 12 * DAY)
        self.assertEqual(got["CVE-2026-5001"]["stage"], "exploited")
        self.assertIn("CVE-2026-5001", [r["id"] for r in mine["ahead_of_kev"]])  # needs the CVE.org publish date

    def test_ssvc_is_news_only_when_it_changes(self):
        for step, (ssvc, news) in enumerate((("poc", False), ("active", True))):
            got, _ = self.run_once(NOW + step * DAY, circl=["CVE-2026-5000"], ssvc=ssvc)
            self.assertEqual("ssvc_active" in [e["kind"] for e in got["CVE-2026-5000"]["events"]], news)

    def test_quiet_flaw_in_my_product_is_still_listed(self):
        _, mine = self.run_once(NOW, ms=[("CVE-2026-6000", "Publicly Disclosed:Yes;Exploited:No")])
        self.assertIn("CVE-2026-6000", [r["id"] for r in mine["mine_watch"]])

    def test_undated_items_are_new_only_once(self):
        def feed(*n):
            return b"<rss><channel>" + b"".join(b"<item><title>Acme news %d</title><link>https://h.test/%d</link></item>" % (i, i) for i in n) + b"</channel></rss>"

        def titles(d):
            return sorted(s["title"] for s in d["news"])
        self.assertEqual(titles(self.run_once(NOW, ms=[("CVE-2026-6000", "Exploited:Yes")], feed=feed(1))[1]), [])
        self.assertEqual(titles(self.run_once(NOW + DAY, feed=feed(1, 2))[1]), ["Acme news 2"])
        self.assertEqual(titles(self.run_once(NOW + 20 * DAY, feed=feed(1, 2))[1]), [])


class Streams(unittest.TestCase):
    def test_broken_upstream_costs_only_that_stream(self):
        with mock.patch("builtins.print"):
            self.assertEqual(streams.msrc({f"MSRC {streams.month(NOW, 0)}": b'{"Vulnerability": [1]}'}, NOW), {})
            self.assertEqual(streams.eol({"endoflife.date": b"nonsense"}, NOW), [])
        self.assertEqual(streams.providers({}), [])

    def test_month_names_cross_the_year(self):
        jan = 1_799_100_000  # January 2027
        self.assertEqual((streams.month(jan, 0), streams.month(jan, 1)), ("2027-Jan", "2026-Dec"))

    def test_msrc_verdict(self):
        body = {"Vulnerability": [{"CVE": "CVE-2026-1234", "Threats": [{"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation More Likely"}}]}]}
        self.assertEqual(streams.msrc({f"MSRC {streams.month(NOW, 0)}": json.dumps(body).encode()}, NOW)["CVE-2026-1234"], {"exploited": True, "disclosed": False, "likely": True})

    def test_social_counts_accounts_not_posts(self):
        posts = [{"uri": f"at://{i}", "indexedAt": "2027-01-14T00:00:00Z", "author": {"did": "bot" if i < 9 else "human"}, "record": {"text": "CVE-2026-1234"}} for i in range(10)]
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(streams.social({"Bluesky": json.dumps({"posts": posts}).encode()}, d, NOW), {"CVE-2026-1234": 2})

    def test_victims_are_never_published(self):
        row = [{"group": "g", "victim": "Acme Hospital", "discovered": "2027-01-14T00:00:00Z", "activity": "Healthcare", "country": "ZA"}]
        with tempfile.TemporaryDirectory() as d:
            got = streams.ransomware({"ransomware.live": json.dumps(row).encode()}, d, NOW)
        self.assertEqual(got["week"], 1)
        self.assertNotIn("Acme", json.dumps(got))

    def test_unusual_ports_need_history(self):
        state = {}
        for i in range(6):
            got = streams.internet({"SANS top ports": json.dumps({"0": {"targetport": 8443, "records": 100 if i < 5 else 900}}).encode()}, state, NOW + i * DAY)
            if i == 0:
                self.assertIsNone(got["ports"][0]["ratio"])
        self.assertEqual(got["ports"][0]["ratio"], 9.0)


class Client(unittest.TestCase):
    watch = pull.Watchlist([{"name": "Edge", "terms": ["microsoft edge"]}, {"name": "Acme", "terms": ["acmeos"], "importance": "critical", "vendors": ["acmecorp"], "not": ["wordpress"]}])

    def test_matching_uses_whole_words(self):
        self.assertEqual(self.watch.match("AcmeCorp AcmeOS 7.4")[0], ("Acme", 1.25))
        self.assertEqual(self.watch.match("", "bug in Microsoft Edge (Chromium)")[0], ("Edge", 0.7))
        self.assertEqual(self.watch.match("Microsoft Edgeware", "acmeosx"), [])
        self.assertEqual(self.watch.match("", "WordPress plugin for AcmeOS"), [])
        self.assertEqual(self.watch.match("AcmeCorp AcmeOS", "headline about WordPress")[0][0], "Acme")
        self.assertEqual(self.watch.vendor("ZDI-CAN-1: AcmeCorp"), "Acme")

    def test_tampered_data_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            files = {n: main.write(Path(d), n, []) for n in pull.FILES}
            main.write(Path(d), "manifest.json", {"version": 1, "files": files})
            pull.load(d)
            (Path(d) / "signals.json").write_text("[1]")
            with self.assertRaises(SystemExit):
                pull.load(d)

    def test_unsafe_links_are_dropped(self):
        self.assertEqual(pull.safe("javascript:alert(1)"), "")
        self.assertEqual(pull.safe("https://h.test/a"), "https://h.test/a")


class PrivateFeeds(unittest.TestCase):
    feeds = [{"name": "Acme releases", "url": "https://acme.test/feed", "group": "vendor", "weight": 1.0, "product": "Acme"}, {"name": "Acme", "url": "https://status.acme.test", "group": "status"}]

    def data(self):
        story = {"id": "a", "title": "Acme gateway flaw", "url": "https://n.test/1", "source": "News", "heat": 20, "first": NOW, "last": NOW - DAY, "outlets": ["News"], "count": 1, "early": True,
                 "vuln": True, "cves": ["CVE-2026-7000"], "tags": [], "iocs": 0, "articles": [{"title": "Acme gateway flaw", "url": "https://n.test/1", "source": "News", "ts": NOW - DAY}]}
        return {"signals": [], "stories": [story], "upcoming": [], "recent": [], "supply_chain": {}, "ransomware": {}, "internet": {}, "providers": [], "eol": [],
                "status": {"generated": NOW, "sources_ok": 1, "sources_total": 1, "articles": 1, "sources": []}}

    def merged(self, get):
        data = self.data()
        with tempfile.TemporaryDirectory() as d, mock.patch.object(net.Fetcher, "_download", autospec=True, side_effect=get), mock.patch.object(net.time, "sleep"):
            private.merge(data, self.feeds, d, NOW)
        return pull.build(data, pull.Watchlist([{"name": "Acme", "terms": ["acme"]}]), NOW)

    def test_own_feeds_join_public_stories(self):
        def item(title, n):
            return b"<item><title>%s</title><link>https://acme.test/%d</link><pubDate>Fri, 15 Jan 2027 07:00:00 GMT</pubDate></item>" % (title, n)

        def get(_, url, meta):
            if "status" in url:
                return b'{"status": {"indicator": "major", "description": "Outage"}}', None
            return b"<rss><channel>" + item(b"Advisory for CVE-2026-7000", 1) + item(b"1.35.2", 2) + b"</channel></rss>", None
        out = self.merged(get)
        self.assertEqual([(s["outlet_count"], s["count"], s["early"]) for s in out["stories"]], [(2, 2, False)])
        self.assertEqual([(s["title"], s["mine"]) for s in out["news"]], [("Acme: 1.35.2", ["Acme"])])
        self.assertEqual([p["name"] for p in out["providers"]], ["Acme"])
        self.assertEqual((out["sources_ok"], out["sources_total"]), (3, 3))

    def test_own_feeds_are_evidence(self):
        cves, *_ = main.build({**dict.fromkeys(["PoC Index", "PoC Index CVSS", "PoC Index EPSS", "ENISA EUVD", "CIRCL sightings", "CIRCL exploited", "CVEmon"]),
                               "CISA KEV": json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-7000", "dateAdded": main.day(NOW - 50 * DAY), "vendorProject": "Acme", "product": "Gate"}]}).encode()},
                              mock.Mock(get=lambda *a, **k: None), [], {}, tempfile.mkdtemp(), NOW)
        before = cves[0]["threat"]
        with mock.patch.object(self, "data", return_value={**self.data(), "signals": cves}):
            out = self.merged(lambda *_: (b"<rss><channel><item><title>CVE-2026-7000</title><link>https://acme.test/1</link><pubDate>Fri, 15 Jan 2027 07:00:00 GMT</pubDate></item></channel></rss>", None))
        self.assertEqual([r["id"] for r in out["act"]], ["CVE-2026-7000"])  # 50-day-old evidence alone would have dropped it
        self.assertGreater(out["act"][0]["threat"], before)

    def test_dead_feeds_change_nothing_but_the_status(self):
        out = self.merged(mock.Mock(side_effect=OSError))
        self.assertEqual((len(out["stories"]), out["sources_ok"], out["sources_total"], len(out["failed"])), (1, 1, 3, 2))


class Config(unittest.TestCase):
    def test_sources(self):
        s = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
        self.assertEqual(len({x["name"] for x in s}), len(s))
        self.assertTrue(all(x["url"].startswith("https://") for x in s))
        for x in s:
            self.assertIn(x.get("type", "feed"), ("feed", "json"))
        self.assertTrue({x["group"] for x in s} <= set(stories.GROUPS) | {"advisory", "upcoming"})


if __name__ == "__main__":
    unittest.main()
