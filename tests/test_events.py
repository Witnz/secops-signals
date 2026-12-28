"""Matching and events: what belongs together, IDs that last, and headlines that are easy to misread."""
import copy
import unittest

from collector import events, match, stories, text

NOW, DAY = 1_800_000_000, 86400


def art(title, source, cves=(), days=1.0, body="", url=None, group="news", **more):
    return stories.annotate({"title": title, "url": url or f"https://x.test/{source}/{title[:40]}".replace(" ", "-"), "source": source, "cves": list(cves), "ts": int(NOW - days * DAY),
                             "body": f"{title} {body}", "labels": [], "group": group, "weight": 1.0, **more})


FILLER = [art(t, f"F{i % 7}", days=1 + i % 9, body="The company said the attackers used a new method and customers should be careful with their passwords.") for i, t in enumerate([
    "Study finds phones need more updates", "Survey: insurers debate the risk of old routers", "Budget airline app adds passkeys", "School district tests its backups",
    "Museum archive moves to tape storage", "Regulator opens consultation on cookies", "Satellite operator hires a new chief", "Browser drops support for old cards",
    "City council approves camera policy", "Games studio delays its launcher", "Hospital group renews its contract", "Courier firm retires its fax line"])]


def groups(*arts):
    return match.cluster([*arts, *FILLER])


def together(*arts):
    return any({a["url"] for a in arts} <= {a["url"] for a in g["articles"]} for g in groups(*arts))


class Matching(unittest.TestCase):
    def test_same_victim_in_other_words(self):
        self.assertTrue(together(art("Nexi confirms data breach involving payment card details", "A", body="Italian payments group Nexi said card data was stolen."),
                                 art("Hackers stole CVV codes at Nexi, 42,000 transactions affected", "B", body="Payments firm Nexi told customers about stolen card data.")))

    def test_stock_phrases_do_not_join(self):
        rows = [art(f"Risolte vulnerabilità in {p}", "CSIRT", body="Aggiornamenti di sicurezza disponibili.", group="national") for p in ("Grafana", "Samba", "XWiki", "Mirth Connect", "Nextcloud", "Zabbix")]
        self.assertEqual(max(len(g["articles"]) for g in groups(*rows)), 1)

    def test_same_kind_of_news_is_not_the_same_news(self):
        self.assertFalse(together(art("RailAway data breach exposes customer records", "A"), art("Logz.io data breach exposes customer records", "B")))

    def test_code_listings_join_only_on_a_cve(self):
        a, b = (art(f"PS4 browser kernel exploit chain {x}", "Sploitus", listing=True, group="disclosure") for x in ("loader", "payload"))
        self.assertFalse(together(a, b))
        c = art("Exploit for CVE-2026-5555", "Sploitus", ["CVE-2026-5555"], listing=True, group="disclosure")
        self.assertTrue(together(c, art("Acme Gate flaw CVE-2026-5555 lets attackers in", "A", ["CVE-2026-5555"])))

    def test_commit_messages_are_dropped(self):
        self.assertTrue(match.is_junk(art("Add files via upload", "A")))
        self.assertFalse(match.is_junk(art("Update for CVE-2026-1", "A", ["CVE-2026-1000"])))


class Filler(unittest.TestCase):
    def test_other_headlines_are_cut(self):
        s = "Proxmox flaw grants root. Upgrade to 1.6.16 and check the config. Related Posts: Anacron backdoor CVE-2026-159651 The post Proxmox flaw grants root appeared first on Daily."
        self.assertEqual(text.main_part(s), "Proxmox flaw grants root. Upgrade to 1.6.16 and check the config. ")

    def test_cves_of_related_posts_do_not_count(self):
        x = {"name": "N", "group": "news"}
        body = b"<rss><channel><item><title>Proxmox flaw</title><link>https://n.test/1</link><description>A network role can run commands on every node in the cluster, CVE-2026-1001. Related Posts: Anacron CVE-2026-1002</description></item></channel></rss>"
        self.assertEqual(text.parse(body, x)[0]["cves"], ["CVE-2026-1001"])

    def test_repeated_footer_is_removed(self):
        rows = [{"source": "S", "title": f"T{i}", "body": f"Unique text number {i}. Sign up for our weekly mail today"} for i in range(8)]
        self.assertEqual(text.scrub(rows)[3]["body"], "Unique text number 3.")


class Headlines(unittest.TestCase):
    """Real headlines."""
    def test_flaws(self):
        for title, want in (
            ("TOTOLINK Vulnerabilities Get Public Exploits, No Fix Yet", {"exploit public", "no fix yet"}),
            ("PaperCut warns of AI-assisted attacks on internet-facing NG/MF servers; fixes due 28 December", {"no fix yet"}),
            ("PaperCut Security Update Due Dec 29 as Attacks Hit Servers", {"exploited", "no fix yet"}),
            ("Microsoft shares mitigations for unpatched Windows SMB flaw", {"no fix yet"}),
            ("Worm spreads to unpatched IIS servers", set()),
            ("Trellix HX appliance flaws exploited before patch; three CVEs fixed by hotfixes", {"exploited", "fix available"}),
            ("NemesIIS (CVE-2026-142748): Pre-Auth RCE in ASP.NET on IIS Exploited After December Patch", {"exploited", "fix available"}),
            ("Flaw could be exploited to run code", set()),
            ("AirDrop Zero-Click Exploit Demo Takes Over iPhone", {"exploit public"}),
            ("Rilevato sfruttamento attivo in rete della CVE-2026-126983 presente nel protocollo SMB", {"exploited"}),
            ("Still running a server that wasn't patched for NemesIIS?", set())):
            self.assertEqual(set(events.said(title, True)), want, title)

    def test_incidents(self):
        for title, want in (
            ("China Merchants Bank Denies Leak of 230 Million Customer Records Offered on Dark Web", ["denied"]),
            ("Nexi Confirms Data Breach Involving Payment Card Details", ["confirmed"]),
            ("Alleged ShinyHunters Members, BreachForums Founders Indicted", ["claimed", "arrests"])):
            self.assertEqual(events.said(title, False), want, title)


BREACH = [art("Nexi hit by cyberattack, card data stolen", "A", days=3, body="Payments firm Nexi is investigating."), art("Nexi confirms data breach of card details", "B", days=2, body="Nexi said card data was stolen.")]


class Events(unittest.TestCase):
    def run_(self, arts, known, now=NOW, facts=None):
        return events.build(match.cluster([*arts, *FILLER]), known, facts or {}, now)

    def test_id_and_first_sighting_survive_reruns(self):
        known = {}
        [(_, a)] = self.run_(BREACH[:1], known)
        [(_, b)] = self.run_(BREACH, known, NOW + 1800)
        self.assertEqual(a["id"], b["id"])
        self.assertEqual((b["type"], events.stage(b["type"], b["steps"])), ("breach", "confirmed"))
        self.assertEqual(b["steps"]["confirmed"]["seen"], NOW + 1800)
        self.assertEqual(b["steps"]["reported"]["seen"], BREACH[0]["ts"])  # nothing is new on the very first run

    def test_cve_facts_count_for_any_type(self):
        c = "CVE-2026-6003"
        facts = {c: {"events": [{"kind": "kev", "ts": NOW - DAY}]}}
        rows = [art("Backdoor hidden in Quuxcron package shipped with Debian", s, [c], body="Quuxcron was changed upstream.") for s in ("A", "B")]
        [(_, e)] = self.run_(rows, {}, facts=facts)
        self.assertEqual((e["type"], e["cves"], "exploited" in e["steps"], "in CISA KEV" in e["steps"]), ("supply chain", [c], True, True))

    def test_new_wording_does_not_change_a_settled_event(self):
        known, c = {}, "CVE-2026-6004"
        rows = [art(f"Acme Gate flaw {c} exploited in the wild, says {s}", s, [c], days=5) for s in ("A", "B", "C")]
        [(_, a)] = self.run_(rows, known)
        more = [art(f"Acme Gate malware botnet spreads {i}", f"M{i}", [c], days=1) for i in range(5)]
        [(_, b)] = self.run_([*rows, *more], known)
        self.assertEqual((b["id"], b["type"], events.stage(b["type"], b["steps"])), (a["id"], "vulnerability", "exploited"))

    def test_an_id_is_never_given_out_twice(self):
        known = {}
        [(_, a)] = self.run_(BREACH[:1], known)
        known["ev-x"] = {**known.pop(a["id"]), "aliases": [a["id"]], "urls": []}
        got = [e["id"] for _, e in self.run_(BREACH[:1], known)]
        self.assertEqual(len(got), 1)
        self.assertNotIn(a["id"], got)

    def test_opinion_and_routine_news_are_not_events(self):
        self.assertEqual(self.run_([], {}), [])
        self.assertEqual(self.run_([art("USN-9925-1: Expat vulnerability", "Ubuntu", ["CVE-2026-5001"], group="vendor")], {}), [])

    def test_merge_keeps_the_oldest_id_and_remembers_the_other(self):
        known = {}
        [(_, a)] = self.run_(BREACH[:1], known)
        other = copy.deepcopy(known[a["id"]])
        other.update(first=other["first"] + 9000, urls=[events._h(BREACH[1]["url"])], steps={})
        known["ev-later"] = other
        [(_, b)] = self.run_(BREACH, known)
        self.assertEqual((b["id"], b["aliases"], list(known)), (a["id"], ["ev-later"], [a["id"]]))

    def test_split_leaves_the_id_with_one_part_and_takes_its_steps_along(self):
        known = {}
        [(_, a)] = self.run_(BREACH, known)
        stray = art("Coinbase confirms theft of corporate funds", "C", body="Coinbase said funds were taken.")
        known[a["id"]]["urls"].append(events._h(stray["url"]))
        known[a["id"]]["steps"]["arrests"] = {"step": "arrests", "ts": NOW - DAY, "source": "C", "url": stray["url"], "seen": NOW}
        got = {e["id"]: e for _, e in self.run_([*BREACH, stray], known)}
        self.assertEqual(len(got), 2)
        self.assertNotIn("arrests", got[a["id"]]["steps"])

    def test_stage_never_goes_back_when_articles_age_out(self):
        known, c = {}, "CVE-2026-6001"
        facts = {c: {"events": [{"kind": "published", "ts": NOW - 9 * DAY}, {"kind": "kev", "ts": NOW - 2 * DAY}]}}
        [(_, a)] = self.run_([art(f"Acme Gate flaw {c} exploited", "A", [c])], known, facts=facts)
        self.assertEqual((a["steps"]["in CISA KEV"]["source"], a["steps"]["disclosed"]["ts"]), ("CISA KEV", NOW - 9 * DAY))
        later = art(f"Acme releases patch for {c}", "B", [c], days=-20)
        [(_, b)] = self.run_([later], known, NOW + 21 * DAY)
        self.assertEqual((b["id"], events.stage(b["type"], b["steps"]), events.fix(b["steps"])), (a["id"], "exploited", "available"))

    def test_later_no_fix_beats_an_early_fix_claim(self):
        c = "CVE-2026-6002"
        rows = [art(f"Acme Gate {c} patched", "A", [c], days=3), art(f"Acme Gate {c} attacks go on, no fix yet", "B", [c], days=1)]
        [(_, e)] = self.run_(rows, {})
        self.assertEqual(events.fix(e["steps"]), "none yet")

    def test_forgotten_after_a_while(self):
        known = {}
        self.run_(BREACH, known)
        self.run_([], known, NOW + 100 * DAY)
        self.assertEqual(known, {})

    def test_published_form_and_own_articles(self):
        [(g, e)] = self.run_(BREACH[:1], {})
        out = events.publishable(g, e, stories.publishable(g, NOW, {}))
        self.assertEqual((out["stage"], out["fix"], out["changed"], out["about"]), ("reported", None, None, ["Nexi"]))
        events.extend(out, [art("Nexi confirms breach", "Mine", days=0.5)], NOW)
        self.assertEqual((out["stage"], [s["source"] for s in out["timeline"]]), ("confirmed", ["A", "Mine"]))


if __name__ == "__main__":
    unittest.main()
