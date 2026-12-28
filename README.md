# secops-signals

Collects public security data every 30 minutes, joins it by CVE, scores it, and turns the news into stories and events. The result
is plain JSON on the `data` branch.

## What it collects

- **Exploitation:** CISA KEV, ENISA EUVD, Microsoft's exploited and "more likely" verdicts, CIRCL sightings, CISA's SSVC assessments (from CVE.org)
- **Exploit code:** PoC Index (GitHub PoCs, Nuclei, Metasploit, Exploit-DB, Vulhub)
- **Likelihood and severity:** FIRST EPSS, CVSS, NVD for the last seven days of new CVEs
- **Attention:** CVEmon hype, CIRCL sighting counts, distinct Bluesky and Mastodon accounts, and the vendor, national, research and news feeds and JSON APIs in `sources.json`
- **Advance notice:** Zero Day Initiative's upcoming list
- **Fix status:** Debian's security tracker, per release
- **Supply chain:** GitHub advisories and malicious packages
- **Surroundings:** ransomware totals (without the victims that gangs list), SANS infocon and scanned ports, provider status pages, end-of-life dates

Streams other than the core two (CISA KEV and PoC Index) are optional: a broken one is skipped and reported.

## Tags

Every CVE and story is tagged so that it can be filtered. No AI is involved: the tags come from facts in the CVE record and from
the word lists in `taxonomy.json`.

| Tag | On | From |
| --- | --- | --- |
| `kind` | stories | headline: ransomware, breach, supply chain, vulnerability, phishing, malware, threat actor, law and policy, detection, outage, release, guidance, advisory, research, other |
| `tags`, `sectors`, `regions` | stories | headline and opening lines |
| `tech`, `tech_class` | both | product names, grouped into classes such as "network edge" |
| `weakness` | both | CWE numbers, in plain words |
| `attack` | CVEs | CVSS vector (remote, no login, no click, easy) and CISA's assessment (automatable, full control) |
| `actors`, `malware` | both | [MISP galaxy](https://github.com/MISP/misp-galaxy) names; ordinary words need a word such as "ransomware" beside them |
| `labels` | stories | the source's own categories |

## Stories and events

No AI here either. `collector/match.py` puts articles about the same thing into one **story**. It compares names, wording and CVEs,
and ignores what a source writes under every headline. A name counts for more when it is suddenly everywhere than when it is in the news every day. Sources
that only list code are marked `"listing": true` and join a story only through a CVE.

`collector/events.py` turns a story into an **event** when something happened: a breach, ransomware, theft, arrest, outage, malware
campaign, supply chain attack, or a vulnerability that at least two sources report or that has a public exploit. In `events.json` each has:

| Field | Meaning |
| --- | --- |
| `id`, `aliases` | stays the same for as long as the event is remembered (90 days after its last article); when two events turn out to be one, the older ID stays and the other becomes an alias |
| `stage` | vulnerabilities: disclosed, exploit public, exploited. Others: reported, denied, confirmed, arrests, resolved. The furthest stage reached; it goes back only if the article behind it turns out to belong to another event |
| `fix` | "available", "none yet", or empty if nobody has said |
| `timeline` | each step with its date, who said so and a link. Facts from the CVE data come before headline wording |
| `changed` | the latest new step and when it was first seen here |

Steps taken from headlines can be wrong, so follow the link before acting on one.

## Adding a source

A feed is one line in `sources.json`. So is a JSON API: say where the list is and which fields to use.

```json
{"name": "Example", "url": "https://api.example.com/items?since={week}", "group": "news", "weight": 0.6, "type": "json",
 "items": "data.rows", "title": "{id}: {name}", "link": ["url", "https://example.com/{id}"], "date": "created", "body": ["summary"],
 "labels": "tags", "where": {"public": true}, "every": 3600}
```

A setting is a path (`data.rows`), a template with paths in braces, or a list of which the first with a value is used (`body` joins
them all). `items` may be empty if the answer is itself a list. The address may contain `{today}`, `{week}` and `{year}`. `every` is
the shortest time between downloads, in seconds. An API that follows [JSON Feed](https://jsonfeed.org) needs only `"type": "json"`.

## The formulas

Every number is in `formulas.json`; the logic is in `collector/score.py`.

- **Threat (0-100)** = (exploited 40 + weaponised 20 + likelihood 15 + attention 15 + severity 10) x freshness. In each group the
  strongest signal counts in full and further ones add a little.
- **Freshness** falls from 1 to 0.45 with a 21-day half-life since the last new evidence. Honeypot noise about CVEs older than a year does not count.
- **Momentum (0-100)**: how much new evidence arrived recently, with a 72-hour half-life.
- **Confidence (0-5)**: how many of the five groups have any evidence.
- **Story heat**: independent outlets, weighted by type, fading over three days, lifted by the threat of the CVEs involved.

These are judgement calls, not a standard. Change `formulas.json` to disagree with them.

## Use it

```
python client/pull.py --repo https://github.com/OWNER/REPO.git --watchlist watchlist.json --out secops.json
```

The client checks every file against its SHA-256, then matches it to your own watchlist (see `client/watchlist.example.json`)
on your machine. **Never commit your watchlist, feed list or views:** they show what you run.

### Filters

Add `--views views.json` to get lists of your own in the output, under `views`. `client/views.example.json` has examples and
`client/views.py` describes the conditions; they work on CVEs, stories and events. Under `facets` the output lists every value you can filter on, with counts. A mistyped
field stops the run instead of giving an empty list.

### Feeds of your own

`sources.json` is public, so a feed for a niche product tells people what you run. Keep such feeds in a private list and add
`--feeds feeds.json`: they are fetched from your machine and joined to the public stories and events there. The format is in
`client/feeds.example.json`; group `status` takes the address of a Statuspage site. This option needs `requirements.txt`.

## Run the collector

```
python -m pip install -r requirements.txt
python -m collector.main --out out --cache .cache
python -m unittest discover -s tests
```

## Notes

- Feeds are treated as hostile: HTTPS only, hardened XML parsing, size limits, all markup removed.
- A source that fails keeps its last good copy and is listed in `status.json`.
- Only headlines, links and facts are published, not article text. Each source keeps its own terms; ThreatCluster's feeds are
  free for non-commercial use with attribution.
