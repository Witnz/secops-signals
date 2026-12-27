# secops-signals

Collects public security data every 30 minutes, joins it by CVE, scores it, and groups the news into stories. The result is
plain JSON on the `data` branch.

## What it collects

- **Exploitation:** CISA KEV, ENISA EUVD, Microsoft's exploited and "more likely" verdicts, CIRCL sightings, CISA's SSVC assessments (from CVE.org)
- **Exploit code:** PoC Index (GitHub PoCs, Nuclei, Metasploit, Exploit-DB, Vulhub)
- **Likelihood and severity:** FIRST EPSS, CVSS, NVD for the last seven days of new CVEs
- **Attention:** CVEmon hype, CIRCL sighting counts, distinct Bluesky accounts, and the vendor, national, research and news feeds in `sources.json`
- **Advance notice:** Zero Day Initiative's upcoming list
- **Fix status:** Debian's security tracker, per release
- **Supply chain:** GitHub advisories and malicious packages
- **Surroundings:** ransomware totals (never victims' names), SANS infocon and scanned ports, provider status pages, end-of-life dates

Streams other than the core two (CISA KEV and PoC Index) are optional: a broken one is skipped and reported.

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
on your machine. **Never commit your watchlist or feed list:** they show what you run.

### Feeds of your own

`sources.json` is public, so a feed for a niche product tells people what you run. Keep such feeds in a private list and add
`--feeds feeds.json`: they are fetched from your machine and joined to the public stories there. The format is in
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
