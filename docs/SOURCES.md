# Sources

<!-- Generated from config/sources.yaml by `python -m tools.sources_doc`. Do not edit by hand. -->

Every entry in the ledger cites at least one of these sources. The collectors follow the same rules
for all of them:

- **Identify honestly.** Every request sends a descriptive User-Agent
  (`cyber-incident-ledger/0.1 (+https://github.com/harshagv/cyber-incident-ledger)`); SEC EDGAR also gets the contact address it asks for.
- **Be gentle.** Each source has a rate limit the collector never exceeds, plus a timeout
  (30 s), a response-size cap (20 MB unless noted) and at most 3 retries
  with backoff.
- **Respect terms and robots.txt.** A source is enabled only after its terms of use and robots.txt
  have been read. Paywalled content is never fetched.
- **Store little.** Only a headline, a summary of at most 50 words written in our own words, and
  links are kept. Article text is never copied. Leak sites and leaked data are never linked.
- **Treat everything as untrusted.** Responses are parsed strictly and validated against the
  schema before anything is written.

A source that moves, changes format or starts needing a paid key is disabled with a reason, and
the run carries on without it. Live results of every run are in `data/source_health.json`.

## Tier 1: government advisories and official vulnerability data

| Source | Role | Criteria | Rate limit | Needs | Status | Terms |
|---|---|---|---|---|---|---|
| CISA Known Exploited Vulnerabilities catalog<br>`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | creates entries | C2 | 1 per 60 s | nothing | enabled | [terms](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| NIST National Vulnerability Database CVE API 2.0<br>`https://services.nvd.nist.gov/rest/json/cves/2.0` | adds data to existing entries | C2 | 5 per 30 s | `NVD_API_KEY` | enabled | [terms](https://nvd.nist.gov/developers/terms-of-use) |
| GitHub Advisory Database (REST /advisories)<br>`https://api.github.com/advisories` | creates entries | C2, C4 | 60 per 3600 s | `GITHUB_TOKEN` | enabled | [terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) |
| OSV.dev vulnerability API<br>`https://api.osv.dev/v1` | adds data to existing entries | C4 | 5 per 1 s | nothing | enabled | [terms](https://google.github.io/osv.dev/faq/) |
| FIRST Exploit Prediction Scoring System API<br>`https://api.first.org/data/v1/epss` | adds data to existing entries | none | 1 per 1 s | nothing | enabled | [terms](https://www.first.org/about/policies/terms) |
| CISA cybersecurity advisories (RSS)<br>`https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml` | creates entries | C3, C6 | 1 per 60 s | nothing | [read by hand](#sources-read-by-hand) | [terms](https://www.cisa.gov/privacy-policy) |
| ACSC / cyber.gov.au alerts and advisories (RSS)<br>`https://www.cyber.gov.au/rss/alerts` | creates entries | C3, C6 | 1 per 10 s | nothing | [read by hand](#sources-read-by-hand) | [terms](https://www.cyber.gov.au/copyright) |
| FBI cybersecurity advisories (IC3 industry alerts)<br>`https://www.ic3.gov/CSA` | creates entries | C6 | 1 per 10 s | nothing | enabled | [terms](https://www.ic3.gov/Home/Privacy) |
| NCSC-UK news and reports (RSS)<br>`https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml` | creates entries | C3, C6 | 1 per 10 s | nothing | enabled | [terms](https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions) |
| CERT-EU security advisories and threat intelligence (RSS)<br>`https://cert.europa.eu/publications/security-advisories-rss` | creates entries | C3, C6 | 1 per 10 s | nothing | enabled | [terms](https://cert.europa.eu/legal-notice) |
| ENISA publications and news (sitemap)<br>`https://www.enisa.europa.eu/sitemap.xml` | adds sources, can confirm status | C3 | 1 per 10 s | nothing | enabled | [terms](https://www.enisa.europa.eu/about-enisa/legal-notice) |
| JPCERT/CC English alerts (RSS 1.0)<br>`https://www.jpcert.or.jp/english/rss/jpcert-en.rdf` | creates entries | C3 | 1 per 10 s | nothing | enabled | [terms](https://www.jpcert.or.jp/english/) |
| MITRE ATT&CK campaigns and groups (STIX 2.1)<br>`https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json` | adds data to existing entries | C6 | 2 per 60 s | nothing | enabled | [terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |

## Tier 2: regulators, breach datasets, filings and frameworks

| Source | Role | Criteria | Rate limit | Needs | Status | Terms |
|---|---|---|---|---|---|---|
| Have I Been Pwned breaches list<br>`https://haveibeenpwned.com/api/v3/breaches` | creates entries | C1 | 1 per 10 s | nothing | enabled | [terms](https://haveibeenpwned.com/API/v3#License) |
| SEC EDGAR full-text search, Form 8-K Item 1.05<br>`https://efts.sec.gov/LATEST/search-index` | creates entries | C7 | 5 per 1 s | `SEC_USER_AGENT` | enabled | [terms](https://www.sec.gov/os/accessing-edgar-data) |
| HHS OCR breach portal (US healthcare, 500+ individuals)<br>`https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf` | creates entries | C1, C7 | 1 per 10 s | nothing | enabled | [terms](https://www.hhs.gov/web/policies-and-standards/index.html) |
| Maine Attorney General data breach notifications<br>`https://www.maine.gov/agviewer/content/ag/985235c7-cb95-4be2-8792-a1252b4f8318/list.html` | creates entries | C1, C7 | 1 per 10 s | nothing | disabled: 403 Forbidden to non-browser clients on 2026-12-17. Not bypassed. Re-enable if the site allows automated access. | [terms](https://www.maine.gov/portal/policies/) |
| OAIC Notifiable Data Breaches reports (Australia)<br>`https://www.oaic.gov.au/privacy/notifiable-data-breaches/notifiable-data-breaches-publications` | adds sources, can confirm status | C7 | 1 per 10 s | nothing | disabled: Behind a Cloudflare browser challenge (403) on 2026-12-17, which we do not bypass. The reports are aggregate statistics that do not name entities, so they cannot create entries on their own. | [terms](https://www.oaic.gov.au/about-the-OAIC/copyright) |
| VERIS Community Database (VCDB)<br>`https://github.com/vz-risk/VCDB` | adds sources, can confirm status | C1 | 30 per 60 s | nothing | enabled | [terms](https://github.com/vz-risk/VCDB) |
| ransomware.live API (leak-site claims)<br>`https://api.ransomware.live/v2/recentvictims` | leads for the review list; never creates entries | C5 | 1 per 60 s | nothing | disabled: Free API v2 is labelled 'personal use only, not intended for corporate or business use'. The PRO API needs a key and its Terms & Conditions are not yet reviewed, and republishing its data under CC BY 4.0 may conflict with its 'all rights reserved' notice. Off until the terms are confirmed. | [terms](https://www.ransomware.live/) |

## Tier 3: news (discovery only)

| Source | Role | Criteria | Rate limit | Needs | Status | Terms |
|---|---|---|---|---|---|---|
| BleepingComputer<br>`https://www.bleepingcomputer.com/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.bleepingcomputer.com/terms-of-use/) |
| The Record (Recorded Future News)<br>`https://therecord.media/feed` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://therecord.media/) |
| SecurityWeek<br>`https://www.securityweek.com/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | disabled: RSS feed is behind a Cloudflare browser challenge (403) on 2026-12-17, which we do not bypass. | [terms](https://www.securityweek.com/) |
| KrebsOnSecurity<br>`https://krebsonsecurity.com/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://krebsonsecurity.com/about/) |
| The Hacker News<br>`https://feeds.feedburner.com/TheHackersNews` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://thehackernews.com/) |
| Dark Reading<br>`https://www.darkreading.com/rss.xml` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.darkreading.com/) |
| DataBreaches.net<br>`https://databreaches.net/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://databreaches.net/about/) |
| SANS Internet Storm Center diaries<br>`https://isc.sans.edu/rssfeed_full.xml` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://isc.sans.edu/about.html) |
| iTnews<br>`https://www.itnews.com.au/RSS/rss.ashx` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.nextmedia.com.au/terms-conditions/) |
| Australian Cyber Security Magazine<br>`https://australiancybersecuritymagazine.com.au/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://mysecuritymarketplace.com/terms-conditions/) |
| Help Net Security<br>`https://www.helpnetsecurity.com/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.helpnetsecurity.com/about-us/) |
| Security Affairs<br>`https://securityaffairs.com/feed` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://securityaffairs.com/extended-cookie-policy) |
| CyberScoop<br>`https://cyberscoop.com/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://cyberscoop.com/about/) |
| heise Security (German)<br>`https://www.heise.de/security/feed.xml` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.heise.de/news-extern/news.html) |
| Security.NL (Dutch)<br>`https://www.security.nl/rss/headlines.xml` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.security.nl/about) |
| Next (French)<br>`https://next.ink/feed/free` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://next.ink/mentions-legales-et-contact/) |
| ZATAZ (French)<br>`https://www.zataz.com/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.zataz.com/mentions-legales/) |
| Escudo Digital (Spanish)<br>`https://www.escudodigital.com/rss/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.escudodigital.com/aviso-legal) |
| Security NEXT (Japanese)<br>`https://www.security-next.com/feed` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://www.security-next.com/copyright) |
| Convergência Digital (Portuguese)<br>`https://convergenciadigital.com.br/feed/` | leads for the review list; never creates entries | none | 1 per 10 s | nothing | enabled | [terms](https://convergenciadigital.com.br/politica-de-privacidade-2/) |
| GDELT news search<br>`https://api.gdeltproject.org/api/v2/doc/doc` | leads for the review list; never creates entries | none | 1 per 8 s | nothing | enabled | [terms](https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/) |

## Sources read by hand

These sites refuse the scheduled run. We do not disguise the requests to get past that, so a
maintainer reads them on their own computer every two weeks. Their feeds go back about three months,
so nothing is lost in between, and an issue on GitHub says when a check is due. Pull first, look at
the result with `git diff`, then commit it. Reading one source leaves the daily run's timing alone.

| Source | Why | How |
|---|---|---|
| CISA cybersecurity advisories (RSS) | The site answers GitHub's servers with 403 Forbidden on every run and accepts the same request from other networks. The FBI list below covers most joint advisories in between. | Run `python -m pipeline.run --only cisa_advisories`. |
| ACSC / cyber.gov.au alerts and advisories (RSS) | The site drops every connection from a script, on any network, although its robots.txt allows the feeds. They open normally in a browser. | Open [alerts](https://www.cyber.gov.au/rss/alerts) and [advisories](https://www.cyber.gov.au/rss/advisories) in a browser and save each page as a file, then run `python -m pipeline.run --only acsc` with `--saved alerts.xml --saved advisories.xml`. |

## Read and not used

| Source | Why |
|---|---|
| The Guardian | terms do not allow automated collection |
| The Straits Times and CNA | terms do not allow automated collection |
| Infosecurity Magazine | terms forbid robots that index continuously |
| The Register | terms do not allow automated collection |
| TechCrunch | terms do not allow robots |
| Business Standard, GlobeNewswire, CSO Online and ARN | terms or robots.txt do not allow it |
| SecurityBrief (TechDay) | terms forbid automated collection and datasets |
| Le Monde Informatique | terms allow personal use only |
| BitLife Media | terms forbid any reuse |
| ETCISO | terms on automated requests are doubtful |
| ASX announcements | terms forbid automated access; needs a check by hand |
| NSE and BSE announcements (India) | no feed answered our client; needs a check by hand |
| Cyber Daily | its feed had not been updated for 13 days |

## Adding a source

1. Read the source's terms of use and robots.txt. If automated access or reuse of headlines and
   links is not allowed, stop here.
2. Add an entry to `config/sources.yaml` with its tier, role, rate limit and `terms_url`. A news source is
   always tier 3 with role `discovery`: news supplies leads, never entries or facts.
3. Write a collector in `collectors/` (subclass `Collector`; see `collectors/base.py`) that turns
   the response into candidates without copying article text.
4. Record a fixture with `python -m tools.record_fixtures <name>` and add tests in
   `tests/test_collectors.py`. The suite runs offline against fixtures.
5. Run `python -m tools.sources_doc` to update this page, then open a pull request.
