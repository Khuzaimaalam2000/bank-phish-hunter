# Bank Phishing Hunter

A daily threat-intelligence monitor that finds look-alike domains of the **10 largest US banks**, the raw material of most banking phishing, and ranks each one by risk with a plain-English explanation.

Phishing against bank customers usually starts with a domain that looks right at a glance: `exarnplebank.com` (an `rn` posing as an `m`), `examplebank-secure-login.com`, or the real name on another TLD. This project generates thousands of those permutations with [dnstwist](https://github.com/elceef/dnstwist), finds the ones that are actually registered, tracks them over time, and alerts when a new one appears.

**Live dashboard:** [khuzaimaalam2000.github.io/bank-phish-hunter](https://khuzaimaalam2000.github.io/bank-phish-hunter/) · **Stack:** Python, dnstwist, SQLite, GitHub Actions, GitHub Pages

## How it works

```mermaid
flowchart LR
    W[Watchlist<br/>bank brands] --> S[dnstwist<br/>permutations + DNS, WHOIS,<br/>page similarity]
    S --> R[Risk score<br/>0-100 with reasons]
    R --> D[(SQLite history)]
    D --> N{New since<br/>last scan?}
    N -- "yes, medium/high" --> A[Discord / email alert]
    D --> H[Static dashboard<br/>GitHub Pages]
    G[GitHub Actions<br/>daily schedule] -.-> S
```

1. **Scan:** for each brand, dnstwist generates typos, homoglyphs, bit-flips, swapped TLDs and dictionary variants (`-login`, `-secure`), and checks which are registered in public DNS. It also records mail servers, WHOIS creation dates, and how similar each site's HTML is to the real one.
2. **Score:** each look-alike gets an explainable 0–100 score. Signals that add risk: a page that copies the real site, a very recent registration, phishing words in the name, a name that looks identical at a glance (homoglyphs, Cyrillic letters), a mail server, and a mail server that accepts email addressed to the real bank. Two benign patterns lower the score, and both came from a real first scan: name servers at a **brand-protection registrar** such as MarkMonitor or CSC (the bank registered the typo itself; Wells Fargo alone had 133), and **parking or for-sale** services such as Above, ParkingCrew or Afternic. On the first scan of four banks, that took "medium risk" from 194 domains down to 52 worth a human look.
3. **Track:** every run goes into SQLite, so the tool knows which domains are **new**, which disappeared, and when each was first seen. The first scan of a brand is a baseline: years-old look-alikes are recorded silently, but anything registered in the last 30 days still alerts.
4. **Alert:** only new medium- or high-risk domains trigger a Discord or email alert, and each domain alerts once.
5. **Publish:** a static dashboard in `docs/` shows each brand, new registrations per day, and every medium/high domain with its reasons.

Example alert:

```
[HIGH 100] exarnplebank.test (look-alike of Example Bank, homoglyph): has a mail server, so it can send or
receive email as the brand; its mail server accepts mail for the real domain (possible email interception);
resolves to a live web server; web page is 86% similar to the real site; registered 3 days ago
```

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # optional: add a Discord webhook or SMTP settings

python -m hunter run --fast   # quick first scan (skips WHOIS and page similarity)
python -m hunter run          # full scan
open docs/index.html
```

Other commands: `python -m hunter scan --brand chase.com`, `python -m hunter alert --dry-run`, `python -m hunter report`, and `python -m hunter rescore` (re-applies the scoring rules to stored results without rescanning). Edit `watchlist.json` to change the brands. The default list is the 10 largest US consumer banks by domestic assets (Bankrate, using Federal Reserve data as of June 30, 2026).

### Run it every day for free

The workflow in `.github/workflows/daily-scan.yml` runs the scan on GitHub Actions every morning and commits the updated history and dashboard.

1. Push the repo to GitHub.
2. **Settings → Pages:** deploy from branch `main`, folder `/docs`.
3. Optional: **Settings → Secrets and variables → Actions**, add `DISCORD_WEBHOOK_URL` (and the SMTP secrets for email).
4. **Actions → Daily look-alike scan → Run workflow** to run the first scan straight away.

## What the first real scans taught the scoring

- **Brand protection is everywhere.** Wells Fargo alone had 133 of its own typo domains registered through MarkMonitor. Without recognizing brand-protection registrars, they all looked suspicious.
- **Most of the rest is parked or for sale**, so a parking page lowers the score, except on brand-new domains: hosting providers show a parking page on every newly registered domain until a site goes live, which is exactly when a phishing domain is being prepared. Within 30 days of registration, parking no longer lowers the score.
- **"First seen" is not "newly registered."** Domains drop in and out of DNS, so a 2009 domain can look new to the scanner. Freshness comes from WHOIS creation dates instead.
- **Banks block automated fetches.** Several bank homepages time out or refuse non-browser requests, so page similarity can be unavailable for some brands; the scan continues without it rather than failing.
- **Parking pages fool page similarity.** Dozens of Capital One look-alikes parked at the same service all scored exactly 52% "similar" to the real site, because they matched each other's parking template. Similarity now only counts for real sites.
- **Campaigns come in batches.** Three U.S. Bank homoglyph domains were registered on the same day through the same registrar, two of them in the same Cloudflare account. Look-alikes of one bank registered together (three or more, or two on the same account-specific name servers) now score higher as a possible coordinated campaign. Shared parking name servers don't count, since every parking customer has them.
- **DNS flickers.** A domain only counts as gone after two scans in a row without it.
- **Homoglyphs are real.** The scans surfaced internationalized look-alikes using characters like `ᴡ`, `į`, `ł` and `à`, registered within weeks of the scan. The dashboard shows them the way a victim's browser would.

## Tests

`python -m pytest tests` runs the full pipeline offline on a fictional bank (`examplebank.test`): baseline and follow-up scans, scoring, new/gone detection, defensive-registration and parking rules, fresh-registration alerts on baseline, alert de-duplication and the dashboard.

## Responsible use

The tool only reads public DNS and WHOIS records and fetches public web pages once to compare them. It never logs in, submits forms or attacks anything. A registered look-alike is **not** proof of phishing: many are parked, for sale, or owned by the bank itself. Scores are a triage aid for a human analyst, not a verdict, and suspected phishing should be reported to the brand or to services like the APWG or Google Safe Browsing rather than acted on directly.

## Ideas to extend it

- Certificate Transparency monitoring to catch look-alikes the moment they get a TLS certificate
- Screenshot similarity (`"visual_similarity": true`, needs Chromium)
- Auto-drafted takedown reports for high-risk domains
