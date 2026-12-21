"""Explainable risk score (0-100) for a look-alike domain.

A registered look-alike is not automatically malicious. In a real scan of four
banks, most look-alikes were either registered by the banks themselves through
brand-protection registrars, or parked and listed for sale. The score adds up
concrete warning signs, subtracts for those benign patterns, and keeps a
plain-English reason for every point.
"""
from __future__ import annotations

from datetime import datetime, timezone

# Tricks that make a name look identical to the real one
VISUAL_FUZZERS = {"homoglyph", "cyrillic"}
PHISHING_WORDS = ("login", "logon", "signin", "secure", "security", "verify", "verification", "account",
                  "online", "support", "update", "auth", "alert", "wallet", "billing", "help", "portal")
# Registrars / DNS hosts used by large companies to register their own typo domains
BRAND_PROTECTION = {"markmonitor.com": "MarkMonitor", "cscdns.net": "CSC", "cscdns.uk": "CSC",
                    "corporatedomains.com": "CSC", "safenames.net": "Safenames", "comlaude-dns.com": "Com Laude",
                    "comlaude-dns.net": "Com Laude", "comlaude-dns.eu": "Com Laude", "brandshelter.com": "BrandShelter",
                    }
# Domain parking and aftermarket services
PARKING = {"abovedomains.com": "Above", "above.com": "Above", "afternic.com": "Afternic", "parkingcrew.net": "ParkingCrew",
           "parklogic.com": "ParkLogic", "hostedmxserver.com": "ParkLogic", "torresdns.com": "Torres DNS",
           "h-email.net": "a parking mail catch-all", "hugedomainsdns.com": "HugeDomains", "namebrightdns.com": "NameBright",
           "atom.com": "Atom", "mxmpark.com": "a parking service", "dns-parking.com": "a parking service",
           "namefind.com": "NameFind", "sedoparking.com": "Sedo", "bodis.com": "Bodis", "dan.com": "Dan.com",
           "undeveloped.com": "Undeveloped", "giantpanda.com": "GiantPanda", "parkpage.foundationapi.com": "a parking page",
           "uniregistrymarket.link": "Uniregistry", "domainmarket.com": "DomainMarket", "voodoo.com": "Voodoo"}
NULL_MX = {"", ".", "~", "localhost"}
LEVELS = (("high", 60), ("medium", 35), ("low", 0))


def _base(host: str) -> str:
    parts = host.lower().rstrip(".").split(".")
    return ".".join(parts[-2:])


def _hosts(value: str) -> list[str]:
    return [h for h in (value or "").split(";") if h.strip().lower().rstrip(".") not in NULL_MX]


def _match(hosts: list[str], table: dict) -> str | None:
    for h in hosts:
        h = h.lower().rstrip(".")
        for key, name in table.items():
            if h == key or h.endswith("." + key) or _base(h) == key:
                return name
    return None


def _days_since(created: str, now: datetime) -> int | None:
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            d = datetime.strptime(created[:19], fmt).replace(tzinfo=timezone.utc)
            return (now - d).days
        except ValueError:
            continue
    return None


def score(rec: dict, original: dict | None, now: datetime | None = None) -> tuple[int, str, list[str], list[str]]:
    """Return (score, level, reasons, tags). Tags: defensive, parked, catch-all-mail, new, copies-site."""
    now = now or datetime.now(timezone.utc)
    points, reasons, tags = 0, [], []

    def add(p: int, why: str) -> None:
        nonlocal points
        points += p
        reasons.append(f"{'+' if p >= 0 else ''}{p} {why}")

    ns, mx = _hosts(rec.get("dns_ns", "")), _hosts(rec.get("dns_mx", ""))
    protector = _match(ns, BRAND_PROTECTION)
    shared_ns = bool(original and set(_hosts(original.get("dns_ns", ""))) & set(ns))
    parker = _match(ns + mx, PARKING)

    if rec.get("dns_a"):
        add(10, "resolves to a live web server")
    if mx:
        add(15, "has a mail server, so it can send email as the brand")
    if rec.get("mx_spy"):
        if parker:
            tags.append("catch-all-mail")
            add(5, "catch-all mail server could collect emails mistyped to the bank's domain")
        else:
            add(10, "its mail server accepts email addressed to the real bank's domain")

    age = _days_since(rec["whois_created"], now) if rec.get("whois_created") else None
    fresh = age is not None and age <= 30

    sim = max(rec.get("web_similarity", 0), rec.get("visual_similarity", 0))
    if sim >= 50 and (not parker or fresh):
        # parking pages look alike across thousands of domains, so similarity only counts for real sites
        tags.append("copies-site")
        add(min(35, int(sim * 0.35)), f"web page is {sim}% similar to the real site")

    if fresh:
        tags.append("new")
        add(20, f"registered {age} days ago")
    elif age is not None and age <= 90:
        add(10, f"registered {age} days ago")

    if rec.get("fuzzer") in VISUAL_FUZZERS:
        add(15, f"looks identical to the real name at a glance ({rec['fuzzer']})")

    label = rec["domain"].split(".")[0].lower().replace("-", "")
    hits = [w for w in PHISHING_WORDS if w in label]
    if hits:
        add(20, f"contains phishing-style word(s): {', '.join(hits[:3])}")

    if protector or shared_ns:
        tags.append("defensive")
        who = f"name servers at {protector}, a brand-protection service" if protector else \
            "shares name servers with the real domain"
        add(-40, f"{who}: likely registered by the bank itself")
    elif parker and fresh:
        tags.append("parked")
        add(0, f"parking page from {parker}, but registered only {age} days ago: new domains often sit "
               "parked until a phishing site is deployed")
    elif parker:
        tags.append("parked")
        add(-25, f"parked or listed for sale ({parker})")

    points = max(0, min(100, points))
    return points, level_for(points), reasons, tags


def level_for(points: int) -> str:
    return next(name for name, floor in LEVELS if points >= floor)


def flag_batches(records: list[dict], now: datetime | None = None, window_days: int = 2,
                 recent_days: int = 90) -> int:
    """Raise the score of look-alikes of one brand that were registered together.

    Several look-alikes of the same bank registered through the same registrar within a
    couple of days of each other, especially on the same name servers, often come from one actor
    preparing a campaign.
    Each record needs score, level, reasons and tags already set. Returns how many were flagged.
    """
    now = now or datetime.now(timezone.utc)
    recent = []
    for r in records:
        if "defensive" in r["tags"] or not r.get("whois_created") or not r.get("whois_registrar"):
            continue
        age = _days_since(r["whois_created"], now)
        if age is not None and age <= recent_days:
            recent.append((now.toordinal() - age, r))
    flagged = 0
    for day, r in recent:
        mates = [m for d, m in recent if m is not r and m["whois_registrar"] == r["whois_registrar"]
                 and abs(d - day) <= window_days]
        # shared name servers mean a shared account (e.g. a Cloudflare pair), unless they're a parking
        # service's, which every customer shares
        own_ns = {h for h in _hosts(r.get("dns_ns", "")) if not _match([h], PARKING)}
        same_ns = [m for m in mates if own_ns & set(_hosts(m.get("dns_ns", "")))]
        # a big registrar sells many domains a day: require three together, or two on the same name servers
        if (len(mates) >= 2 or same_ns) and "batch" not in r["tags"]:
            r["tags"].append("batch")
            r["score"] = min(100, r["score"] + 15)
            r["level"] = level_for(r["score"])
            r["reasons"].append(f"+15 one of {len(mates) + 1} look-alikes of this bank registered within "
                                f"{window_days} days through {r['whois_registrar']} (possible coordinated campaign)")
            flagged += 1
    return flagged
