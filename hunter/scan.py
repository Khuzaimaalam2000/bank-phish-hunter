"""Run dnstwist for one brand and normalize its results.

dnstwist generates permutations of a domain (typos, homoglyphs, swapped TLDs,
added words like "login") and looks up which ones are registered in public DNS.
Only public DNS, WHOIS and, if enabled, a plain HTTP fetch of each site's HTML
are used: nothing is attacked.
"""
from __future__ import annotations

import json
from pathlib import Path


def _join(value) -> str:
    if not value:
        return ""
    return ";".join(v for v in value if not str(v).startswith("!")) if isinstance(value, list) else str(value)


def normalize(raw: list[dict]) -> tuple[dict | None, list[dict]]:
    """Split dnstwist output into (original domain record, look-alike records)."""
    original, lookalikes = None, []
    for r in raw:
        rec = {
            "domain": r["domain"],
            "fuzzer": r.get("fuzzer", ""),
            "dns_a": _join(r.get("dns_a", []) + r.get("dns_aaaa", [])),
            "dns_mx": _join(r.get("dns_mx")),
            "dns_ns": _join(r.get("dns_ns")),
            "mx_spy": bool(r.get("mx_spy")),
            "whois_created": r.get("whois_created") or "",
            "whois_registrar": r.get("whois_registrar") or "",
            "web_similarity": int(r.get("tlsh") or r.get("ssdeep") or 0),
            "visual_similarity": int(r.get("phash") or 0),
        }
        if rec["fuzzer"].endswith("original"):
            original = rec
        else:
            lookalikes.append(rec)
    return original, lookalikes


def scan_domain(domain: str, settings: dict, lsh_url: str | None = None) -> tuple[dict | None, list[dict]]:
    """Live scan with dnstwist (needs working DNS: run on your machine or in CI).

    Page similarity needs the real bank's homepage as a reference. Many banks block
    automated requests, so if that fetch fails the brand is scanned without similarity
    instead of failing the whole run.
    """
    import dnstwist

    kwargs = {
        "domain": domain,
        "registered": True,
        "format": "null",
        "threads": settings.get("threads", 40),
        "mxcheck": True,
        "whois": settings.get("whois", True),
    }
    if settings.get("fuzzers"):
        kwargs["fuzzers"] = settings["fuzzers"]
    extra = {}
    if settings.get("web_similarity", True):
        extra["lsh"] = "tlsh"
        if lsh_url:
            extra["lsh_url"] = lsh_url
    if settings.get("visual_similarity", False):
        extra["phash"] = True
    try:
        raw = dnstwist.run(**kwargs, **extra)
    except Exception as e:  # noqa: BLE001 - usually the reference page timed out or blocked us
        if not extra:
            raise
        print(f"  could not fetch {lsh_url or domain} for page similarity ({str(e)[:80]}); "
              f"scanning without it", flush=True)
        raw = dnstwist.run(**kwargs)
    return normalize(raw)


def scan_fixture(domain: str, fixture: Path) -> tuple[dict | None, list[dict]]:
    """Offline scan from a saved JSON file (used by tests and demos)."""
    data = json.loads(Path(fixture).read_text())
    return normalize(data.get(domain, []))
