"""Build a static dashboard (docs/index.html + docs/data.json) from the scan history."""
from __future__ import annotations

import html
import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

LEVEL_COLOR = {"high": "#C2412D", "medium": "#C98A12", "low": "#7A857F"}


def build(con: sqlite3.Connection, watchlist: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    watched = [b["domain"] for b in watchlist["brands"]]
    marks = ",".join("?" * len(watched))
    rows = [dict(r) for r in con.execute(
        f"SELECT * FROM domains WHERE status='active' AND brand IN ({marks}) ORDER BY score DESC", watched)]
    runs = [dict(r) for r in con.execute("SELECT * FROM runs ORDER BY started_at")]
    names = {b["domain"]: b["name"] for b in watchlist["brands"]}

    # look-alike registrations per day over the last 30 days, from WHOIS creation dates
    per_day = Counter(r["whois_created"][:10] for r in rows if r.get("whois_created"))
    days = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(29, -1, -1)]
    counts = [per_day.get(d, 0) for d in days]

    brands = []
    for b in watchlist["brands"]:
        mine = [r for r in rows if r["brand"] == b["domain"]]
        last = next((r for r in reversed(runs) if r["domain"] == b["domain"]), None)
        month_ago = (now - timedelta(days=30)).strftime("%Y-%m-%d")
        brands.append({
            "name": b["name"], "domain": b["domain"], "lookalikes": len(mine),
            "high": sum(r["level"] == "high" for r in mine), "medium": sum(r["level"] == "medium" for r in mine),
            "with_mail": sum(bool(r["dns_mx"]) for r in mine),
            "defensive": sum("defensive" in json.loads(r["tags"] or "[]") for r in mine),
            "parked": sum("parked" in json.loads(r["tags"] or "[]") for r in mine),
            "registered_30d": sum((r["whois_created"] or "")[:10] >= month_ago for r in mine),
            "last_scan": last["started_at"] if last else None,
        })

    (out_dir / "data.json").write_text(json.dumps(
        {"generated_at": now.isoformat(timespec="seconds"), "brands": brands, "new_per_day": dict(zip(days, counts)),
         "domains": [{k: r[k] for k in ("brand", "domain", "fuzzer", "first_seen", "score", "level", "dns_mx",
                                         "dns_a", "whois_created", "web_similarity")}
                     | {"reasons": json.loads(r["reasons"]), "tags": json.loads(r["tags"] or "[]")}
                     for r in rows]}, indent=1))

    esc = html.escape
    peak = max(counts) or 1
    bars = "".join(
        f'<rect x="{i * 20 + 2}" y="{110 - c / peak * 100:.1f}" width="16" height="{c / peak * 100:.1f}" fill="#17734A">'
        f'<title>{d}: {c} registered</title></rect>' for i, (d, c) in enumerate(zip(days, counts)))
    chart = (f'<svg viewBox="0 0 600 130" role="img" aria-label="Look-alike registrations per day by WHOIS date, last 30 days">'
             f'<line x1="0" y1="110" x2="600" y2="110" stroke="#D9DDD8"/>{bars}'
             f'<text x="0" y="126" font-size="10" fill="#4A524D">{days[0]}</text>'
             f'<text x="600" y="126" font-size="10" fill="#4A524D" text-anchor="end">{days[-1]}</text>'
             f'<text x="0" y="10" font-size="10" fill="#4A524D">max {peak}/day</text></svg>')

    cards = "".join(
        f'<div class="card"><small>{esc(b["domain"])}</small><h3>{esc(b["name"])}</h3>'
        f'<div class="nums"><div><b>{b["lookalikes"]}</b><span>registered look-alikes</span></div>'
        f'<div><b style="color:{LEVEL_COLOR["high"]}">{b["high"]}</b><span>high risk</span></div>'
        f'<div><b style="color:{LEVEL_COLOR["medium"]}">{b["medium"]}</b><span>medium risk</span></div>'
        f'<div><b>{b["registered_30d"]}</b><span>registered in last 30 days</span></div>'
        f'<div><b>{b["defensive"]}</b><span>likely bank-owned</span></div>'
        f'<div><b>{b["parked"]}</b><span>parked or for sale</span></div></div>'
        f'<small>{"Last scan " + esc(b["last_scan"][:16].replace("T", " ")) + " UTC" if b["last_scan"] else "Not scanned yet"}</small></div>'
        for b in brands)

    def display_name(domain):
        """Show internationalized (xn--) domains the way a victim would see them in a browser."""
        if "xn--" not in domain:
            return esc(domain)
        try:
            shown = domain.encode("ascii").decode("idna")
        except UnicodeError:
            return esc(domain)
        return f'{esc(shown)}<br><small style="color:#4A524D">{esc(domain)}</small>'

    def tag_chips(r):
        labels = {"defensive": "likely bank-owned", "parked": "parked", "catch-all-mail": "catch-all mail",
                  "new": "registered < 30 days", "copies-site": "copies site", "batch": "batch registration"}
        return "".join(f'<br><span class="tag">{labels.get(t, t)}</span>' for t in json.loads(r["tags"] or "[]"))

    def reason_list(r):
        return "".join(f"<li>{esc(x)}</li>" for x in json.loads(r["reasons"]))

    table = "".join(
        f'<tr><td><span class="lvl" style="background:{LEVEL_COLOR[r["level"]]}">{r["level"]}</span> {r["score"]}</td>'
        f'<td class="mono">{display_name(r["domain"])}{tag_chips(r)}</td><td>{esc(names.get(r["brand"], r["brand"]))}</td>'
        f'<td>{esc(r["fuzzer"] or "")}</td><td>{esc(r["first_seen"][:10])}</td>'
        f'<td><ul>{reason_list(r)}</ul></td></tr>'
        for r in [r for r in rows if r["level"] != "low"][:300]) or '<tr><td colspan="6">No medium or high risk look-alikes.</td></tr>'

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bank Phishing Hunter</title>
<style>
:root{{--ink:#111312;--paper:#FAFBF8;--mint:#B8F5D0;--green:#17734A;--mute:#4A524D;--line:#D9DDD8}}
*{{box-sizing:border-box}}body{{margin:0;font:16px/1.5 Inter,Arial,sans-serif;color:var(--ink);background:var(--paper)}}
header,main{{padding:40px clamp(16px,5vw,72px)}}header{{background:var(--ink);color:var(--paper)}}
h1{{font:700 clamp(28px,4vw,44px)/1.1 "Space Grotesk",Verdana,sans-serif;margin:6px 0 10px}}
h2{{font:700 22px "Space Grotesk",Verdana,sans-serif;margin:36px 0 12px}}h3{{margin:2px 0 10px;font-size:19px}}
.eyebrow{{color:var(--mint);font:600 13px sans-serif;letter-spacing:.14em;text-transform:uppercase}}
header p{{color:#BFCBC4;max-width:70ch;margin:0}}
.grid{{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%,250px),1fr))}}
.card{{background:#fff;border:1px solid var(--line);padding:18px}}.card small{{color:var(--mute)}}
.nums{{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px}}
.nums b{{display:block;font:700 26px "Space Grotesk",sans-serif}}.nums span{{font-size:13px;color:var(--mute)}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:14px}}
th,td{{text-align:left;padding:10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute)}}
td ul{{margin:0;padding-left:16px}}.mono{{font-family:ui-monospace,Menlo,monospace}}
.lvl{{color:#fff;font-size:12px;font-weight:600;padding:2px 8px;border-radius:10px;text-transform:uppercase}}
.wrap{{overflow-x:auto}}.tag{{display:inline-block;margin-top:4px;font:600 11px sans-serif;background:#E8F7EE;color:#17734A;padding:1px 7px;border-radius:9px}}.note{{color:var(--mute);font-size:14px;max-width:80ch}}
</style></head><body>
<header><div class="eyebrow">Threat intelligence · updated daily</div><h1>Bank Phishing Hunter</h1>
<p>Daily scan of look-alike domains for {len(brands)} bank brand{'s' if len(brands) != 1 else ''}: typos, homoglyphs, swapped TLDs and
phishing words like "login" or "secure". Each registered look-alike gets an explainable risk score.</p></header>
<main>
<div class="grid">{cards}</div>
<h2>Look-alike registrations, last 30 days</h2><div style="max-width:720px">{chart}</div>
<p class="note">By WHOIS creation date, across all watched brands.</p>
<h2>Medium and high risk look-alikes</h2>
<div class="wrap"><table><thead><tr><th>Risk</th><th>Domain</th><th>Brand</th><th>Technique</th><th>First seen</th><th>Why</th></tr></thead>
<tbody>{table}</tbody></table></div>
<p class="note">A registered look-alike is not proof of phishing: many are parked, for sale, or owned by the bank itself.
Scores combine public DNS, WHOIS and page-similarity signals and are a triage aid, not a verdict. Generated
{now.strftime("%Y-%m-%d %H:%M")} UTC · <a href="data.json">data.json</a></p>
</main></body></html>"""
    out = out_dir / "index.html"
    out.write_text(page)
    return out
