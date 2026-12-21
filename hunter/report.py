"""Build a static dashboard (docs/index.html + docs/data.json) from the scan history."""
from __future__ import annotations

import html
import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

LEVEL_COLOR = {"high": "#FF6B5B", "medium": "#F5B947", "low": "#8C9AB8"}
LEVEL_BG = {"high": "#2A1210", "medium": "#2A2010", "low": "#14203A"}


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
        f'<rect x="{i * 20 + 2}" y="{110 - c / peak * 100:.1f}" width="16" height="{c / peak * 100:.1f}" fill="#4C8DFF" rx="2">'
        f'<title>{d}: {c} registered</title></rect>' for i, (d, c) in enumerate(zip(days, counts)))
    chart = (f'<svg viewBox="0 0 600 130" role="img" aria-label="Look-alike registrations per day by WHOIS date, last 30 days">'
             f'<line x1="0" y1="110" x2="600" y2="110" stroke="#1E2B4A"/>{bars}'
             f'<text x="0" y="126" font-size="10" fill="#8C9AB8">{days[0]}</text>'
             f'<text x="600" y="126" font-size="10" fill="#8C9AB8" text-anchor="end">{days[-1]}</text>'
             f'<text x="0" y="10" font-size="10" fill="#8C9AB8">max {peak}/day</text></svg>')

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
        return f'{esc(shown)}<br><small class="puny">{esc(domain)}</small>'

    def tag_chips(r):
        labels = {"defensive": "likely bank-owned", "parked": "parked", "catch-all-mail": "catch-all mail",
                  "new": "registered < 30 days", "copies-site": "copies site", "batch": "batch registration"}
        return "".join(f'<br><span class="tag">{labels.get(t, t)}</span>' for t in json.loads(r["tags"] or "[]"))

    def reason_list(r):
        return "".join(f"<li>{esc(x)}</li>" for x in json.loads(r["reasons"]))

    table = "".join(
        f'<tr><td><span class="lvl" style="color:{LEVEL_COLOR[r["level"]]};background:{LEVEL_BG[r["level"]]}">{r["level"]}</span> <b>{r["score"]}</b></td>'
        f'<td class="mono">{display_name(r["domain"])}{tag_chips(r)}</td><td>{esc(names.get(r["brand"], r["brand"]))}</td>'
        f'<td>{esc(r["fuzzer"] or "")}</td><td>{esc(r["first_seen"][:10])}</td>'
        f'<td><ul>{reason_list(r)}</ul></td></tr>'
        for r in [r for r in rows if r["level"] != "low"][:300]) or '<tr><td colspan="6">No medium or high risk look-alikes.</td></tr>'

    total = {k: sum(b[k] for b in brands) for k in ("lookalikes", "high", "medium", "registered_30d", "defensive", "parked")}
    last_scan = max((b["last_scan"] for b in brands if b["last_scan"]), default=None)
    last_label = last_scan[:16].replace("T", " ") + " UTC" if last_scan else "not yet"
    kpis = "".join(
        f'<div class="panel kpi"><small>{label}</small><b class="{cls}">{value:,}</b><small>{hint}</small></div>'
        for label, value, cls, hint in (
            ("Registered look-alikes", total["lookalikes"], "", f"across {len(brands)} bank brands"),
            ("High risk", total["high"], "bad", "score 60 or more"),
            ("Medium risk", total["medium"], "warn", "score 35 to 59"),
            ("Registered in last 30 days", total["registered_30d"], "accent", "by WHOIS creation date"),
            ("Likely bank-owned", total["defensive"], "good", "brand-protection registrar or bank name servers"),
        ))
    favicon = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' "
               "rx='7' fill='%23060B18'/%3E%3Ccircle cx='14' cy='14' r='7' fill='none' stroke='%234C8DFF' stroke-width='2.6'/%3E"
               "%3Cpath d='M19 19l6 6' stroke='%23FF6B5B' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E")

    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bank Phishing Hunter · Dashboard</title>
<meta name="description" content="Daily look-alike domain monitoring for the 10 largest US banks, with explainable risk scores.">
<link rel="icon" href="{favicon}">
<style>
:root{{--bg:#060B18;--panel:#0C1428;--panel2:#101A33;--line:#1E2B4A;--ink:#E6ECF7;--mute:#8C9AB8;--accent:#4C8DFF;--accent2:#7FB2FF;--hot:#FF6B5B;--warm:#F5B947;--ok:#59D39A}}
*{{box-sizing:border-box}}
body{{margin:0;font:15px/1.5 Inter,system-ui,-apple-system,Segoe UI,Arial,sans-serif;color:var(--ink);background:var(--bg)}}
a{{color:var(--accent2)}}
header{{padding:36px clamp(16px,4vw,56px) 24px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#0A1430,#060B18)}}
.eyebrow{{font:600 12px/1 system-ui,sans-serif;letter-spacing:.16em;text-transform:uppercase;color:var(--accent2)}}
h1{{font:700 clamp(28px,4vw,44px)/1.1 "Space Grotesk",system-ui,sans-serif;margin:10px 0 8px;letter-spacing:-.01em}}
h2{{font:600 18px/1.2 system-ui,sans-serif;margin:0 0 4px}}
h3{{font:600 17px/1.2 system-ui,sans-serif;margin:2px 0 12px}}
.sub{{color:var(--mute);max-width:82ch;margin:0}}
.badges{{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}}
.badge{{font:600 12px system-ui,sans-serif;padding:4px 10px;border-radius:20px;border:1px solid var(--line);background:var(--panel2);color:var(--mute);text-decoration:none}}
.badge.ok{{color:var(--ok);border-color:#1F5A43;background:#0B2219}}
main{{padding:24px clamp(16px,4vw,56px) 56px;display:grid;gap:18px}}
.grid{{display:grid;gap:18px}}
.kpis{{grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}}
.cards{{grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:14px}}
.panel,.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px}}
.note{{color:var(--mute);font-size:13px;margin:2px 0 12px}}
.section-title{{font:600 12px system-ui,sans-serif;letter-spacing:.14em;text-transform:uppercase;color:var(--accent2);margin:14px 0 -4px}}
.kpi b{{display:block;font:700 30px/1.1 system-ui,sans-serif;margin:6px 0 2px;font-variant-numeric:tabular-nums}}
.kpi small,.card small{{color:var(--mute)}}
.good{{color:var(--ok)}}.bad{{color:var(--hot)}}.warn{{color:var(--warm)}}.accent{{color:var(--accent2)}}
.card{{transition:border-color .15s}}.card:hover{{border-color:#2D4170}}
.nums{{display:grid;grid-template-columns:1fr 1fr;gap:10px 12px;margin-bottom:12px}}
.nums b{{display:block;font:700 24px/1.15 system-ui,sans-serif;font-variant-numeric:tabular-nums}}
.nums span{{font-size:12.5px;color:var(--mute)}}
.chart svg{{width:100%;height:auto;display:block}}
.wrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:13.5px}}
th,td{{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--mute);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.06em}}
tbody tr:hover{{background:var(--panel2)}}
td:nth-child(1),td:nth-child(5){{white-space:nowrap}}td:nth-child(1) b{{font-variant-numeric:tabular-nums}}
td ul{{margin:0;padding-left:16px;color:#C3CDE2}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}
.puny{{color:var(--mute);font-size:11.5px}}
.lvl{{display:inline-block;font:600 11px system-ui,sans-serif;padding:3px 8px;border-radius:4px;text-transform:uppercase;letter-spacing:.04em;margin-right:4px}}
.tag{{display:inline-block;margin-top:5px;font:600 11px system-ui,sans-serif;background:#14244A;color:var(--accent2);padding:2px 8px;border-radius:10px}}
footer{{color:var(--mute);font-size:13px;padding:0 clamp(16px,4vw,56px) 40px;max-width:110ch}}
</style></head><body>
<header><div class="eyebrow">Threat intelligence · updated daily</div><h1>Bank Phishing Hunter</h1>
<p class="sub">Daily scan of look-alike domains for the {len(brands)} largest US bank brand{'s' if len(brands) != 1 else ''}: typos, homoglyphs, swapped TLDs and
phishing words like "login" or "secure". Each registered look-alike gets an explainable risk score.</p>
<div class="badges"><span class="badge ok">Last scan {esc(last_label)}</span><span class="badge">dnstwist · DNS · WHOIS · page similarity</span>
<a class="badge" href="https://github.com/Khuzaimaalam2000/bank-phish-hunter">Source on GitHub</a><a class="badge" href="data.json">data.json</a></div></header>
<main>
<section class="grid kpis">{kpis}</section>
<div class="section-title">Watched brands</div>
<section class="grid cards">{cards}</section>
<div class="section-title">Activity</div>
<div class="panel"><h2>Look-alike registrations, last 30 days</h2>
<p class="note">By WHOIS creation date, across all watched brands. Hover a bar for the day's count.</p>
<div class="chart">{chart}</div></div>
<div class="section-title">Triage queue</div>
<div class="panel"><h2>Medium and high risk look-alikes</h2>
<p class="note">Sorted by score. Tags explain what pushed a domain up or down.</p>
<div class="wrap"><table><thead><tr><th>Risk</th><th>Domain</th><th>Brand</th><th>Technique</th><th>First seen</th><th>Why</th></tr></thead>
<tbody>{table}</tbody></table></div></div>
</main>
<footer>A registered look-alike is not proof of phishing: many are parked, for sale, or owned by the bank itself.
Scores combine public DNS, WHOIS and page-similarity signals and are a triage aid, not a verdict. Generated
{now.strftime("%Y-%m-%d %H:%M")} UTC.</footer>
</body></html>"""
    out = out_dir / "index.html"
    out.write_text(page)
    return out
