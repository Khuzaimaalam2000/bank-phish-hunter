"""Command line entry point.

    python -m hunter run                 # scan every brand, alert on new look-alikes, rebuild dashboard
    python -m hunter scan --brand chase.com
    python -m hunter alert --dry-run
    python -m hunter report
    python -m hunter rescore             # re-apply the scoring rules to stored results, no rescan
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from hunter import alert, db, report
from hunter.scan import scan_domain, scan_fixture
from hunter.score import flag_batches, score

ROOT = Path(__file__).resolve().parent.parent
LEVEL_ORDER = ["low", "medium", "high"]


def use_certifi() -> None:
    """Python from python.org on macOS ships without trusted root certificates, which makes every
    HTTPS fetch fail with CERTIFICATE_VERIFY_FAILED. Point it at certifi's bundle instead."""
    try:
        import certifi
    except ImportError:
        return
    os.environ.setdefault("SSL_CERT_FILE", certifi.where())


def load_env(path: Path) -> None:
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def cmd_scan(args, cfg, con) -> list[dict]:
    summaries, failures = [], []
    brands = [b for b in cfg["brands"] if not args.brand or b["domain"] in args.brand]
    settings = dict(cfg.get("scan", {}))
    if args.fast:
        settings.update(whois=False, web_similarity=False)
    now = datetime.fromisoformat(args.when) if args.when else datetime.now(timezone.utc)
    for b in brands:
        t0 = time.time()
        print(f"Scanning {b['name']} ({b['domain']})...", flush=True)
        try:
            if args.fixture:
                original, found = scan_fixture(b["domain"], args.fixture)
            else:
                original, found = scan_domain(b["domain"], settings, b.get("lsh_url"))
        except Exception as e:  # noqa: BLE001 - one bank's failure shouldn't stop the others
            print(f"  FAILED: {type(e).__name__}: {str(e)[:200]}", flush=True)
            failures.append(b["domain"])
            continue
        for rec in found:
            rec["score"], rec["level"], rec["reasons"], rec["tags"] = score(rec, original, now)
        flag_batches(found, now)
        s = db.record_run(con, b["name"], b["domain"], found, cfg.get("alerts", {}).get("baseline_first_run", True),
                          when=args.when, original_ns=(original or {}).get("dns_ns", ""))
        summaries.append(s)
        levels = {lvl: sum(r["level"] == lvl for r in found) for lvl in LEVEL_ORDER}
        recent = len(s["new"])
        note = ("" if not s["baseline"] else
                f" (baseline scan: {recent} registered in the last 30 days" + (" will alert)" if recent else ")"))
        print(f"  {len(found)} registered look-alikes (high {levels['high']}, medium {levels['medium']}), "
              f"{len(s['new'])} new, {len(s['gone'])} gone, {time.time() - t0:.0f}s{note}")
    if failures:
        print(f"{len(failures)} brand(s) failed and were skipped: {', '.join(failures)}")
    return summaries


def cmd_alert(args, cfg, con) -> None:
    floor = cfg.get("alerts", {}).get("min_level", "medium")
    levels = tuple(LEVEL_ORDER[LEVEL_ORDER.index(floor):])
    rows = db.pending_alerts(con, levels)
    sent = alert.send(rows, dry_run=args.dry_run)
    if not args.dry_run:
        db.mark_alerted(con, rows)
    channels = [c for c, on in (("Discord", os.getenv("DISCORD_WEBHOOK_URL")),
                                 ("email", os.getenv("SMTP_HOST") and os.getenv("ALERT_EMAIL_TO"))) if on]
    if args.dry_run or not channels:
        print(f"{len(sent)} alert(s) printed" + ("" if args.dry_run else " (no Discord or email configured)"))
    else:
        print(f"{len(sent)} alert(s) sent to {' and '.join(channels)}")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="hunter", description="Find and rank look-alike domains of bank brands.")
    p.add_argument("command", choices=["scan", "alert", "report", "run", "rescore"])
    p.add_argument("--config", type=Path, default=ROOT / "watchlist.json")
    p.add_argument("--db", type=Path, default=ROOT / "data" / "hunter.db")
    p.add_argument("--out", type=Path, default=ROOT / "docs")
    p.add_argument("--brand", nargs="*", help="Only scan these domains")
    p.add_argument("--fast", action="store_true", help="Skip WHOIS and web similarity (much quicker)")
    p.add_argument("--dry-run", action="store_true", help="Print alerts without sending")
    p.add_argument("--fixture", type=Path, help=argparse.SUPPRESS)  # offline results for tests
    p.add_argument("--when", help=argparse.SUPPRESS)                # fixed timestamp for tests
    args = p.parse_args(argv)

    load_env(ROOT / ".env")
    use_certifi()
    cfg = json.loads(args.config.read_text())
    con = db.connect(args.db)
    if args.command == "rescore":
        n = db.rescore(con, score, flag_batches)
        levels = dict(con.execute("SELECT level, COUNT(*) FROM domains GROUP BY level").fetchall())
        print(f"Rescored {n} look-alikes: high {levels.get('high', 0)}, medium {levels.get('medium', 0)}, "
              f"low {levels.get('low', 0)}")
        print(f"Dashboard: {report.build(con, cfg, args.out)}")
    if args.command in ("scan", "run"):
        cmd_scan(args, cfg, con)
    if args.command in ("alert", "run"):
        cmd_alert(args, cfg, con)
    if args.command in ("report", "run"):
        print(f"Dashboard: {report.build(con, cfg, args.out)}")
    con.close()


if __name__ == "__main__":
    sys.exit(main())
