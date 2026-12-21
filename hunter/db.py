"""SQLite history of every scan, so new registrations can be spotted between runs."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    brand TEXT NOT NULL,
    domain TEXT NOT NULL,
    started_at TEXT NOT NULL,
    registered INTEGER NOT NULL,
    new INTEGER NOT NULL,
    gone INTEGER NOT NULL,
    baseline INTEGER NOT NULL DEFAULT 0,
    original_ns TEXT
);
CREATE TABLE IF NOT EXISTS domains (
    brand TEXT NOT NULL,
    domain TEXT NOT NULL,
    fuzzer TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    first_run INTEGER NOT NULL,
    last_run INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',      -- active | gone
    dns_a TEXT, dns_mx TEXT, dns_ns TEXT, mx_spy INTEGER,
    whois_created TEXT, whois_registrar TEXT,
    web_similarity INTEGER, visual_similarity INTEGER,
    score INTEGER, level TEXT, reasons TEXT, tags TEXT,
    alerted INTEGER NOT NULL DEFAULT 0,
    missed INTEGER NOT NULL DEFAULT 0,          -- consecutive scans the domain was not found
    PRIMARY KEY (brand, domain)
);
"""


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    # upgrade databases created by earlier versions
    for table, column in (("runs", "original_ns TEXT"), ("domains", "tags TEXT"),
                          ("domains", "missed INTEGER NOT NULL DEFAULT 0")):
        cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        if column.split()[0] not in cols:
            con.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
    return con


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def record_run(con: sqlite3.Connection, brand: str, domain: str, scored: list[dict],
               baseline_first_run: bool = True, when: str | None = None, original_ns: str = "") -> dict:
    """Upsert this run's look-alikes. Returns a summary including which domains are new."""
    when = when or now_iso()
    first_ever = con.execute("SELECT COUNT(*) FROM runs WHERE domain = ?", (domain,)).fetchone()[0] == 0
    baseline = first_ever and baseline_first_run
    cur = con.execute(
        "INSERT INTO runs (brand, domain, started_at, registered, new, gone, baseline, original_ns) VALUES (?,?,?,?,?,?,?,?)",
        (brand, domain, when, len(scored), 0, 0, int(baseline), original_ns))
    run_id = cur.lastrowid

    known = {r["domain"] for r in con.execute("SELECT domain FROM domains WHERE brand = ?", (domain,))}
    seen, new = set(), []
    for d in scored:
        seen.add(d["domain"])
        values = (d["fuzzer"], when, run_id, d["dns_a"], d["dns_mx"], d["dns_ns"], int(d["mx_spy"]),
                  d["whois_created"], d["whois_registrar"], d["web_similarity"], d["visual_similarity"],
                  d["score"], d["level"], json.dumps(d["reasons"]), json.dumps(d["tags"]))
        if d["domain"] in known:
            con.execute("""UPDATE domains SET fuzzer=?, last_seen=?, last_run=?, status='active', missed=0,
                           dns_a=?, dns_mx=?, dns_ns=?, mx_spy=?, whois_created=?, whois_registrar=?,
                           web_similarity=?, visual_similarity=?, score=?, level=?, reasons=?, tags=?
                           WHERE brand=? AND domain=?""", values + (domain, d["domain"]))
        else:
            con.execute("""INSERT INTO domains (fuzzer, first_seen, first_run, last_seen, last_run,
                           dns_a, dns_mx, dns_ns, mx_spy, whois_created, whois_registrar,
                           web_similarity, visual_similarity, score, level, reasons, tags, alerted, brand, domain)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (d["fuzzer"], when, run_id) + values[1:] + (int(baseline and "new" not in d["tags"]), domain, d["domain"]))
            new.append(d)
    # DNS answers flicker, so a domain only counts as gone after two scans in a row without it
    gone = []
    for g in known - seen:
        con.execute("UPDATE domains SET missed = missed + 1 WHERE brand=? AND domain=?", (domain, g))
        if con.execute("SELECT missed FROM domains WHERE brand=? AND domain=?", (domain, g)).fetchone()[0] >= 2:
            if con.execute("SELECT status FROM domains WHERE brand=? AND domain=?", (domain, g)).fetchone()[0] != "gone":
                gone.append(g)
            con.execute("UPDATE domains SET status='gone' WHERE brand=? AND domain=?", (domain, g))
    con.execute("UPDATE runs SET new=?, gone=? WHERE id=?", (0 if baseline else len(new), len(gone), run_id))
    con.commit()
    fresh = [d for d in new if "new" in d["tags"]]
    return {"run_id": run_id, "brand": brand, "domain": domain, "registered": len(scored),
            "new": fresh if baseline else new, "gone": sorted(gone), "baseline": baseline}


def pending_alerts(con: sqlite3.Connection, levels: tuple[str, ...]) -> list[sqlite3.Row]:
    marks = ",".join("?" * len(levels))
    return con.execute(f"""SELECT d.*, r.brand AS brand_name FROM domains d
                           JOIN runs r ON r.id = d.first_run
                           WHERE d.alerted = 0 AND d.status = 'active' AND d.level IN ({marks})
                           ORDER BY d.score DESC""", levels).fetchall()


def mark_alerted(con: sqlite3.Connection, rows) -> None:
    con.executemany("UPDATE domains SET alerted = 1 WHERE brand = ? AND domain = ?",
                    [(r["brand"], r["domain"]) for r in rows])
    con.commit()


def rescore(con: sqlite3.Connection, score_fn, batch_fn=None) -> int:
    """Recompute scores for stored look-alikes (after changing the scoring rules), without rescanning."""
    originals = {}
    for r in con.execute("SELECT domain, original_ns FROM runs ORDER BY id"):
        originals[r["domain"]] = {"dns_ns": r["original_ns"] or ""}
    rows = con.execute("SELECT * FROM domains").fetchall()
    by_brand: dict[str, list[dict]] = {}
    for r in rows:
        rec = dict(r)
        rec["mx_spy"] = bool(rec["mx_spy"])
        rec["score"], rec["level"], rec["reasons"], rec["tags"] = score_fn(rec, originals.get(r["brand"]))
        by_brand.setdefault(r["brand"], []).append(rec)
    for recs in by_brand.values():
        if batch_fn:
            batch_fn([r for r in recs if r["status"] == "active"])
        for rec in recs:
            con.execute("UPDATE domains SET score=?, level=?, reasons=?, tags=? WHERE brand=? AND domain=?",
                        (rec["score"], rec["level"], json.dumps(rec["reasons"]), json.dumps(rec["tags"]),
                         rec["brand"], rec["domain"]))
    con.commit()
    return len(rows)
