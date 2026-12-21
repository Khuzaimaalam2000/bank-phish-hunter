"""End-to-end test on fictional data: baseline run, then a run with new look-alikes."""
import json
import sqlite3
from pathlib import Path

from hunter.__main__ import main

FIX = Path(__file__).parent / "fixtures"


def run(tmp_path, fixture, when, cmd="run"):
    main([cmd, "--config", str(FIX / "watchlist.json"), "--db", str(tmp_path / "h.db"),
          "--out", str(tmp_path / "docs"), "--fixture", str(FIX / fixture), "--when", when, "--dry-run"])


def test_baseline_then_new(tmp_path, capsys):
    run(tmp_path, "day1.json", "2026-12-18T06:00:00+00:00")
    out = capsys.readouterr().out
    assert "baseline" in out and "0 alert(s)" in out          # first scan never spams alerts

    run(tmp_path, "day2.json", "2026-12-19T06:00:00+00:00")
    out = capsys.readouterr().out
    assert "3 new, 0 gone" in out                              # one missed scan isn't "gone" yet
    alerts = [l for l in out.splitlines() if l.startswith("ALERT")]
    assert any("exarnplebank.test" in l and "HIGH" in l for l in alerts)      # homoglyph, new, mail, 86% similar
    assert any("examplebank-secure-login.test" in l for l in alerts)          # phishing words, new, similar
    assert not any("exampldbank.test" in l for l in alerts)                   # old, no web, no mail: low

    run(tmp_path, "day2.json", "2026-12-20T06:00:00+00:00")
    assert "0 new, 1 gone" in capsys.readouterr().out          # missing twice in a row: gone

    con = sqlite3.connect(tmp_path / "h.db")
    con.row_factory = sqlite3.Row
    rows = {r["domain"]: r for r in con.execute("SELECT * FROM domains")}
    assert rows["exampleban.test"]["status"] == "gone"
    assert "defensive" in json.loads(rows["examplebank.example"]["tags"])        # shares name servers
    assert rows["examplebank.example"]["level"] == "low"

    page = (tmp_path / "docs" / "index.html").read_text()
    assert "exarnplebank.test" in page and "Bank Phishing Hunter" in page


def test_alerts_not_repeated(tmp_path, capsys):
    run(tmp_path, "day1.json", "2026-12-18T06:00:00+00:00")
    main(["scan", "--config", str(FIX / "watchlist.json"), "--db", str(tmp_path / "h.db"),
          "--fixture", str(FIX / "day2.json"), "--when", "2026-12-19T06:00:00+00:00"])
    main(["alert", "--config", str(FIX / "watchlist.json"), "--db", str(tmp_path / "h.db")])  # real send: none configured
    capsys.readouterr()
    main(["alert", "--config", str(FIX / "watchlist.json"), "--db", str(tmp_path / "h.db"), "--dry-run"])
    assert "0 alert(s)" in capsys.readouterr().out


def test_parked_and_brand_protection_score_low():
    from hunter.score import score
    base = {"fuzzer": "insertion", "dns_a": "192.0.2.1", "mx_spy": True, "whois_created": "", "web_similarity": 0,
            "visual_similarity": 0}
    parked = score(base | {"domain": "exampelbank.test", "dns_ns": "ns1.abovedomains.com",
                           "dns_mx": "park-mx.above.com"}, None)
    protected = score(base | {"domain": "exmaplebank.test", "dns_ns": "ns1.markmonitor.com",
                              "dns_mx": "mx.example.net"}, None)
    live = score(base | {"domain": "examplebnk.test", "dns_ns": "ns1.cheaphost.test",
                         "dns_mx": "mail.cheaphost.test"}, None)
    assert parked[1] == "low" and "parked" in parked[3] and "catch-all-mail" in parked[3]
    assert protected[1] == "low" and "defensive" in protected[3]
    assert live[1] == "medium" and live[0] > parked[0]


def test_fresh_parked_domain_not_discounted():
    from datetime import datetime, timezone
    from hunter.score import score
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    rec = {"domain": "examplebánk.test", "fuzzer": "homoglyph", "dns_a": "192.0.2.1", "dns_mx": "mx1.hostinger.com",
           "dns_ns": "byte.dns-parking.com", "mx_spy": True, "web_similarity": 0, "visual_similarity": 0}
    fresh = score(rec | {"whois_created": "2026-12-15"}, None, now)
    old = score(rec | {"whois_created": "2019-01-01"}, None, now)
    assert fresh[0] > old[0] + 25 and "new" in fresh[3]
    assert any("often sit parked" in r for r in fresh[2])


def test_baseline_still_alerts_fresh_registrations(tmp_path, capsys):
    import json as _json
    fixture = tmp_path / "fresh.json"
    data = _json.loads((FIX / "day1.json").read_text())
    data["examplebank.test"].append({"fuzzer": "homoglyph", "domain": "exarnplebank.test", "dns_a": ["203.0.113.9"],
                                     "dns_mx": ["mail.cheaphost.test"], "dns_ns": ["ns1.cheaphost.test"],
                                     "whois_created": "2026-12-16"})
    fixture.write_text(_json.dumps(data))
    main(["run", "--config", str(FIX / "watchlist.json"), "--db", str(tmp_path / "h.db"), "--out",
          str(tmp_path / "docs"), "--fixture", str(fixture), "--when", "2026-12-18T06:00:00+00:00", "--dry-run"])
    out = capsys.readouterr().out
    assert "baseline" in out
    alerts = [l for l in out.splitlines() if l.startswith("ALERT")]
    assert len(alerts) == 1 and "exarnplebank.test" in alerts[0]            # fresh one alerts, old ones stay quiet


def test_batch_of_registrations_is_flagged():
    from datetime import datetime, timezone
    from hunter.score import flag_batches, score
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    base = {"fuzzer": "homoglyph", "dns_a": "", "dns_mx": "", "mx_spy": False, "web_similarity": 0,
            "visual_similarity": 0, "whois_registrar": "BigRegistrar, Inc.", "dns_ns": "ns1.host-a.test"}
    recs = [base | {"domain": "exarnple.test", "whois_created": "2026-12-05"},
            base | {"domain": "examp1e.test", "whois_created": "2026-12-05"},
            base | {"domain": "exampie.test", "whois_created": "2026-12-06", "dns_ns": "ns1.host-b.test"},
            base | {"domain": "lone.test", "whois_created": "2026-11-01", "dns_ns": "ns1.host-c.test"}]
    for r in recs:
        r["score"], r["level"], r["reasons"], r["tags"] = score(r, None, now)
    before = recs[0]["score"]
    assert flag_batches(recs, now) == 3
    assert recs[0]["score"] == before + 15 and "batch" in recs[0]["tags"]
    assert "batch" not in recs[3]["tags"]
