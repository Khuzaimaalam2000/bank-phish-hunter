"""Send alerts for newly registered look-alikes: Discord webhook and/or email.

Configure with environment variables (or a .env file):
  DISCORD_WEBHOOK_URL
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, ALERT_EMAIL_TO
With neither set, alerts are printed only.
"""
from __future__ import annotations

import json
import os
import smtplib
import urllib.request
from email.message import EmailMessage


def shown(domain: str) -> str:
    """Internationalized domains as a victim would see them, with the real (punycode) name after."""
    if "xn--" not in domain:
        return domain
    try:
        return f"{domain.encode('ascii').decode('idna')} [{domain}]"
    except UnicodeError:
        return domain


def format_lines(rows) -> list[str]:
    lines = []
    for r in rows:
        reasons = json.loads(r["reasons"])
        top = "; ".join(x.split(" ", 1)[1] for x in reasons if not x.startswith("-"))
        if len(top) > 400:
            top = top[:400].rsplit(";", 1)[0] + "; ..."
        lines.append(f"[{r['level'].upper()} {r['score']}] {shown(r['domain'])} (look-alike of {r['brand_name']}, "
                     f"{r['fuzzer']}): {top or 'registered'}")
    return lines


def to_discord(webhook: str, lines: list[str]) -> None:
    for i in range(0, len(lines), 15):  # Discord messages max out at 2,000 characters
        body = "**New look-alike domains**\n" + "\n".join(f"• {l}" for l in lines[i:i + 15])
        req = urllib.request.Request(webhook, data=json.dumps({"content": body[:1990]}).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "bank-phish-hunter"})
        urllib.request.urlopen(req, timeout=20).read()


def to_email(lines: list[str]) -> None:
    msg = EmailMessage()
    msg["Subject"] = f"[phish-hunter] {len(lines)} new look-alike domain(s)"
    msg["From"] = os.environ["SMTP_USER"]
    msg["To"] = os.environ["ALERT_EMAIL_TO"]
    msg.set_content("\n".join(lines) + "\n\nScores are heuristics from public DNS data, not a verdict.")
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", 587)), timeout=30) as s:
        s.starttls()
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        s.send_message(msg)


def send(rows, dry_run: bool = False) -> list[str]:
    lines = format_lines(rows)
    if not lines:
        return lines
    for l in lines:
        print("ALERT", l)
    if dry_run:
        return lines
    if os.getenv("DISCORD_WEBHOOK_URL"):
        to_discord(os.environ["DISCORD_WEBHOOK_URL"], lines)
    if os.getenv("SMTP_HOST") and os.getenv("ALERT_EMAIL_TO"):
        to_email(lines)
    return lines
