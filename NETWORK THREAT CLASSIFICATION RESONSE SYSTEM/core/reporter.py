"""Periodically writes a markdown summary report of recent attack activity
into reports/. Runs standalone (own scheduler loop) or can be imported and
driven by the dashboard process.

Run with:  python -m core.reporter
"""
import time
from datetime import datetime

from apscheduler.schedulers.background import BackgroundScheduler

import config
from core import db


def generate_report():
    since_ts = time.time() - config.REPORT_INTERVAL_MINUTES * 60
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    counts = db.alert_counts_by_type(since_ts)
    top_ips = db.top_attacker_ips(since_ts)
    active_blocks = db.list_active_blocks()

    lines = [
        f"# NetGuard Threat Report",
        f"",
        f"Generated: {now}",
        f"Window: last {config.REPORT_INTERVAL_MINUTES} minutes",
        f"",
        f"## Alerts by attack type",
        f"",
    ]
    if counts:
        lines.append("| Attack type | Count |")
        lines.append("|---|---|")
        for row in counts:
            lines.append(f"| {row['attack_type']} | {row['count']} |")
    else:
        lines.append("No alerts in this window.")

    lines += ["", "## Top attacker IPs", ""]
    if top_ips:
        lines.append("| Source IP | Alert count |")
        lines.append("|---|---|")
        for row in top_ips:
            lines.append(f"| {row['src_ip']} | {row['count']} |")
    else:
        lines.append("No attacker IPs recorded in this window.")

    lines += ["", "## Currently blocked IPs", ""]
    if active_blocks:
        lines.append("| IP | Reason | Expires |")
        lines.append("|---|---|---|")
        for b in active_blocks:
            expires = datetime.fromtimestamp(b["expires_at"]).strftime("%H:%M:%S")
            lines.append(f"| {b['ip']} | {b['reason']} | {expires} |")
    else:
        lines.append("No IPs currently blocked.")

    report_text = "\n".join(lines) + "\n"

    filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    path = config.REPORTS_DIR / filename
    path.write_text(report_text, encoding="utf-8")
    print(f"[reporter] wrote {path}")
    return path


def main():
    db.init_db()
    generate_report()  # one immediately on startup
    scheduler = BackgroundScheduler()
    scheduler.add_job(generate_report, "interval", minutes=config.REPORT_INTERVAL_MINUTES)
    scheduler.start()
    print(f"[reporter] scheduled every {config.REPORT_INTERVAL_MINUTES} minutes")
    try:
        while True:
            time.sleep(3600)
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()


if __name__ == "__main__":
    main()
