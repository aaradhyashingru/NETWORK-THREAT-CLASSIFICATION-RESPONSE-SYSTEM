"""Sends alert notifications: always to console, optionally email/Slack."""
import smtplib
from email.mime.text import MIMEText

import requests

import config


def notify(attack_type, src_ip, detail, blocked):
    _console(attack_type, src_ip, detail, blocked)
    if config.SLACK_WEBHOOK_URL:
        _slack(attack_type, src_ip, detail, blocked)
    if config.SMTP_HOST and config.ALERT_EMAIL_TO:
        _email(attack_type, src_ip, detail, blocked)


def _console(attack_type, src_ip, detail, blocked):
    status = "BLOCKED" if blocked else "logged only"
    print(f"[notifier] {attack_type.upper()} from {src_ip} ({status}): {detail}")


def _message(attack_type, src_ip, detail, blocked):
    status = "IP has been blocked." if blocked else "IP was not auto-blocked."
    return (f"NetGuard Alert: {attack_type} detected from {src_ip}.\n"
            f"{status}\nDetail: {detail}")


def _slack(attack_type, src_ip, detail, blocked):
    try:
        requests.post(
            config.SLACK_WEBHOOK_URL,
            json={"text": _message(attack_type, src_ip, detail, blocked)},
            timeout=5,
        )
    except Exception as e:
        print(f"[notifier] Slack send failed: {e}")


def _email(attack_type, src_ip, detail, blocked):
    try:
        msg = MIMEText(_message(attack_type, src_ip, detail, blocked))
        msg["Subject"] = f"NetGuard Alert: {attack_type} from {src_ip}"
        msg["From"] = config.ALERT_EMAIL_FROM or config.SMTP_USER
        msg["To"] = config.ALERT_EMAIL_TO

        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as server:
            server.starttls()
            if config.SMTP_USER:
                server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.sendmail(msg["From"], [config.ALERT_EMAIL_TO], msg.as_string())
    except Exception as e:
        print(f"[notifier] Email send failed: {e}")
