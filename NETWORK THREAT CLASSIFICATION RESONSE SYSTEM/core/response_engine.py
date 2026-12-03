"""Preventive action: blocks offending IPs.

Always blocks at the application level (blocked_ips table, enforced by the
webapp's before_request hook). Optionally also adds a real Windows Firewall
rule via netsh when ENABLE_FIREWALL_BLOCK=true in .env -- off by default
since it needs admin and mutates real OS state.
"""
import subprocess

import config
from core import db

NEVER_BLOCK = {"benign", "normal"}


def handle_detection(attack_type, src_ip, detail=""):
    if not src_ip or attack_type in NEVER_BLOCK:
        return False

    db.block_ip(src_ip, reason=f"{attack_type}: {detail}"[:200],
                duration_seconds=config.BLOCK_DURATION_SECONDS)

    if config.ENABLE_FIREWALL_BLOCK:
        _add_windows_firewall_block(src_ip)

    return True


def unblock(ip):
    db.unblock_ip(ip)
    if config.ENABLE_FIREWALL_BLOCK:
        _remove_windows_firewall_block(ip)


def _add_windows_firewall_block(ip):
    rule_name = f"NetGuard-Block-{ip}"
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={rule_name}", "dir=in", "action=block",
             f"remoteip={ip}"],
            check=False, capture_output=True, timeout=10, text=True,
        )
        if result.returncode != 0:
            print(f"[response_engine] firewall block FAILED for {ip} "
                  f"(exit {result.returncode}): {result.stdout.strip() or result.stderr.strip()} "
                  f"-- is this process running as Administrator?")
    except Exception as e:
        print(f"[response_engine] firewall block failed for {ip}: {e}")


def _remove_windows_firewall_block(ip):
    rule_name = f"NetGuard-Block-{ip}"
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule",
             f"name={rule_name}"],
            check=False, capture_output=True, timeout=10, text=True,
        )
        if result.returncode != 0:
            print(f"[response_engine] firewall unblock FAILED for {ip} "
                  f"(exit {result.returncode}): {result.stdout.strip() or result.stderr.strip()}")
    except Exception as e:
        print(f"[response_engine] firewall unblock failed for {ip}: {e}")
