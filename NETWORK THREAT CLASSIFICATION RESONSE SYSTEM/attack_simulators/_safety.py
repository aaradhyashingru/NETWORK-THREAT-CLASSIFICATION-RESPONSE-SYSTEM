"""Shared guard for every simulator script.

SAFETY: these scripts exist only to generate attack traffic against your
own local lab (the NetGuard webapp on localhost, or your own loopback/LAN
test interface). They refuse to run against any other host.
"""
import ipaddress
import socket
import sys

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


def assert_safe_target(host):
    resolved = host
    try:
        resolved = socket.gethostbyname(host)
    except socket.gaierror:
        pass

    if host in ALLOWED_HOSTS or resolved in ALLOWED_HOSTS:
        return

    try:
        ip = ipaddress.ip_address(resolved)
        if ip.is_loopback:
            return
    except ValueError:
        pass

    print(f"REFUSING to run: target '{host}' is not localhost/loopback.\n"
          f"These simulators are only for attacking your own local NetGuard "
          f"lab -- never point them at a system you don't own or control.")
    sys.exit(1)
