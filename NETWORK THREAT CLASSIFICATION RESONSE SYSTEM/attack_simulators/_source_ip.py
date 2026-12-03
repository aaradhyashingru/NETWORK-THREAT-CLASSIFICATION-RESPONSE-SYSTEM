"""Gives the attack simulators a distinct source IP from your browser's.

Windows (like Linux) treats the entire 127.0.0.0/8 block as loopback, not
just 127.0.0.1, so a script can bind its outbound connections to e.g.
127.0.0.2 and the server sees that as the request's source IP -- all
still 100% local, no network exposure involved.

This matters because ShopNest and the simulators otherwise run from the
same machine: without this, NetGuard blocking "the attacker" also blocks
your own browser (both show up as 127.0.0.1). With the simulators
sourced from ATTACKER_IP instead, blocking the attacker leaves your
real browsing on 127.0.0.1 completely unaffected -- which is the whole
point of the demo (attacker blocked, legitimate traffic keeps working).
"""
import requests
from requests.adapters import HTTPAdapter

ATTACKER_IP = "127.0.0.2"


class _SourceIPAdapter(HTTPAdapter):
    def __init__(self, source_ip, **kwargs):
        self.source_ip = source_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["source_address"] = (self.source_ip, 0)
        return super().init_poolmanager(*args, **kwargs)


def session_from(source_ip=ATTACKER_IP):
    """A requests.Session whose outbound connections appear to originate
    from source_ip instead of the OS's default loopback address."""
    session = requests.Session()
    session.mount("http://", _SourceIPAdapter(source_ip))
    return session
