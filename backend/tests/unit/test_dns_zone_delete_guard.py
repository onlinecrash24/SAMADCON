"""The zones the domain itself lives in are not deleted from the console.

A tester asked for creating zones in the console; with that comes deleting
one, which removes every record in it. The route already refused the two
zones the directory maintains. The domain's own zone and its ``_msdcs`` zone
are ordinary zones to the directory — and without them no client finds a
domain controller. Not measured against a domain controller.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.ad import dns
from samadcon.core.errors import InvalidRequest

BASE = "DC=child,DC=example,DC=lan"
ROOT = "DC=example,DC=lan"
ZONES = f"CN=MicrosoftDNS,DC=DomainDnsZones,{BASE}"


class Conn:
    info = SimpleNamespace(
        base_dn=BASE,
        root_domain_dn=ROOT,
        config_dn=f"CN=Configuration,{ROOT}",
        dns_domain="child.example.lan",
    )

    def __init__(self) -> None:
        self.deleted: list[str] = []

    def get(self, dn: str, attrs: Any = None) -> dict[str, Any] | None:
        name = dn.split(",", 1)[0].partition("=")[2]
        return {"objectClass": [b"top", b"dnsZone"], "name": [name.encode()]}

    def delete(self, dn: str, recursive: bool = False) -> None:
        self.deleted.append(dn)


@pytest.fixture(autouse=True)
def _containers(monkeypatch) -> None:
    monkeypatch.setattr(dns, "zone_containers", lambda conn: [("domain", ZONES)])


@pytest.mark.parametrize(
    "name",
    [
        "child.example.lan",
        "CHILD.Example.LAN",
        "_msdcs.child.example.lan",
        "example.lan",
        "_msdcs.example.lan",
    ],
)
def test_the_domain_s_own_zones_are_not_deleted(name: str) -> None:
    conn = Conn()
    with pytest.raises(InvalidRequest) as refused:
        dns.delete_zone(conn, f"DC={name},{ZONES}")  # type: ignore[arg-type]
    assert refused.value.code == "domain_zone"
    assert conn.deleted == []


@pytest.mark.parametrize("name", ["lab.test", "200.168.192.in-addr.arpa", "sub.child.example.lan"])
def test_any_other_zone_is_deleted(name: str) -> None:
    conn = Conn()
    dns.delete_zone(conn, f"DC={name},{ZONES}")  # type: ignore[arg-type]
    assert conn.deleted == [f"DC={name},{ZONES}"]
