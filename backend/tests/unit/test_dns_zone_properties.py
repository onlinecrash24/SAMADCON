"""A new zone carries the properties ``samba-tool dns zonecreate`` gives it.

Measured on zmb-ad (Samba 4.22.11) on 2026-12-11: a zone the console created
had no ``dNSProperty`` at all, the one from ``samba-tool`` had seven values.
Samba's DNS answered for both. The values below are the ones read from the
``samba-tool`` zone with ``ldbsearch --show-binary``.
"""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.ad import dns, dnsrecords

BASE = "DC=example,DC=lan"
ZONES = f"CN=MicrosoftDNS,DC=DomainDnsZones,{BASE}"

# (id, value), in the order samba-tool wrote them.
MEASURED = (
    (1, 1),  # DSPROPERTY_ZONE_TYPE: DNS_ZONE_TYPE_PRIMARY
    (2, 2),  # DSPROPERTY_ZONE_ALLOW_UPDATE: DNS_ZONE_UPDATE_SECURE
    (8, 0),  # DSPROPERTY_ZONE_SECURE_TIME
    (16, 168),  # DSPROPERTY_ZONE_NOREFRESH_INTERVAL, hours
    (32, 168),  # DSPROPERTY_ZONE_REFRESH_INTERVAL, hours
    (64, 0),  # DSPROPERTY_ZONE_AGING_STATE: off
    (18, 0),  # DSPROPERTY_ZONE_AGING_ENABLED_TIME
)


class Message(dict):
    dn: Any = None


def _element(values: Any, flags: int, name: str) -> list[Any]:
    return list(values) if isinstance(values, (list, tuple)) else [values]


def fake_ldb() -> types.ModuleType:
    module = types.ModuleType("ldb")
    module.FLAG_MOD_ADD = 1  # type: ignore[attr-defined]
    module.Message = Message  # type: ignore[attr-defined]
    module.Dn = lambda samdb, text: text  # type: ignore[attr-defined]
    module.MessageElement = _element  # type: ignore[attr-defined]
    return module


class DnsProperty:
    def __init__(self) -> None:
        self.version = 0
        self.id = 0
        self.data: Any = None

    def __setattr__(self, name: str, value: Any) -> None:
        # The real binding picks the union member by the id it has when the
        # data is assigned, so the id has to come first.
        if name == "data" and value is not None and not self.id:
            raise AssertionError("data assigned before id")
        super().__setattr__(name, value)


@pytest.fixture
def samba(monkeypatch) -> None:
    dnsp = types.SimpleNamespace(DnsProperty=DnsProperty)
    dcerpc = types.ModuleType("samba.dcerpc")
    dcerpc.dnsp = dnsp  # type: ignore[attr-defined]
    ndr = types.ModuleType("samba.ndr")
    ndr.ndr_pack = lambda p: f"{p.version}:{p.id}:{p.data}".encode()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ldb", fake_ldb())
    monkeypatch.setitem(sys.modules, "samba", types.ModuleType("samba"))
    monkeypatch.setitem(sys.modules, "samba.dcerpc", dcerpc)
    monkeypatch.setitem(sys.modules, "samba.ndr", ndr)
    monkeypatch.setattr(dnsrecords, "encode_soa", lambda **kwargs: b"soa")
    monkeypatch.setattr(dnsrecords, "encode", lambda *args, **kwargs: b"ns")


class Conn:
    samdb = None
    info = SimpleNamespace(
        base_dn=BASE,
        root_domain_dn=BASE,
        dns_domain="example.lan",
        dc_hostname="dc1.example.lan",
    )

    def __init__(self) -> None:
        self.added: list[Message] = []

    def exists(self, dn: str) -> bool:
        return False

    def add(self, message: Message) -> None:
        self.added.append(message)


def test_the_properties_are_the_measured_ones() -> None:
    assert dnsrecords.ZONE_PROPERTIES == MEASURED


def test_each_property_is_packed_with_version_one(samba) -> None:
    assert dnsrecords.encode_zone_properties() == [
        f"1:{ident}:{value}".encode() for ident, value in MEASURED
    ]


def test_a_new_zone_is_written_with_its_properties(samba) -> None:
    conn = Conn()
    dns.create_zone(conn, "lab.test")  # type: ignore[arg-type]

    zone, apex = conn.added
    assert zone.dn == f"DC=lab.test,{ZONES}"
    # In the same add as the zone itself: a zone is never left without them.
    assert zone["dNSProperty"] == dnsrecords.encode_zone_properties()
    assert len(zone["dNSProperty"]) == 7
    assert apex["dnsRecord"] == [b"soa", b"ns"]
