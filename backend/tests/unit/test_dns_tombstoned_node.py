"""A record added to a tombstoned name is served.

When the last record of a name is deleted, Samba does not remove the dnsNode
right away: it replaces the records with a single tombstone record (type 0)
and sets ``dNSTombstoned`` to TRUE, and its DNS server skips every node marked
that way. Adding a record to such a node therefore has to bring it back the
way Samba does in ``dns_common_replace()``: drop the tombstone record and set
``dNSTombstoned`` to FALSE in the same change. SAMADCON only appended the new
record, so the name kept answering NXDOMAIN although the list showed it.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from samadcon.ad import dns, dnsrecords

ZONE = "example.lan"
ZONE_DN = "DC=example.lan,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=lan"
NODE = f"DC=www,{ZONE_DN}"
TOMBSTONE = b"TOMBSTONE -"


def _packed(address: str) -> bytes:
    return f"A {address}".encode()


class Directory:
    """One node, and every modify message sent to it."""

    samdb = None

    def __init__(self, records: list[bytes], *, tombstoned: bool) -> None:
        self.records = list(records)
        self.tombstoned = tombstoned
        self.modified: list[dict[str, Any]] = []

    def get(self, dn: str, attrs: Any = None) -> dict[str, Any] | None:
        if dn.lower() != NODE.lower():
            return None
        return {
            "dnsRecord": list(self.records),
            "dNSTombstoned": [b"TRUE" if self.tombstoned else b"FALSE"],
        }

    def modify(self, message: dict[str, Any]) -> None:
        self.modified.append(dict(message))
        self.records = list(message["dnsRecord"][0])
        if "dNSTombstoned" in message:
            self.tombstoned = message["dNSTombstoned"][0] == ["TRUE"]


@pytest.fixture(autouse=True)
def fakes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Records as plain text and ldb as a recorder; neither needs Samba."""

    class Message(dict):
        dn: Any = None

    def element(value: Any, flag: int, name: str) -> tuple[list[Any], int, str]:
        return (list(value) if isinstance(value, list) else [value], flag, name)

    monkeypatch.setitem(
        sys.modules,
        "ldb",
        types.SimpleNamespace(
            Message=Message,
            Dn=lambda samdb, dn: dn,
            MessageElement=element,
            FLAG_MOD_ADD=1,
            FLAG_MOD_REPLACE=2,
        ),
    )

    def decode(raw: bytes) -> dict[str, Any]:
        kind, address = raw.decode().split(" ")
        return {"type": kind, "data": {"address": address}, "tombstone": kind == "TOMBSTONE"}

    def encode(kind: str, data: dict[str, Any], *, ttl: int, serial: int = 1) -> bytes:
        return f"{kind} {data['address']}".encode()

    monkeypatch.setattr(dnsrecords, "decode", decode)
    monkeypatch.setattr(dnsrecords, "encode", encode)
    monkeypatch.setattr(dns, "advance_zone_serial", lambda conn, zone_dn: 2)


def _create(directory: Directory) -> None:
    dns.create_record(
        directory,
        ZONE_DN,
        zone_name=ZONE,
        name="www",
        record_type="A",
        data={"address": "192.0.2.10"},
    )


def test_adding_a_record_to_a_tombstoned_node_brings_it_back() -> None:
    directory = Directory([TOMBSTONE], tombstoned=True)

    _create(directory)

    assert directory.records == [_packed("192.0.2.10")]
    assert directory.tombstoned is False
    # One change, as Samba makes it: a node with live records that is still
    # marked tombstoned in between would be skipped by the DNS server.
    assert len(directory.modified) == 1
    assert directory.modified[0]["dNSTombstoned"] == (["FALSE"], 2, "dNSTombstoned")


def test_editing_a_record_on_a_node_left_tombstoned_brings_it_back() -> None:
    """A node an earlier version appended to still carries the tombstone."""
    directory = Directory([TOMBSTONE, _packed("192.0.2.10")], tombstoned=True)

    dns.update_record(
        directory,
        ZONE_DN,
        zone_name=ZONE,
        name="www",
        record_type="A",
        old_data={"address": "192.0.2.10"},
        data={"address": "192.0.2.99"},
    )

    assert directory.records == [_packed("192.0.2.99")]
    assert directory.tombstoned is False


def test_a_live_node_is_written_as_before() -> None:
    directory = Directory([_packed("192.0.2.20")], tombstoned=False)

    _create(directory)

    assert directory.records == [_packed("192.0.2.20"), _packed("192.0.2.10")]
    assert "dNSTombstoned" not in directory.modified[0]
