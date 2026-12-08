"""Editing and deleting a record act on the node the list showed (A-13).

Reported by Rowie against 0.6.36. A name typed into the "new record" dialog
is tidied up: ``www.example.lan`` in zone ``example.lan`` means the node
``www``. Edit and delete sent the name of a node that *already exists*
through the same tidying — so a node literally called ``www.example.lan``
(which answers for ``www.example.lan.example.lan``) could not be touched at
all: every edit and every delete landed on the real ``www`` beside it.

Whoever may create a node in the zone can plant such a decoy with the same
address as the real one, and the administrator who clears it away deletes
the real record instead. An existing node is therefore addressed by exactly
the name the list gave, and only a new one is tidied.
"""

from __future__ import annotations

from typing import Any

import pytest

from samadcon.ad import dns, dnsrecords
from samadcon.core.errors import InvalidRequest

ZONE = "example.lan"
ZONE_DN = "DC=example.lan,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=lan"
REAL = f"DC=www,{ZONE_DN}"
DECOY = f"DC=www.example.lan,{ZONE_DN}"
APEX = f"DC=@,{ZONE_DN}"
NAMED_LIKE_THE_ZONE = f"DC=example.lan,{ZONE_DN}"
ADDRESS = {"address": "192.0.2.10"}


def _packed(address: str) -> bytes:
    return f"A {address}".encode()


class Directory:
    """Nodes by DN, each with the packed records it holds."""

    def __init__(self, nodes: dict[str, list[bytes]]) -> None:
        self.nodes = {dn.lower(): list(records) for dn, records in nodes.items()}

    def get(self, dn: str, attrs: Any = None) -> dict[str, Any] | None:
        records = self.nodes.get(dn.lower())
        return None if records is None else {"dnsRecord": list(records)}

    def delete(self, dn: str, recursive: bool = False) -> None:
        del self.nodes[dn.lower()]

    def records(self, dn: str) -> list[bytes] | None:
        return self.nodes.get(dn.lower())


@pytest.fixture
def directory(monkeypatch: pytest.MonkeyPatch) -> Directory:
    """The real ``www`` and a decoy beside it, with the same address."""
    held = Directory(
        {
            REAL: [_packed("192.0.2.10")],
            DECOY: [_packed("192.0.2.10")],
            APEX: [_packed("192.0.2.10")],
            NAMED_LIKE_THE_ZONE: [_packed("192.0.2.10")],
        }
    )

    def decode(raw: bytes) -> dict[str, Any]:
        kind, address = raw.decode().split(" ")
        return {"type": kind, "data": {"address": address}, "tombstone": False}

    def encode(kind: str, data: dict[str, Any], *, ttl: int, serial: int = 1) -> bytes:
        return f"{kind} {data['address']}".encode()

    def write(conn: Directory, dn: str, packed: list[bytes]) -> None:
        conn.nodes[dn.lower()] = list(packed)

    monkeypatch.setattr(dnsrecords, "decode", decode)
    monkeypatch.setattr(dnsrecords, "encode", encode)
    monkeypatch.setattr(dns, "_write_node_records", write)
    monkeypatch.setattr(dns, "advance_zone_serial", lambda conn, zone_dn: 2)
    return held


def _delete(directory: Directory, name: str) -> dict[str, Any]:
    return dns.delete_record(
        directory, ZONE_DN, zone_name=ZONE, name=name, record_type="A", data=ADDRESS
    )


def _update(directory: Directory, name: str) -> dict[str, Any]:
    return dns.update_record(
        directory,
        ZONE_DN,
        zone_name=ZONE,
        name=name,
        record_type="A",
        old_data=ADDRESS,
        data={"address": "192.0.2.99"},
    )


def test_deleting_the_decoy_leaves_the_real_node_alone(directory: Directory) -> None:
    result = _delete(directory, "www.example.lan")

    assert directory.records(REAL) == [_packed("192.0.2.10")]
    assert directory.records(DECOY) is None
    assert result["node_deleted"] is True
    # The name it reports is the one the decoy really answers for.
    assert result["name"] == "www.example.lan.example.lan"


def test_editing_the_decoy_leaves_the_real_node_alone(directory: Directory) -> None:
    result = _update(directory, "www.example.lan")

    assert directory.records(REAL) == [_packed("192.0.2.10")]
    assert directory.records(DECOY) == [_packed("192.0.2.99")]
    assert result["dn"].lower() == DECOY.lower()


def test_a_node_named_like_the_zone_is_not_the_zone_itself(directory: Directory) -> None:
    _delete(directory, "example.lan")

    assert directory.records(APEX) == [_packed("192.0.2.10")]
    assert directory.records(NAMED_LIKE_THE_ZONE) is None


def test_the_real_node_and_the_zone_itself_are_still_reached(directory: Directory) -> None:
    _delete(directory, "www")
    _update(directory, "@")

    assert directory.records(REAL) is None
    assert directory.records(APEX) == [_packed("192.0.2.99")]
    assert directory.records(DECOY) == [_packed("192.0.2.10")]


@pytest.mark.parametrize("name", ["", "   "])
def test_an_existing_node_needs_its_name(directory: Directory, name: str) -> None:
    """Creating treats an empty name as the zone; deleting must not guess."""
    with pytest.raises(InvalidRequest) as refused:
        _delete(directory, name)
    assert refused.value.code == "missing_record_name"
    assert directory.records(APEX) == [_packed("192.0.2.10")]


def test_a_new_record_is_still_tidied(directory: Directory, monkeypatch: pytest.MonkeyPatch) -> None:
    """``ftp.example.lan`` typed into the dialog is the node ``ftp``."""
    import sys
    import types

    class Message(dict):
        dn: Any = None

    fake = types.SimpleNamespace(
        Message=Message,
        Dn=lambda samdb, dn: dn,
        MessageElement=lambda value, flag, name: value,
        FLAG_MOD_ADD=1,
    )
    monkeypatch.setitem(sys.modules, "ldb", fake)
    directory.samdb = None  # type: ignore[attr-defined]
    added: list[str] = []
    directory.add = lambda message: added.append(message.dn)  # type: ignore[attr-defined]

    dns.create_record(
        directory, ZONE_DN, zone_name=ZONE, name="ftp.example.lan", record_type="A", data=ADDRESS
    )

    assert added == [f"DC=ftp,{ZONE_DN}"]
