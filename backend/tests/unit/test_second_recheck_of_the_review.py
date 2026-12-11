"""What Rowie's second re-check (DEV 7d4ce5c) found, one section each.

A-4   audit.csv with a broken byte is still read
A-6   a copy writes the name that was checked, and GPT.INI's writer refuses
      a line break itself
R-3   a sign-in attempt adds nothing to a pinned realm
R-2   an address a sign-in succeeded through is not pushed out by ones
      that were only named
R-1   a realm a sign-in succeeded in does not make room for ones that were
      only named
A-15  a zone whose name the directory does not give is not deleted

R-1 and R-2 came with the fix for N-1 in the first re-check. None of these
was measured against a domain controller.
"""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.ad import dns
from samadcon.ad.target import ConnectionTarget
from samadcon.auth import kerberos, krb5conf
from samadcon.auth.krb5conf import Krb5Configuration
from samadcon.core.errors import AuthenticationError, InvalidRequest
from samadcon.gpo import audit_csv, container, sysvol, transfer

BASE = "DC=example,DC=lan"
ZONES = f"CN=MicrosoftDNS,DC=DomainDnsZones,{BASE}"
BREAKS = ["\n", "\r", "\x00", "\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c"]
MAX_REALMS = Krb5Configuration.MAX_REALMS
MAX_KDCS = Krb5Configuration.MAX_KDCS

# --- A-4 ------------------------------------------------------------------


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
def test_an_audit_csv_with_a_broken_byte_is_still_read(bom: bytes) -> None:
    """The file was decoded strictly, and neither reading nor writing the
    audit policy catches what that raises."""
    raw = bom + b"Machine Name,Policy Target\r\n,System\xff\r\n"

    parsed = audit_csv.parse(raw)

    assert parsed.header == ["Machine Name", "Policy Target"]
    assert len(parsed.rows) == 1


# --- A-6 ------------------------------------------------------------------


@pytest.mark.parametrize("char", BREAKS)
@pytest.mark.parametrize("where", ["{char}Version=0", "Office{char}Version=0"])
def test_the_writer_of_gpt_ini_refuses_a_line_break(char: str, where: str) -> None:
    """Whatever a caller checked or did not: the name is one line of the file."""
    with pytest.raises(InvalidRequest) as refused:
        sysvol.format_gpt_ini(3, where.format(char=char))
    assert refused.value.code == "unsafe_gpo_name"


def test_an_ordinary_name_is_written_as_before() -> None:
    assert sysvol.format_gpt_ini(3, "Office") == b"[General]\r\nVersion=3\r\ndisplayName=Office\r\n"
    assert sysvol.format_gpt_ini(0) == b"[General]\r\nVersion=0\r\n"


def test_a_copy_writes_the_name_that_was_checked(monkeypatch) -> None:
    """Creating trims the name and checks what is left; the copy then wrote
    the untrimmed one, and a line break at its start came through."""
    source = {
        "guid": "{A}",
        "path": "",
        "version": 3,
        "flags": 0,
        "machine_extensions": None,
        "user_extensions": None,
    }
    seen: dict[str, Any] = {}

    def create(conn: Any, name: str) -> dict[str, Any]:
        seen["created"] = name
        return {"dn": f"CN={{B}},CN=Policies,CN=System,{BASE}", "guid": "{B}"}

    def write_version(conn: Any, gpo: Any, version: int, name: str) -> None:
        seen["written"] = name

    monkeypatch.setattr(container, "get_gpo", lambda conn, dn: source)
    monkeypatch.setattr(container, "create_gpo", create)
    monkeypatch.setattr(transfer, "_write_version", write_version)
    conn = SimpleNamespace(modify_attributes=lambda dn, changes: None)

    transfer.copy_gpo(conn, "CN={A}", "\nVersion=0")  # type: ignore[arg-type]

    assert seen["written"] == "Version=0"
    assert seen["created"] == "Version=0"


# --- R-3 ------------------------------------------------------------------


def test_a_sign_in_attempt_adds_nothing_to_a_pinned_realm(tmp_path) -> None:
    """``ensure_realm`` had a branch that merged new addresses into a pinned
    realm; an attempt that asked "is it pinned?" just before the pin got
    its typed address in through it."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.pin("LAB.TEST", ("dc1.lab.test",))

    config.ensure_realm("LAB.TEST", ("kdc.example.invalid",))

    assert config.pinned("LAB.TEST") == ("dc1.lab.test",)
    assert "kdc.example.invalid" not in config.render()


# --- R-2 ------------------------------------------------------------------


def _kdcs(config: Krb5Configuration) -> list[str]:
    return [
        line.split("=", 1)[1].strip()
        for line in config.render().splitlines()
        if line.startswith("        kdc = ")
    ]


def test_an_address_that_worked_is_not_pushed_out_by_named_ones(tmp_path) -> None:
    """Sixteen attempts with made-up addresses left a learned realm with a
    KDC list of the caller's choosing and without its real domain controller."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.ensure_realm("OTHER.LAN", ("192.0.2.1",))
    config.confirm("OTHER.LAN", ("192.0.2.1",))

    for index in range(MAX_KDCS + 4):
        config.ensure_realm("OTHER.LAN", (f"10.0.0.{index}",))

    kdcs = _kdcs(config)
    assert kdcs[0] == "192.0.2.1"  # and asked first
    assert len(kdcs) == MAX_KDCS
    assert kdcs[-1] == f"10.0.0.{MAX_KDCS + 3}"  # the rest: the newest named


def test_confirmed_addresses_leave_room_for_a_new_one(tmp_path) -> None:
    """Half the list at most: an address not seen before still has to fit,
    or a new domain controller could not be signed in through."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    for index in range(MAX_KDCS):
        config.ensure_realm("OTHER.LAN", (f"192.0.2.{index}",))
        config.confirm("OTHER.LAN", (f"192.0.2.{index}",))

    config.ensure_realm("OTHER.LAN", ("198.51.100.1",))

    kdcs = _kdcs(config)
    assert kdcs[: MAX_KDCS // 2] == [f"192.0.2.{index}" for index in range(MAX_KDCS // 2)]
    assert kdcs[-1] == "198.51.100.1"
    assert len(kdcs) == MAX_KDCS


# --- R-1 ------------------------------------------------------------------


def _flood(config: Krb5Configuration, count: int = MAX_REALMS + 5) -> None:
    for index in range(count):
        config.ensure_realm(f"R{index}.LAN", (f"10.0.0.{index % 250}",))


def test_a_realm_that_worked_does_not_make_room_for_named_ones(tmp_path) -> None:
    """Sixty-four attempts with made-up realms dropped every learned realm
    nobody had signed in to since, and a session in it lost its lines."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.ensure_realm("REAL.LAN", ("192.0.2.1",))
    config.confirm("REAL.LAN", ("192.0.2.1",))

    _flood(config)

    known = config.known_realms()
    assert "REAL.LAN" in known
    assert "kdc = 192.0.2.1" in config.render()
    assert len(known) == MAX_REALMS + 1  # the named ones are still bounded


def test_a_realm_dropped_while_its_ticket_was_fetched_comes_back(tmp_path) -> None:
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.ensure_realm("REAL.LAN", ("192.0.2.1",))
    _flood(config)
    assert "REAL.LAN" not in config.known_realms()

    config.confirm("REAL.LAN", ("192.0.2.1",))

    assert "REAL.LAN" in config.known_realms()
    assert "kdc = 192.0.2.1" in config.render()


def test_the_realms_that_worked_are_bounded_too(tmp_path) -> None:
    """Past the bound a realm stays one that was only named."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    for index in range(MAX_REALMS + 10):
        config.ensure_realm(f"OK{index}.LAN", ("192.0.2.1",))
        config.confirm(f"OK{index}.LAN", ("192.0.2.1",))
    _flood(config)

    known = config.known_realms()
    assert len(known) == 2 * MAX_REALMS
    assert "OK0.LAN" in known  # the first to work are the ones kept


def test_confirming_does_not_touch_a_pinned_realm(tmp_path) -> None:
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.pin("LAB.TEST", ("dc1.lab.test",))

    config.confirm("LAB.TEST", ("kdc.example.invalid",))

    assert config.pinned("LAB.TEST") == ("dc1.lab.test",)


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, tuple[str, ...]]] = []

    def pinned(self, realm: str) -> None:
        return None

    def ensure_realm(self, realm: str, kdcs: Any = ()) -> None:
        self.calls.append(("ensure", realm, tuple(kdcs)))

    def pin(self, realm: str, kdcs: Any = ()) -> None:
        self.calls.append(("pin", realm, tuple(kdcs)))

    def confirm(self, realm: str, kdcs: Any = ()) -> None:
        self.calls.append(("confirm", realm, tuple(kdcs)))


def _sign_in(monkeypatch, tmp_path, *, issued: bool) -> Recorder:
    recorder = Recorder()
    monkeypatch.setattr(krb5conf, "get_krb5_configuration", lambda: recorder)

    def bindings(principal: Any, password: str, ccache: Any, settings: Any, target: Any) -> bool:
        if not issued:
            raise RuntimeError("Preauthentication failed")
        ccache.write_bytes(b"ticket")
        return True

    monkeypatch.setattr(kerberos, "_acquire_via_bindings", bindings)
    monkeypatch.setattr(kerberos, "has_ticket", lambda ccache: True)
    settings = SimpleNamespace(default_target=None, load_profiles=lambda: [])
    target = ConnectionTarget(realm="OTHER.LAN", hosts=("192.0.2.1",))
    principal = SimpleNamespace(username="anna", realm="OTHER.LAN")
    with contextlib.suppress(AuthenticationError):
        kerberos.acquire_ticket(principal, "secret", tmp_path / "cc", settings, target)  # type: ignore[arg-type]
    return recorder


def test_a_ticket_confirms_the_realm_and_its_address(monkeypatch, tmp_path) -> None:
    recorder = _sign_in(monkeypatch, tmp_path, issued=True)
    assert [kind for kind, _, _ in recorder.calls] == ["ensure", "confirm"]
    assert recorder.calls[-1] == ("confirm", "OTHER.LAN", ("192.0.2.1",))


def test_a_refused_password_confirms_nothing(monkeypatch, tmp_path) -> None:
    recorder = _sign_in(monkeypatch, tmp_path, issued=False)
    assert [kind for kind, _, _ in recorder.calls] == ["ensure"]


# --- A-15 -----------------------------------------------------------------


class Nameless:
    """A zone the directory answers for without giving its name."""

    info = SimpleNamespace(
        base_dn=BASE,
        root_domain_dn=BASE,
        config_dn=f"CN=Configuration,{BASE}",
        dns_domain="example.lan",
    )

    def __init__(self) -> None:
        self.deleted: list[str] = []

    def get(self, dn: str, attrs: Any = None) -> dict[str, Any] | None:
        return {"objectClass": [b"top", b"dnsZone"]}

    def delete(self, dn: str, recursive: bool = False) -> None:
        self.deleted.append(dn)


def test_a_zone_without_a_name_from_the_directory_is_not_deleted(monkeypatch) -> None:
    """Without it the check fell back to the DN in the request, where
    ``\\52`` is another way to write an R."""
    monkeypatch.setattr(dns, "zone_containers", lambda conn: [("domain", ZONES)])
    conn = Nameless()

    with pytest.raises(InvalidRequest) as refused:
        dns.delete_zone(conn, f"DC=\\52ootDNSServers,{ZONES}")  # type: ignore[arg-type]

    assert refused.value.code == "zone_name_unknown"
    assert conn.deleted == []
