"""What Rowie's re-check of DEV e0f666c left open, one section each.

N-1   the bound on the realm table was itself a way to lock sign-ins out
A-5   a profile without a realm keeps its hosts once its realm is known
A-4   a file with a UTF-8 BOM and a broken byte is still text
A-6   a script line and a policy's name cannot start a new line
A-10  a line break is not part of a user name, and a realm is a name
A-15  a system zone is recognised by the name the directory gives it
A-19  writing over a withheld attribute does not hand back what it held

None of these was measured against a domain controller.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.ad import directory, dns
from samadcon.ad.target import ConnectionTarget
from samadcon.auth import kerberos
from samadcon.auth.krb5conf import Krb5Configuration
from samadcon.core.errors import AuthenticationError, InvalidRequest
from samadcon.gpo import container, scripts, sysvol

BASE = "DC=example,DC=lan"
ZONES = f"CN=MicrosoftDNS,DC=DomainDnsZones,{BASE}"
BREAKS = ["\n", "\r", "\x00", "\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c"]

# --- N-1 ------------------------------------------------------------------


def _full(tmp_path) -> Krb5Configuration:
    config = Krb5Configuration(tmp_path / "krb5.conf")
    for index in range(Krb5Configuration.MAX_REALMS):
        config.ensure_realm(f"R{index}.LAN", (f"10.0.0.{index}",))
    return config


def test_a_full_table_makes_room_instead_of_refusing(tmp_path) -> None:
    """Sixty-four sign-in attempts with made-up realms filled the table, and
    every realm not yet in it was refused with a 503 until the restart."""
    config = _full(tmp_path)

    config.ensure_realm("REAL.LAN", ("192.0.2.1",))

    known = config.known_realms()
    assert "REAL.LAN" in known
    assert "R0.LAN" not in known  # the one named longest ago made room
    assert len(known) == Krb5Configuration.MAX_REALMS


def test_a_realm_that_is_used_again_is_not_the_first_to_go(tmp_path) -> None:
    config = _full(tmp_path)

    config.ensure_realm("R0.LAN", ("10.0.0.0",))  # nothing new, but in use
    config.ensure_realm("REAL.LAN", ("192.0.2.1",))

    assert "R0.LAN" in config.known_realms()
    assert "R1.LAN" not in config.known_realms()


def test_what_the_operator_configured_is_neither_counted_nor_dropped(tmp_path) -> None:
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.pin("EXAMPLE.LAN", ("dc1.example.lan",))
    for index in range(Krb5Configuration.MAX_REALMS + 5):
        config.ensure_realm(f"R{index}.LAN", (f"10.0.0.{index}",))

    known = config.known_realms()
    assert "EXAMPLE.LAN" in known
    assert len(known) == Krb5Configuration.MAX_REALMS + 1
    assert "kdc = dc1.example.lan" in config.render()


def test_the_default_realm_is_not_dropped_either(tmp_path) -> None:
    """The first realm named becomes the default of the file when none is
    configured; the file must not name a default it no longer describes."""
    config = _full(tmp_path)
    config.ensure_realm("REAL.LAN", ("192.0.2.1",))

    text = config.render()
    default = next(line for line in text.splitlines() if "default_realm" in line)
    assert default.split("=")[1].strip() in config.known_realms()


def test_too_many_addresses_for_one_realm_keep_the_newest(tmp_path) -> None:
    """Sixteen attempts with made-up addresses for a realm nobody configured
    closed that realm to the address of its real domain controller."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    for index in range(Krb5Configuration.MAX_KDCS):
        config.ensure_realm("OTHER.LAN", (f"10.0.0.{index}",))

    config.ensure_realm("OTHER.LAN", ("192.0.2.1",))

    text = config.render()
    assert "kdc = 192.0.2.1" in text
    assert "kdc = 10.0.0.0\n" not in text
    assert text.count("        kdc = ") == Krb5Configuration.MAX_KDCS


# --- A-5 ------------------------------------------------------------------


def _settings() -> Any:
    # One profile that names hosts and no realm: the probe supplies it.
    profile = SimpleNamespace(id="lab", realm=None, hosts=["dc1.lab.test"])
    return SimpleNamespace(default_target=None, load_profiles=lambda: [profile])


def test_a_profile_without_a_realm_keeps_its_hosts_once_the_realm_is_known(tmp_path) -> None:
    """The realm of such a profile is not in the settings, so a typed address
    naming it was written into its KDC list like into any stranger's."""
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.pin("LAB.TEST", ("dc1.lab.test",))  # what a sign-in through the profile does

    typed = ConnectionTarget(realm="LAB.TEST", hosts=("kdc.example.invalid",))

    assert kerberos.kdcs_for(_settings(), typed, config) == ("dc1.lab.test",)


def test_pinning_drops_what_a_stranger_put_there_first(tmp_path) -> None:
    config = Krb5Configuration(tmp_path / "krb5.conf")
    config.ensure_realm("LAB.TEST", ("kdc.example.invalid",))

    config.pin("LAB.TEST", ("dc1.lab.test",))

    assert "kdc.example.invalid" not in config.render()
    assert config.pinned("LAB.TEST") == ("dc1.lab.test",)
    assert config.pinned("OTHER.LAN") is None


# --- A-4 ------------------------------------------------------------------


def test_a_utf8_file_with_a_broken_byte_is_still_text() -> None:
    """With a UTF-8 BOM the file was decoded strictly, and five callers do
    not catch what that raises."""
    share = object.__new__(sysvol.SysvolConnection)
    share.read = lambda path: b"\xef\xbb\xbf[General]\r\nVersion=1\xff\r\n"  # type: ignore[method-assign]

    assert share.read_text("GPT.INI").startswith("[General]")


# --- A-6 ------------------------------------------------------------------


@pytest.mark.parametrize("char", BREAKS)
def test_a_script_line_cannot_start_a_new_line(char: str) -> None:
    for script in (
        scripts.Script(command=f"start.cmd{char}1CmdLine=evil.cmd"),
        scripts.Script(command="start.cmd", parameters=f"/q{char}[Shutdown]"),
    ):
        with pytest.raises(InvalidRequest) as refused:
            scripts.set_scripts(None, "Startup", [script], half="Machine")
        assert refused.value.code == "unsafe_script_value"


def test_an_ordinary_script_is_written_as_before() -> None:
    written = scripts.set_scripts(
        None, "Startup", [scripts.Script("start.cmd", "/q")], half="Machine"
    )
    assert "0CmdLine=start.cmd" in written.decode("utf-16")


@pytest.mark.parametrize("char", BREAKS)
def test_a_policy_s_name_cannot_start_a_new_line(char: str) -> None:
    """The name goes into GPT.INI as ``displayName=``."""
    name = f"Office{char}Version=99"
    with pytest.raises(InvalidRequest) as created:
        container.create_gpo(None, name)  # type: ignore[arg-type]
    assert created.value.code == "unsafe_gpo_name"

    with pytest.raises(InvalidRequest) as renamed:
        container.rename_gpo(None, f"CN={{A}},CN=Policies,CN=System,{BASE}", name)  # type: ignore[arg-type]
    assert renamed.value.code == "unsafe_gpo_name"


# --- A-10, A-12 -----------------------------------------------------------


def test_a_line_break_is_not_part_of_a_user_name() -> None:
    """``$`` matches before a final newline."""
    with pytest.raises(AuthenticationError) as refused:
        kerberos.parse_principal("admin\n@EXAMPLE.LAN", "EXAMPLE.LAN")
    assert refused.value.code == "invalid_username"


@pytest.mark.parametrize("realm", ["EXAMPLE LAN", "EXAMPLE.LAN\n x", "a/b", "{x}"])
def test_a_realm_is_a_name(realm: str) -> None:
    """The part after the @ went into the sign-in counter's key and to kinit
    as it was typed."""
    with pytest.raises(AuthenticationError) as refused:
        kerberos.parse_principal(f"admin@{realm}", "EXAMPLE.LAN")
    assert refused.value.code == "invalid_username"


def test_one_realm_has_one_spelling() -> None:
    plain = kerberos.parse_principal("admin@example.lan", "X.LAN")
    dotted = kerberos.parse_principal("admin@Example.Lan.", "X.LAN")
    assert plain.full == dotted.full == "admin@EXAMPLE.LAN"
    assert kerberos.parse_principal("admin", "example.lan").full == "admin@EXAMPLE.LAN"


# --- A-15 -----------------------------------------------------------------


class Zones:
    """A zone container whose one zone is spelled with a hex escape."""

    info = SimpleNamespace(base_dn=BASE, root_domain_dn=BASE, config_dn=f"CN=Configuration,{BASE}")
    escaped = f"DC=\\52ootDNSServers,{ZONES}"

    def __init__(self) -> None:
        self.deleted: list[str] = []

    def get(self, dn: str, attrs: Any = None) -> dict[str, Any] | None:
        if dn != self.escaped:
            return None
        # What the directory answers: the name, not how the request spelled it.
        return {"objectClass": [b"top", b"dnsZone"], "name": [b"RootDNSServers"]}

    def exists(self, dn: str) -> bool:
        return True

    def search(self, *args: Any, **kwargs: Any) -> list[Any]:
        return []

    def delete(self, dn: str, recursive: bool = False) -> None:
        self.deleted.append(dn)


def test_a_system_zone_is_known_by_the_name_the_directory_gives(monkeypatch) -> None:
    """The check read the name out of the DN in the request, and ``\\52`` is
    another way to write an R."""
    monkeypatch.setattr(dns, "zone_containers", lambda conn: [("domain", ZONES)])
    conn = Zones()

    with pytest.raises(InvalidRequest) as refused:
        dns.delete_zone(conn, Zones.escaped)  # type: ignore[arg-type]

    assert refused.value.code == "system_zone"
    assert conn.deleted == []


# --- A-19 -----------------------------------------------------------------


def test_writing_over_a_withheld_attribute_does_not_hand_back_what_it_held() -> None:
    """The listing withholds the value; the answer to a change carried the
    old one in the clear."""
    applied = {
        "ms-Mcs-AdmPwd": {"old": "Summer-2026!", "new": "x"},
        "description": {"old": "before", "new": "after"},
        "msDS-KeyCredentialLink": {"old": "B:828:00", "new": None},
    }

    shown = directory.shown_changes(applied)

    assert shown["ms-Mcs-AdmPwd"] == {"old": None, "new": None, "withheld": True}
    assert shown["description"] == {"old": "before", "new": "after"}
    # Listed in the editor, so not hidden here either.
    assert shown["msDS-KeyCredentialLink"] == {"old": "B:828:00", "new": None}
    assert "Summer-2026!" not in repr(shown)
