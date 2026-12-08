"""The smaller points of Rowie's review of 0.6.36, one section each.

A-5   a typed server address does not add a KDC to a configured realm
A-7   a gPLink that is not understood is not rewritten
A-8   a policy is an object in CN=Policies, and its folder is derived
A-9   a CSRF token with other than ASCII is wrong, not an error
A-10  a line break does not pass for the end of a name
A-18  the audit log's list of secrets, and what the raw editor takes as a name
A-23  three of the collected points

None of these was measured against a domain controller.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from samadcon.ad import app_settings, certificates
from samadcon.ad.target import ConnectionTarget, is_domain_name, is_host
from samadcon.auth import deps, kerberos
from samadcon.auth.krb5conf import Krb5Configuration
from samadcon.core import audit
from samadcon.core.errors import InvalidRequest, SamadconError
from samadcon.core.executor import ExecutorRegistry
from samadcon.gpo import container, gpmc, links, sysvol
from samadcon.schemas.requests import AttributeUpdateRequest

BASE = "DC=example,DC=lan"
GUID = "{6F1E3A2B-1C2D-4E5F-8A9B-0C1D2E3F4A5B}"
POLICY = f"CN={GUID},CN=Policies,CN=System,{BASE}"

# --- A-5 ------------------------------------------------------------------


def _settings(**given: Any) -> Any:
    default = ConnectionTarget(
        realm="EXAMPLE.LAN", hosts=("dc1.example.lan", "dc2.example.lan"), profile_id="default"
    )
    profile = SimpleNamespace(id="lab", realm="lab.test", hosts=["dc1.lab.test"])
    return SimpleNamespace(
        default_target=given.get("default", default),
        load_profiles=lambda: given.get("profiles", [profile]),
    )


def test_a_typed_address_does_not_become_a_kdc_of_a_configured_realm() -> None:
    """With free servers allowed, a sign-in attempt named any host as the
    server and the operator's realm as the realm, and the host went into that
    realm's KDC list — before anyone had signed in, until the restart."""
    typed = ConnectionTarget(realm="EXAMPLE.LAN", hosts=("kdc.example.invalid",))
    assert kerberos.kdcs_for(_settings(), typed) == ("dc1.example.lan", "dc2.example.lan")

    in_a_profile_s_realm = ConnectionTarget(realm="LAB.TEST", hosts=("kdc.example.invalid",))
    assert kerberos.kdcs_for(_settings(), in_a_profile_s_realm) == ("dc1.lab.test",)


def test_a_typed_address_in_a_realm_nobody_configured_is_its_own_kdc() -> None:
    typed = ConnectionTarget(realm="OTHER.LAN", hosts=("192.0.2.7",))
    assert kerberos.kdcs_for(_settings(), typed) == ("192.0.2.7",)


def test_the_configured_domain_keeps_the_hosts_it_was_reached_through() -> None:
    default = ConnectionTarget(
        realm="EXAMPLE.LAN", hosts=("dc1.example.lan",), profile_id="default", dc_hostname="dc9"
    )
    assert kerberos.kdcs_for(_settings(), default) == ("dc1.example.lan", "dc9")


def test_the_realm_table_does_not_grow_without_end(tmp_path) -> None:
    config = Krb5Configuration(tmp_path / "krb5.conf")
    for index in range(Krb5Configuration.MAX_REALMS):
        config.ensure_realm(f"R{index}.LAN", (f"10.0.0.{index % 250}",))

    with pytest.raises(SamadconError) as refused:
        config.ensure_realm("ONE-MORE.LAN", ("10.0.1.1",))
    assert refused.value.code == "too_many_realms"
    # A realm already in the table is still served.
    config.ensure_realm("R0.LAN", ("10.0.0.0",))


# --- A-7 ------------------------------------------------------------------

GOOD = f"[LDAP://cn={GUID},cn=policies,cn=system,{BASE};0]"


class Container:
    """One container with a gPLink, recording what is written to it."""

    def __init__(self, gplink: str) -> None:
        self.gplink = gplink
        self.written: list[dict[str, Any]] = []

    def get(self, dn: str, attrs: Any = None) -> dict[str, list[bytes]]:
        return {"distinguishedName": [dn.encode()], "gPLink": [self.gplink.encode()]}

    def exists(self, dn: str) -> bool:
        return True

    def modify_attributes(self, dn: str, changes: dict[str, Any]) -> dict[str, Any]:
        self.written.append(changes)
        self.gplink = changes["gPLink"] or ""
        return {}


@pytest.fixture
def no_policies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(container, "list_gpos", lambda conn: [])


def test_the_scheme_is_read_in_any_case() -> None:
    lower = GOOD.replace("LDAP://", "ldap://")
    assert [link["dn"] for link in links.parse(lower)] == [links.parse(GOOD)[0]["dn"]]
    assert links.understood(lower)


@pytest.mark.parametrize("extra", ["[LDAP://cn=x;]", "[GC://cn=x;0]", "junk", "[LDAP://cn=x;-1]"])
def test_a_link_that_is_not_understood_is_not_dropped_by_a_save(extra: str, no_policies) -> None:
    """Every change wrote the attribute anew from what had been parsed, and
    what the pattern did not match was gone without a word."""
    assert not links.understood(GOOD + extra)
    conn = Container(GOOD + extra)

    with pytest.raises(InvalidRequest) as refused:
        gpmc.remove_link(conn, f"OU=Staff,{BASE}", POLICY)

    assert refused.value.code == "gplink_not_understood"
    assert conn.written == []


def test_an_option_bit_nobody_named_survives_an_edit(no_policies) -> None:
    conn = Container(GOOD.replace(";0]", ";6]"))  # enforced, and one bit more

    gpmc.update_link(conn, f"OU=Staff,{BASE}", POLICY, enforced=False)

    assert conn.gplink.endswith(";4]")


def test_an_ordinary_attribute_is_edited_as_before(no_policies) -> None:
    conn = Container(GOOD)
    gpmc.update_link(conn, f"OU=Staff,{BASE}", POLICY, enabled=False)
    assert conn.gplink.endswith(";1]")


# --- A-8 ------------------------------------------------------------------


class Directory:
    info = SimpleNamespace(base_dn=BASE)

    def get(self, dn: str, attrs: Any = None) -> dict[str, list[bytes]]:
        return {"distinguishedName": [dn.encode()], "name": [GUID.encode()]}


def test_a_policy_is_an_object_in_the_policies_container() -> None:
    """An object in someone's OU whose CN is a real policy's GUID, with that
    policy's path, passed every check on the folder."""
    assert container.get_gpo(Directory(), POLICY)["name"] == GUID
    assert container.get_gpo(Directory(), POLICY.lower())["name"] == GUID

    with pytest.raises(InvalidRequest) as refused:
        container.get_gpo(Directory(), f"CN={GUID},OU=Staff,{BASE}")
    assert refused.value.code == "not_a_gpo"


def test_the_folder_is_the_derived_one_not_the_stored_one() -> None:
    """Equal up to case is not equal: casefold() takes the long s, U+017F, for "s"."""
    share = SimpleNamespace(realm="example.lan")
    stored = f"\\\\EXAMPLE.LAN\\SysVol\\EXAMPLE.LAN\\POLICIES\\{GUID}"

    folder = sysvol.policy_folder(share, {"name": GUID, "path": stored})

    assert folder == sysvol.gpo_path("example.lan", GUID)


# --- A-9 ------------------------------------------------------------------


@pytest.mark.parametrize("token", ["é", "tökèn", chr(0x2028), "x" * 43 + "é"])
def test_a_token_with_other_than_ascii_is_simply_wrong(token: str) -> None:
    """hmac.compare_digest raises on such a str, and that was a 500."""
    assert deps._constant_time_equals(token, "the-real-token") is False
    assert deps._constant_time_equals("the-real-token", "the-real-token") is True


# --- A-10 -----------------------------------------------------------------


def test_a_trailing_line_break_is_not_part_of_a_name() -> None:
    """``$`` matches before a final newline; the second guard caught it."""
    assert is_domain_name("example.lan")
    assert not is_domain_name("example.lan\n")
    assert is_host("dc1.example.lan") and is_host("fe80::1")
    assert not is_host("dc1.example.lan\n")
    assert not is_host("fe80::1\n")


# --- A-18 -----------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "unixUserPassword",
        "msSFU30Password",
        "msLAPS-EncryptedPasswordHistory",
        "msLAPS-EncryptedDSRMPassword",
        "msLAPS-EncryptedDSRMPasswordHistory",
        "msDS-ManagedPasswordId",
        "msDS-ManagedPasswordPreviousId",
    ],
)
def test_more_secrets_are_kept_out_of_the_audit_log(name: str) -> None:
    logged = audit.redact({name: {"old": "geheim", "new": "geheimer"}})
    assert logged == {name: audit.REDACTED}


@pytest.mark.parametrize("name", ["2.5.4.35", "userPassword;binary", "a b", "", "-x", "<GUID=1>"])
def test_the_raw_editor_takes_a_name_and_not_an_oid(name: str) -> None:
    """The guard list and the redaction compare the name the client sends;
    the same attribute by its OID would have passed both."""
    with pytest.raises(ValidationError):
        AttributeUpdateRequest(attributes={name: "x"})


def test_ordinary_attribute_names_are_taken() -> None:
    names = ["description", "msDS-SupportedEncryptionTypes", "ms-Mcs-AdmPwdExpirationTime", "l"]
    assert set(AttributeUpdateRequest(attributes=dict.fromkeys(names, "x")).attributes) == set(names)


# --- A-23 -----------------------------------------------------------------


def test_the_hint_names_no_setting_that_does_not_exist() -> None:
    registry = ExecutorRegistry(max_sessions=0)
    with pytest.raises(SamadconError) as refused:
        registry.get("s")
    assert "SAMADCON_MAX_SESSIONS" not in (refused.value.hint or "")


def test_a_certificate_that_breaks_the_parser_is_reported_not_raised(monkeypatch) -> None:
    def breaks(raw: bytes) -> Any:
        raise TypeError("not what the parser expected")

    monkeypatch.setattr(certificates.x509, "load_der_x509_certificate", breaks)
    monkeypatch.setattr(certificates, "_stored", lambda conn, dn: [b"\x30\x03\x02\x01\x00"])

    [shown] = certificates.list_certificates(None, f"CN=x,{BASE}")
    assert shown["unparseable"] is True


@pytest.mark.parametrize(
    "stored",
    [
        '{"users": {"required_fields": "mail"}}',
        '{"users": {"required_fields": [1, null]}}',
        '{"users": {"required_fields": {"mail": true}}}',
        '{"users": {"cn_source": 7}}',
    ],
)
def test_settings_of_the_wrong_type_fall_back_to_the_defaults(stored: str) -> None:
    """Whoever may write the settings object could otherwise stop every new
    user from being created, with one value of the wrong kind."""
    users = app_settings.parse(stored)["users"]
    assert users["required_fields"] == []
    assert users["cn_source"] == "name"


def test_settings_of_the_right_type_are_read_as_before() -> None:
    users = app_settings.parse('{"users": {"required_fields": ["mail"], "cn_source": "display"}}')[
        "users"
    ]
    assert users == {"required_fields": ["mail"], "cn_source": "display"}
