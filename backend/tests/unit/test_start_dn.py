"""SAMADCON_START_DN: where the console opens after sign-in (ad/start.py)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from samadcon.ad import start

BASE = "DC=example,DC=lan"


class FakeConn:
    def __init__(self, existing: set[str], fail: bool = False) -> None:
        self.info = SimpleNamespace(base_dn=BASE)
        self.existing = {dn.lower() for dn in existing}
        self.fail = fail
        self.asked: list[str] = []

    def exists(self, dn: str) -> bool:
        self.asked.append(dn)
        if self.fail:
            raise RuntimeError("ldap gone")
        return dn.lower() in self.existing


def test_nothing_configured_opens_at_the_root():
    conn = FakeConn(set())
    assert start.resolve(conn, "") == BASE
    assert conn.asked == []


def test_a_relative_dn_is_placed_below_the_domain():
    conn = FakeConn({f"OU=Staff,OU=Example,{BASE}"})
    assert start.resolve(conn, "OU=Staff,OU=Example") == f"OU=Staff,OU=Example,{BASE}"


def test_a_full_dn_of_this_domain_is_taken_as_written():
    dn = "OU=Staff,OU=Example,dc=Example, DC=lan"
    conn = FakeConn({dn})
    assert start.resolve(conn, dn) == dn


@pytest.mark.parametrize(
    ("configured", "existing"),
    [
        # Not created yet, or renamed since.
        ("OU=Staff,OU=Example", set()),
        # Written for another domain than the one signed in to.
        ("OU=Users,DC=other,DC=lan", {"OU=Users,DC=other,DC=lan"}),
    ],
)
def test_anything_else_falls_back_to_the_root(configured: str, existing: set[str]):
    assert start.resolve(FakeConn(existing), configured) == BASE


def test_a_failing_lookup_does_not_stop_the_sign_in():
    assert start.resolve(FakeConn(set(), fail=True), "OU=Users") == BASE


def test_the_session_reports_it_beside_the_domain():
    conn = FakeConn({f"OU=Users,{BASE}"})
    conn.info = start_info()
    facts = start.domain_facts(conn, "OU=Users")
    assert facts["base_dn"] == BASE
    assert facts["start_dn"] == f"OU=Users,{BASE}"


def start_info():
    from samadcon.ad.connection import DomainInfo

    return DomainInfo(
        dc_hostname="dc1.example.lan",
        base_dn=BASE,
        config_dn=f"CN=Configuration,{BASE}",
        schema_dn=f"CN=Schema,CN=Configuration,{BASE}",
        root_domain_dn=BASE,
        domain_sid=None,
        dns_domain="example.lan",
        netbios_name="EXAMPLE",
        domain_functional_level=None,
        forest_functional_level=None,
    )


# A fallback nobody hears of looks like a setting that does nothing: a typo in
# the OU's name opened the root, silently. The log now says which case it was.


def test_a_container_that_is_not_there_is_logged(caplog: pytest.LogCaptureFixture):
    with caplog.at_level("WARNING", logger="samadcon.ad.start"):
        start.resolve(FakeConn(set()), "OU=Staf")

    assert "SAMADCON_START_DN" in caplog.text
    assert f"OU=Staf,{BASE}" in caplog.text
    assert "does not exist" in caplog.text


def test_a_dn_of_another_domain_is_logged(caplog: pytest.LogCaptureFixture):
    with caplog.at_level("WARNING", logger="samadcon.ad.start"):
        start.resolve(FakeConn(set()), "OU=Users,DC=other,DC=lan")

    assert "SAMADCON_START_DN" in caplog.text
    assert "another domain" in caplog.text


def test_a_failing_lookup_is_logged(caplog: pytest.LogCaptureFixture):
    with caplog.at_level("WARNING", logger="samadcon.ad.start"):
        start.resolve(FakeConn(set(), fail=True), "OU=Users")

    assert "SAMADCON_START_DN" in caplog.text
    assert "could not be looked up" in caplog.text


def test_a_container_that_is_there_logs_nothing(caplog: pytest.LogCaptureFixture):
    with caplog.at_level("WARNING", logger="samadcon.ad.start"):
        start.resolve(FakeConn({f"OU=Users,{BASE}"}), "OU=Users")
        start.resolve(FakeConn(set()), "")

    assert caplog.text == ""


def test_the_same_fallback_is_logged_once(caplog: pytest.LogCaptureFixture):
    """The session probe resolves it again on every page load."""
    with caplog.at_level("WARNING", logger="samadcon.ad.start"):
        for _ in range(3):
            start.resolve(FakeConn(set()), "OU=Staf")

    assert caplog.text.count("SAMADCON_START_DN") == 1


@pytest.fixture(autouse=True)
def _forget_what_was_logged():
    getattr(start, "_logged", set()).clear()
