"""Deleting a policy when the search for its links fails.

``delete_gpo`` asks for *force* while a policy is still linked, and it learns
that from ``find_links``. That search used to swallow every error, in the
domain as well as in the configuration, so a timeout or a dropped connection
during the domain search read as "no links" and a linked policy was deleted
without the question.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.core.errors import UpstreamUnavailable
from samadcon.gpo import container, gpmc

BASE = "DC=example,DC=lan"
CONFIG = f"CN=Configuration,{BASE}"
GUID = "{6F1E3A2B-1C2D-4E5F-8A9B-0C1D2E3F4A5B}"
DN = f"CN={GUID},CN=Policies,CN=System,{BASE}"
LINKED_OU = {
    "distinguishedName": [f"OU=Staff,{BASE}".encode()],
    "name": [b"Staff"],
    "objectClass": [b"top", b"organizationalUnit"],
    "gPLink": [f"[LDAP://{DN};0]".encode()],
}


class Conn:
    info = SimpleNamespace(base_dn=BASE, config_dn=CONFIG)

    def __init__(self, failing: str) -> None:
        self.failing = failing
        self.deleted: list[str] = []

    def search(self, base: str, **kwargs: Any) -> list[dict[str, list[bytes]]]:
        if base == self.failing:
            raise UpstreamUnavailable("The search timed out.", code="dc_unavailable")
        return [LINKED_OU] if base == BASE else []

    def delete(self, dn: str, *, recursive: bool = False) -> None:
        self.deleted.append(dn)


def test_a_failed_search_of_the_domain_does_not_read_as_no_links() -> None:
    with pytest.raises(UpstreamUnavailable):
        gpmc.find_links(Conn(failing=BASE), GUID)


def test_a_failed_search_of_the_configuration_is_still_tolerated() -> None:
    found = gpmc.find_links(Conn(failing=CONFIG), GUID)
    assert [link["container"] for link in found] == ["Staff"]


def test_a_policy_is_not_deleted_when_its_links_could_not_be_searched(monkeypatch) -> None:
    share = SimpleNamespace(realm="example.lan", deleted=[], exists=lambda path: True)
    share.delete_tree = share.deleted.append
    gpo = {"name": GUID, "dn": DN, "path": None}
    monkeypatch.setattr(container, "get_gpo", lambda conn, dn: gpo)
    monkeypatch.setattr(container.sysvol, "sysvol_for", lambda conn: share)
    conn = Conn(failing=BASE)

    with pytest.raises(UpstreamUnavailable):
        container.delete_gpo(conn, DN)

    assert share.deleted == []
    assert conn.deleted == []
