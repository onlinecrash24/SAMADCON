"""A link that names a policy's GUID is not yet a link to that policy (A-2).

Reported by Rowie against 0.6.36. Whoever may write ``gPLink`` on an OU can
create an object of their own in that OU whose CN is the GUID of a real
policy, and link it. The management tree looked the name up by that GUID and
showed the foreign link under the real policy's name; clients follow the DN
to the foreign object. Nothing else reports such a link, so the domain
report now does.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from samadcon.core import findings
from samadcon.gpo import container, gpmc, links

BASE = "DC=example,DC=lan"
GUID = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
REAL = f"CN={GUID},CN=Policies,CN=System,{BASE}"
FOREIGN = f"CN={GUID},OU=Test,{BASE}"
GPO = {
    "guid": GUID,
    "name": GUID,
    "dn": REAL,
    "display_name": "Default Domain Policy",
    "machine_enabled": True,
    "user_enabled": True,
    "machine_extensions": "[{x}{y}]",
    "user_extensions": None,
}


@pytest.mark.parametrize(
    ("dn", "outside"),
    [
        (REAL, False),
        (REAL.lower(), False),
        (f"cn={GUID}, cn=policies, cn=system, {BASE}", False),
        # Another domain of the forest keeps its policies in the same place.
        (f"CN={GUID},CN=Policies,CN=System,DC=branch,{BASE}", False),
        (FOREIGN, True),
        (f"CN={GUID},CN=Policies,CN=System,OU=Test,{BASE}", True),
        (f"CN={GUID},CN=Policies,{BASE}", True),
        (f"CN={GUID}", True),
    ],
)
def test_where_a_link_points(dn: str, outside: bool) -> None:
    assert links.outside_policies(dn) is outside


class Conn:
    info = SimpleNamespace(base_dn=BASE, config_dn=f"CN=Configuration,{BASE}")

    def search(self, base: str, **kwargs: Any) -> list[dict[str, list[bytes]]]:
        if base != BASE:
            return []
        return [
            {
                "distinguishedName": [f"OU=Test,{BASE}".encode()],
                "name": [b"Test"],
                "objectClass": [b"top", b"organizationalUnit"],
                "gPLink": [f"[LDAP://{FOREIGN};0]".encode()],
            },
            {
                "distinguishedName": [BASE.encode()],
                "name": [b"example"],
                "objectClass": [b"top", b"domainDNS"],
                "gPLink": [f"[LDAP://{REAL};0]".encode()],
            },
        ]


def test_the_link_map_says_which_links_point_elsewhere() -> None:
    places = gpmc.link_map(Conn())[GUID]
    assert {place["container"]: place["foreign"] for place in places} == {
        "Test": True,
        "example": False,
    }


def test_the_tree_does_not_give_a_foreign_link_the_real_policy_s_name(monkeypatch) -> None:
    monkeypatch.setattr(container, "list_gpos", lambda conn: [GPO])
    tree = {node["name"]: node["links"][0] for node in gpmc.links_by_container(Conn())["containers"]}

    assert tree["example"]["display_name"] == "Default Domain Policy"
    assert tree["example"]["foreign"] is False
    assert tree["Test"]["display_name"] is None
    assert tree["Test"]["foreign"] is True


def test_a_foreign_link_is_a_finding_and_does_not_count_as_a_link() -> None:
    places = gpmc.link_map(Conn())
    places[GUID] = [place for place in places[GUID] if place["foreign"]]

    found = {item.id: item for item in findings.evaluate_policies([GPO], links=places)}

    # The real policy is linked nowhere: the only link goes to something else.
    assert "gpo_not_linked" in found
    foreign = found["gpo_link_foreign"]
    assert foreign.severity == "high"
    assert foreign.subject == "Test"
    assert foreign.evidence == {"container_dn": f"OU=Test,{BASE}", "link": FOREIGN}


def test_a_link_to_a_policy_that_is_gone_is_not_called_foreign() -> None:
    """It points where policies live; that there is none is its own state."""
    gone = "{AAAAAAAA-0000-0000-0000-000000000001}"
    places = {
        gone: [
            {
                "container": "example",
                "container_dn": BASE,
                "gpo_dn": f"CN={gone},CN=Policies,CN=System,{BASE}",
                "foreign": False,
                "enabled": True,
            }
        ]
    }
    assert findings.evaluate_policies([], links=places) == []
