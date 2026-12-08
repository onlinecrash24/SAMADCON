"""A stored preference password stays in SYSVOL (A-1).

Reported by Rowie against 0.6.36. The comment beside ``has_password`` said
"a stored password is never shown", and the value went out all the same: in
the items of ``/gpos/preferences``, and in ``/gpos/report`` — which the
console has saved as a JSON file since 0.6.32, a file meant to be handed on.
The key that decrypts ``cpassword`` has been public since 2014.

What must keep working: an item that already carries one is still written
back with it, because the write starts from the file and not from the
browser.
"""

from __future__ import annotations

import json

import pytest

from samadcon.gpo import container, report
from samadcon.gpo.preferences import catalogue, store, xmlfile

SECRET = "AAAAj1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"

GROUPS_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\r\n'
    '<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">'
    '<User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="x" image="2"'
    ' changed="2026-08-16 16:20:58" uid="{CD39B848-F574-4C9D-8A0C-73A91FB5E97B}">'
    f'<Properties action="U" newName="" fullName="" description=""'
    f' cpassword="{SECRET}" changeLogon="0" noChange="0" neverExpires="0"'
    ' acctDisabled="0" userName="x"/></User>\r\n'
    "</Groups>\r\n"
).encode()

GPO = {"version": 7, "path": r"\\example.lan\sysvol\example.lan\Policies\{G}", "name": "{G}"}
DN = "CN={G},CN=Policies,CN=System,DC=example,DC=lan"


@pytest.fixture
def one_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """A GPO whose only preference file is the Groups.xml above."""
    monkeypatch.setattr(container, "get_gpo", lambda conn, dn: GPO)
    monkeypatch.setattr(
        store,
        "_read_file",
        lambda conn, gpo, preference, half: (
            GROUPS_XML if (preference.id, half) == ("groups", "Machine") else None
        ),
    )


def test_the_item_list_does_not_carry_the_password(one_file: None) -> None:
    answer = store.read(None, DN, "groups", "Machine")

    assert SECRET not in json.dumps(answer)
    [item] = answer["items"]
    assert "cpassword" not in item["properties"]
    # The editor still says that there is one, and why it cannot be changed.
    assert item["has_password"] is True


def test_the_whole_editor_does_not_carry_it_either(one_file: None) -> None:
    answer = store.read_all(None, DN)

    assert SECRET not in json.dumps(answer)
    [item] = answer["types"]["groups"]["halves"]["Machine"]["items"]
    assert item["has_password"] is True


def test_the_report_does_not_carry_the_password() -> None:
    class Share:
        def read(self, path: str) -> bytes:
            return GROUPS_XML

    items = report._read_xml_items(Share(), r"Machine\Preferences\Groups\Groups.xml", [])

    assert items is not None
    assert SECRET not in json.dumps(items)
    [properties] = items[0]["properties"]
    assert "cpassword" not in properties["attributes"]
    assert properties["has_password"] is True
    # Everything else is the report it was.
    assert properties["attributes"]["userName"] == "x"


def test_an_empty_password_is_not_reported_as_one() -> None:
    """GPMC writes ``cpassword=""`` for a local user without one."""

    class Share:
        def read(self, path: str) -> bytes:
            return GROUPS_XML.replace(SECRET.encode(), b"")

    items = report._read_xml_items(Share(), r"Machine\Preferences\Groups\Groups.xml", [])

    assert items is not None
    assert "has_password" not in items[0]["properties"][0]


def test_a_save_still_writes_the_password_that_was_there(monkeypatch: pytest.MonkeyPatch) -> None:
    """The browser no longer has it, so it can only come from the file."""
    monkeypatch.setattr(store, "_now", lambda: "2026-12-08 08:00:00")
    groups = catalogue.type_for("groups")
    existing = {item["uid"]: item for item in store._parse(groups, GROUPS_XML)}

    [shown] = store.public(store._parse(groups, GROUPS_XML))
    sent = {**shown, "properties": {**shown["properties"], "description": "changed"}}
    prepared = store._prepare(groups, "Machine", sent, existing)

    rendered = xmlfile.render(groups, [prepared]).decode()
    assert f'cpassword="{SECRET}"' in rendered
    assert 'description="changed"' in rendered
