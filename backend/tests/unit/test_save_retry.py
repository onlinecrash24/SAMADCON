"""Saving again finishes a save that failed half way.

Every editor writes its file to SYSVOL, then registers its extension, then
advances the version, and nothing rolls the file back when a later step fails.
Saving again used to find the file already as wanted and answer "unchanged"
before the registration and the version, so the setting never reached a
client. These run the real registration and version code against a directory
and a share kept in memory, and make one LDAP or SYSVOL write fail.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from samadcon.core.errors import UpstreamUnavailable
from samadcon.gpo import audit_csv, container, cse, folders, registry_pol, scripts, security, sysvol
from samadcon.gpo.admx import writer
from samadcon.gpo.admx.model import Policy
from samadcon.gpo.preferences import store

REALM = "example.lan"
GUID = "{0C1D2E3F-4A5B-4C6D-8E7F-9A0B1C2D3E4F}"
DN = f"CN={GUID},CN=Policies,CN=System,DC=example,DC=lan"
FOLDER = sysvol.gpo_path(REALM, GUID)
INI = sysvol.join(FOLDER, sysvol.GPT_INI)
MACHINE = cse.HALF_ATTRIBUTE["Machine"]
USER = cse.HALF_ATTRIBUTE["User"]


class Directory:
    """The GPO's directory object; `failing` names an attribute whose next write fails."""

    def __init__(self) -> None:
        self.attributes: dict[str, str] = {"versionNumber": "5", MACHINE: " ", USER: " "}
        self.failing: str | None = None
        self.modified: list[str] = []

    def get(self, dn: str, attrs: list[str] | None = None) -> dict[str, list[bytes]]:
        return {name: [value.encode()] for name, value in self.attributes.items()}

    def modify_attributes(self, dn: str, changes: dict[str, str]) -> None:
        for name in changes:
            if name == self.failing:
                self.failing = None
                raise UpstreamUnavailable("The connection was dropped.", code="dc_unavailable")
        self.modified.extend(changes)
        self.attributes.update(changes)


class Share:
    """SYSVOL; `failing` names a file whose next write fails."""

    realm = REALM

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {INI: sysvol.format_gpt_ini(5, "Test")}
        self.failing: str | None = None

    def resolve(self, base: str, relative: str) -> str | None:
        path = sysvol.join(base, relative)
        return path if path in self.files else None

    def exists(self, path: str) -> bool:
        return path in self.files or any(name.startswith(path + "\\") for name in self.files)

    def read(self, path: str) -> bytes:
        return self.files[path]

    def read_text(self, path: str) -> str:
        raw = self.files[path]
        return raw.decode("utf-16") if raw.startswith(b"\xff\xfe") else raw.decode("utf-8")

    def makedirs(self, path: str) -> None:
        pass

    def write(self, path: str, data: bytes) -> None:
        if path == self.failing:
            self.failing = None
            raise UpstreamUnavailable("GPT.INI is locked.", code="dc_unavailable")
        self.files[path] = data


@pytest.fixture
def gpo(monkeypatch) -> tuple[Directory, Share]:
    directory, share = Directory(), Share()
    # Both halves exist, as on a GPO that GPMC created.
    share.files[sysvol.join(FOLDER, "Machine", "placeholder")] = b""
    share.files[sysvol.join(FOLDER, "User", "placeholder")] = b""

    def get_gpo(conn: Directory, dn: str) -> dict[str, Any]:
        return {
            "dn": dn,
            "name": GUID,
            "display_name": "Test",
            "version": int(conn.attributes["versionNumber"]),
            "path": f"\\\\{REALM}\\sysvol\\{FOLDER}",
        }

    monkeypatch.setattr(container, "get_gpo", get_gpo)
    monkeypatch.setattr(sysvol, "sysvol_for", lambda conn: share)
    return directory, share


def versions(directory: Directory, share: Share) -> tuple[int, int]:
    """(versionNumber, GPT.INI) — what a client compares."""
    ini = sysvol.parse_gpt_ini(share.read_text(INI))["version"]
    return int(directory.attributes["versionNumber"]), ini


def save_password_length(directory: Directory) -> dict[str, Any]:
    return security.write(directory, DN, "System Access", "MinimumPasswordLength", "12")


def test_a_security_save_that_failed_at_the_registration_is_finished(gpo) -> None:
    directory, share = gpo
    directory.failing = MACHINE

    with pytest.raises(UpstreamUnavailable):
        save_password_length(directory)
    assert versions(directory, share) == (5, 5)

    result = save_password_length(directory)

    assert result["changed"] is True
    assert cse.SECURITY_CSE.lower() in directory.attributes[MACHINE].lower()
    assert versions(directory, share) == (6, 6)
    assert result["version"] == 6


def test_a_security_save_that_failed_between_the_two_versions_is_finished(gpo) -> None:
    directory, share = gpo
    share.failing = INI

    with pytest.raises(UpstreamUnavailable):
        save_password_length(directory)
    assert versions(directory, share) == (6, 5)

    result = save_password_length(directory)

    assert result["changed"] is True
    assert versions(directory, share) == (7, 7)


def test_saving_what_is_already_complete_changes_nothing(gpo) -> None:
    """The point of answering "unchanged": no version, no client re-reading."""
    directory, share = gpo
    save_password_length(directory)
    directory.modified.clear()

    result = save_password_length(directory)

    assert result == {"dn": DN, "changed": False, "version": 6}
    assert directory.modified == []
    assert versions(directory, share) == (6, 6)


def test_an_audit_save_that_failed_at_the_registration_is_finished(gpo) -> None:
    directory, share = gpo
    directory.failing = MACHINE
    logon = "{0cce9215-69ae-11d9-bed3-505054503030}"

    with pytest.raises(UpstreamUnavailable):
        audit_csv.write(directory, DN, {logon: 3})

    result = audit_csv.write(directory, DN, {logon: 3})

    assert result["changed"] is True
    assert cse.AUDIT_CSE.lower() in directory.attributes[MACHINE].lower()
    assert versions(directory, share) == (6, 6)


def _pack(entries: list[dict[str, Any]]) -> bytes:
    """Registry.pol as JSON: the real format needs samba's NDR bindings."""
    return json.dumps(
        [
            {
                "key": entry["key"],
                "value": entry["value"],
                "type_id": entry.get("type_id", entry.get("type")),
                "data": entry["data"],
            }
            for entry in entries
        ]
    ).encode()


def test_an_administrative_template_save_that_failed_at_the_registration_is_finished(
    gpo, monkeypatch
) -> None:
    directory, share = gpo
    monkeypatch.setattr(registry_pol, "build", _pack)
    monkeypatch.setattr(registry_pol, "parse", lambda raw: json.loads(raw) if raw else [])
    directory.failing = MACHINE
    policy = Policy(
        id="Example:Test",
        name="Test",
        policy_class="Machine",
        key="Software\\Policies\\Example",
        value_name="Enabled",
    )

    # Registry.pol is written and the version advanced before the registration.
    with pytest.raises(UpstreamUnavailable):
        writer.apply_state(directory, DN, policy, "Machine", "enabled")
    assert versions(directory, share) == (6, 6)

    result = writer.apply_state(directory, DN, policy, "Machine", "enabled")

    assert result["changed"] is True
    assert cse.REGISTRY_CSE.lower() in directory.attributes[MACHINE].lower()
    # A newly listed extension is only seen by clients once the version moves.
    assert versions(directory, share) == (7, 7)


def _script(directory: Directory) -> dict[str, Any]:
    entry = scripts.Script(command="logon.cmd")
    return scripts.write(directory, DN, "User", "Logon", "cmd", [entry])


def _redirection(directory: Directory) -> dict[str, Any]:
    documents = "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"
    sid = "S-1-5-21-1004336348-1177238915-682003330-513"
    return folders.write(directory, DN, documents, sid, "\\\\srv\\home\\%USERNAME%")


def _drive(directory: Directory) -> dict[str, Any]:
    drive = {
        "uid": "{11111111-1111-1111-1111-111111111111}",
        "kind": "drive",
        "action": "U",
        "properties": {"letter": "P", "path": "\\\\srv\\p"},
    }
    return store.write(directory, DN, "drives", "User", [drive])


@pytest.mark.parametrize(
    ("save", "extension"),
    [
        (_script, cse.SCRIPTS_CSE),
        (_redirection, cse.REDIRECTION_CSE),
        (_drive, cse.DRIVES_CSE),
    ],
    ids=["scripts", "folder redirection", "preferences"],
)
def test_a_user_half_save_that_failed_at_the_registration_is_finished(
    gpo, monkeypatch, save, extension
) -> None:
    directory, share = gpo
    # GPMC's stamp; the second save would otherwise differ by the clock.
    monkeypatch.setattr(store, "_now", lambda: "2026-12-22 10:00:00")
    directory.failing = USER

    with pytest.raises(UpstreamUnavailable):
        save(directory)
    assert versions(directory, share) == (5, 5)

    result = save(directory)

    assert result["changed"] is True
    assert extension.lower() in directory.attributes[USER].lower()
    # The user half counts in the high word.
    assert versions(directory, share) == (5 + 0x10000, 5 + 0x10000)
