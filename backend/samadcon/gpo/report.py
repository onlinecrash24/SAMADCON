"""What a group policy actually contains.

Reads every part of a GPO that carries settings and reports it in one
structure. Read-only throughout — this is the view that says *what is in
there*, which is also the thing to check after every edit in the milestones
that follow.

The parts, and where they live under the GPO's SYSVOL directory::

    Machine|User/Registry.pol                        administrative templates
    Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf security settings
    Machine|User/Scripts/scripts.ini                 startup/logon scripts
    Machine|User/Preferences/<Type>/<Type>.xml       group policy preferences
    Machine|User/VGP/VTLA/.../manifest.xml           Samba's Linux policies

Two decisions shape the implementation:

* **The tree is listed once and matched afterwards**, rather than probed path
  by path. Names on SYSVOL come in whatever case the tool that created them
  used — Samba's provisioning writes ``MACHINE``, Windows writes ``Machine`` —
  and whether a share hides that difference is a server setting. Matching
  against a listing removes the question instead of relying on the answer.
* **Anything present and unrecognised is still reported**, as a file. A report
  that omits what it does not understand reads as "this policy is empty",
  which is the one conclusion it must never invite by accident.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from xml.etree import ElementTree

from samadcon.ad.connection import DirectoryConnection
from samadcon.core.errors import InvalidRequest
from samadcon.gpo import container, cse, folders, registry_pol, sysvol

logger = logging.getLogger(__name__)

HALVES = ("Machine", "User")

REGISTRY_FILE = "Registry.pol"
SECEDIT_PATH = "Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf"
AUDIT_PATH = "Microsoft\\Windows NT\\Audit\\audit.csv"
SCRIPTS_PATH = "Scripts\\scripts.ini"
FDEPLOY_FILE = "Documents & Settings\\fdeploy1.ini"
PREFERENCES_DIR = "Preferences"
VGP_DIR = "VGP"
VGP_MANIFEST = "manifest.xml"

# Structure rather than settings; listing them as unrecognised content is noise.
IGNORED_FILES = frozenset({"gpt.ini", "desktop.ini"})

# The header sections every GptTmpl.inf carries. They say the file is UTF-16
# and which format revision it is — nothing an administrator set, and nothing
# a client applies.
INF_BOILERPLATE = frozenset({"unicode", "version"})

# How deep a policy tree is walked. Preferences sit three levels down and VGP
# four; the bound is here because this walks a network share, and a tree that
# is somehow deeper must not turn a report into an unbounded number of round
# trips.
MAX_DEPTH = 8


def build_report(conn: DirectoryConnection, dn: str) -> dict[str, Any]:
    """Everything one policy holds, in one structure."""
    gpo = container.get_gpo(conn, dn)
    report: dict[str, Any] = {
        "gpo": gpo,
        "status": container.status(conn, gpo),
        "machine": _empty_half(),
        "user": _empty_half(),
        "unreadable": [],
        "empty": True,
    }

    if not gpo["path"]:
        report["unreadable"].append({"path": "", "reason": "no_path"})
        return report

    share = sysvol.sysvol_for(conn)
    try:
        base = sysvol.policy_folder(share, gpo)
    except InvalidRequest as exc:
        reason = "path_mismatch" if exc.code == "gpo_path_mismatch" else "invalid_path"
        report["unreadable"].append({"path": gpo["path"], "reason": reason})
        return report

    children = _listdir(share, base, report["unreadable"])

    for half in HALVES:
        directory = _match(children, half)
        if directory is None:
            # Not an error in itself, but worth saying: a policy without the
            # half it claims to configure is the state that looks like an
            # empty policy and is not one.
            report["unreadable"].append(
                {"path": sysvol.join(base, half), "reason": "half_missing"}
            )
            continue
        report[half.lower()] = _read_half(share, directory, report["unreadable"], name=half)

    report["empty"] = not any(_applies_anything(report[half.lower()]) for half in HALVES)
    return report


def _empty_half() -> dict[str, Any]:
    return {
        "registry": [],
        "registry_count": 0,
        "security": {},
        # The advanced audit policy, computer configuration only.
        "audit": [],
        "scripts": {},
        # User configuration only; there is no computer half for this one.
        "redirection": {},
        "preferences": [],
        "vgp": [],
        "other_files": [],
    }


def _has_content(half: dict[str, Any]) -> bool:
    """Whether there is anything to show for this half."""
    return bool(
        half["registry"]
        or half["security"]
        or half.get("audit")
        or half["scripts"]
        or half["redirection"]
        or half["preferences"]
        or half["vgp"]
        or half["other_files"]
    )


def _understood_content(half: dict[str, Any]) -> bool:
    """Content this module parsed and can vouch for.

    Stricter than having something to show. An empty Samba manifest is a real
    file and belongs in the report — samba-tool leaves one behind when the
    last entry is removed, so it is the normal residue of clearing a policy —
    but it reaches no client, and calling such a policy non-empty sends
    someone hunting for a setting that is not there.
    """
    return bool(
        half["registry"]
        or half["security"]
        or half.get("audit")
        or half["scripts"]
        or half["redirection"]
        or half["preferences"]
        or any(group["entries"] for group in half["vgp"])
    )


def _applies_anything(half: dict[str, Any]) -> bool:
    """Whether this half changes anything on a client.

    An unrecognised file counts. It was not understood, so it is not assumed
    harmless — the one conclusion a report must never invite by accident is
    "this policy is empty".
    """
    return _understood_content(half) or bool(half["other_files"])


REGISTRATION_ATTRIBUTE = {"Machine": "machine_extensions", "User": "user_extensions"}


# Which extension pair each bucket of understood content asks for. The two
# absent keys are deliberate and documented in required_pairs.
_CONTENT_PAIRS = {
    "registry": (cse.REGISTRY_CSE, cse.REGISTRY_TOOL),
    "security": (cse.SECURITY_CSE, cse.SECURITY_TOOL),
    # audit.csv used to land in other_files, so the pair GPMC registers for it
    # read as surplus — and reconciling offered to remove it, which would have
    # left every client ignoring the advanced audit policy.
    "audit": (cse.AUDIT_CSE, cse.AUDIT_TOOL),
    "scripts": (cse.SCRIPTS_CSE, cse.SCRIPTS_TOOL),
    "redirection": (cse.REDIRECTION_CSE, cse.REDIRECTION_TOOL),
}


def required_pairs(half: dict[str, Any]) -> list[tuple[str, str]]:
    """The extension/tool pairs this half's content asks a client to run.

    Per extension rather than per half, which is what
    :func:`registration_problems` says it needs and does not have. Order is
    stable so a caller can compare two calls without sorting.

    Two buckets map to nothing on purpose. ``vgp`` registers no extension —
    Windows ignores those policies and samba-gpupdate runs its extensions
    against every applicable policy anyway — and ``other_files`` is content
    this module did not understand, which is no basis for choosing an
    extension that would claim to apply it.
    """
    pairs: list[tuple[str, str]] = []

    for bucket, pair in _CONTENT_PAIRS.items():
        # .get: a half built before a bucket existed has none of it.
        if half.get(bucket):
            pairs.append(pair)

    for group in half["preferences"]:
        found = _preference_type(group)
        if found is None:
            # An unknown directory under Preferences\. Same reasoning as
            # other_files: not understood is not a licence to guess.
            logger.warning("no preference type for %r", group.get("type"))
            continue
        if group["items"]:
            pairs.extend(found.pairs)

    seen: set[tuple[str, str]] = set()
    return [pair for pair in pairs if not (pair in seen or seen.add(pair))]


def _preference_type(group: dict[str, Any]) -> Any:
    """The catalogue entry a report group belongs to, matched on its file.

    The filename is the stronger key: two types could conceivably share a
    directory name across versions, but Drives.xml is Drives.xml.
    """
    from samadcon.gpo.preferences import catalogue

    filename = (group.get("file") or "").lower()
    directory = (group.get("type") or "").lower()
    for found in catalogue.TYPES.values():
        if found.filename.lower() == filename and found.directory.lower() == directory:
            return found
    return None


def registration_differences(
    gpo: dict[str, Any], report: dict[str, Any]
) -> dict[str, dict[str, list[dict[str, str]]]]:
    """Per half, what registration would have to change to match the content.

    ``missing`` is content no registered extension would apply. Adding those is
    the safe direction: it makes a policy do what it already says it does.

    ``surplus`` is the other way round — an extension registered with nothing
    behind it, so every client in scope fetches the policy each refresh and
    finds it empty. Extensions Windows keeps on purpose are excluded, because
    removing them would undo a state GPMC produces deliberately; see
    :data:`samadcon.gpo.cse.KEEPS_REGISTRATION`.

    Each entry carries the extension's short name beside its GUID, because
    the preview built from this is read by a person.
    """
    differences: dict[str, dict[str, list[dict[str, str]]]] = {}

    for half, attribute in REGISTRATION_ATTRIBUTE.items():
        content = required_pairs(report[half.lower()])
        registered = cse.registered_extensions(gpo.get(attribute))
        wanted = {cse.braced(pair[0]) for pair in content}

        # Named, not just identified: this is shown to someone deciding
        # whether to approve the write, and a GUID does not read.
        missing = [
            {"cse": cse.braced(pair[0]), "tool": cse.braced(pair[1]), "name": cse.name_for(pair[0])}
            for pair in content
            if cse.braced(pair[0]) not in registered
        ]
        surplus = [
            {"cse": guid, "name": cse.name_for(guid)}
            for guid in sorted(registered - wanted - cse.KEEPS_REGISTRATION)
        ]

        differences[half.lower()] = {"missing": missing, "surplus": surplus}
    return differences


def registration_problems(gpo: dict[str, Any], report: dict[str, Any]) -> list[str]:
    """Where a policy's content and its extension registration disagree.

    Two failure modes, opposite directions, both silent in the directory:

    * **Content with no extension registered.** The settings are on SYSVOL and
      reach nobody. This is the failure :mod:`samadcon.gpo.cse` warns about in
      its opening lines — "applies nowhere, and nothing reports it" — and this
      is that report.
    * **An extension registered with nothing to apply.** Every client in scope
      fetches the policy on each refresh and finds it empty.

    The second one is raised only for extensions Windows itself clears, which
    is not all of them. Verified against GPMC: removing the last
    administrative template or the last startup script empties the attribute,
    while removing the last security setting leaves the security pair
    registered and an empty `[Registry Values]` section behind. Flagging that
    would report a state GPMC produces on purpose — see
    :data:`samadcon.gpo.cse.KEEPS_REGISTRATION`.

    Judged on understood content only. An unrecognised file is not evidence
    that a client would apply something, so it must not raise a finding that
    says so.

    Both directions look at the half as a whole rather than at each extension,
    so a half whose security template is filled while only the registry
    extension is registered goes unreported. That is a finding missed, not a
    false one, and closing it needs the report to say which extension each
    piece of content belongs to.
    """
    problems: list[str] = []
    for half, attribute in REGISTRATION_ATTRIBUTE.items():
        has_content = _understood_content(report[half.lower()])
        registered = cse.registered_extensions(gpo.get(attribute))
        clears = registered - cse.KEEPS_REGISTRATION
        if has_content and not registered:
            problems.append(f"{half.lower()}_content_without_extension")
        elif clears and not has_content:
            problems.append(f"{half.lower()}_extension_without_content")
    return problems


def registration_notes(gpo: dict[str, Any], report: dict[str, Any]) -> list[str]:
    """States that look wrong and are not.

    A half whose only registered extension is one Windows keeps, holding
    nothing to apply, is what GPMC leaves behind after the last security
    setting is cleared. It is not a fault, so it is no problem — but the
    policy list shows that half as carrying something, and without a word
    somewhere the colour is a riddle. Saying it plainly beats leaving someone
    to work out why an empty policy looks configured.
    """
    notes: list[str] = []
    for half, attribute in REGISTRATION_ATTRIBUTE.items():
        if _understood_content(report[half.lower()]):
            continue
        registered = cse.registered_extensions(gpo.get(attribute))
        if registered & cse.KEEPS_REGISTRATION:
            notes.append(f"{half.lower()}_extension_kept_without_content")
    return notes


def _note(unreadable: list[dict[str, Any]], path: str, exc: Exception) -> None:
    logger.warning("cannot read %s", path, exc_info=True)
    unreadable.append({"path": path, "reason": type(exc).__name__})


# ---------------------------------------------------------------------------
# Walking the tree
# ---------------------------------------------------------------------------


def _listdir(
    share: sysvol.SysvolConnection, base: str, unreadable: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    try:
        return share.listdir(base)
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, base, exc)
        return []


def _match(entries: list[dict[str, Any]], name: str) -> str | None:
    """The full path of a child called *name*, whatever case it is stored in."""
    wanted = name.lower()
    for entry in entries:
        if entry["name"].lower() == wanted:
            return entry["path"]
    return None


def _walk(
    share: sysvol.SysvolConnection,
    base: str,
    *,
    depth: int = MAX_DEPTH,
    skipped: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Every file below *base*, to a bounded depth.

    A folder the bound leaves unread goes into *skipped*, which the report
    shows beside the files it could not read — the report used to stop there
    without saying so.
    """
    if depth <= 0:
        return []

    files: list[str] = []
    try:
        entries = share.listdir(base)
    except Exception:
        logger.debug("cannot list %s", base, exc_info=True)
        return files

    for entry in entries:
        if not entry["is_directory"]:
            files.append(entry["path"])
        elif depth > 1:
            files.extend(_walk(share, entry["path"], depth=depth - 1, skipped=skipped))
        elif skipped is not None:
            skipped.append(
                {"path": entry["path"], "reason": f"deeper than {MAX_DEPTH} levels, not read"}
            )
    return files


def _find(files: list[str], base: str, relative: str) -> str | None:
    """The file at *base*/*relative*, matched without regard to case."""
    wanted = sysvol.join(base, relative).lower()
    for path in files:
        if path.lower() == wanted:
            return path
    return None


def _under(files: list[str], base: str, directory: str) -> list[str]:
    prefix = sysvol.join(base, directory).lower() + "\\"
    return [path for path in files if path.lower().startswith(prefix)]


# ---------------------------------------------------------------------------
# One half
# ---------------------------------------------------------------------------


def _read_half(
    share: sysvol.SysvolConnection,
    base: str,
    unreadable: list[dict[str, Any]],
    *,
    name: str,
) -> dict[str, Any]:
    half = _empty_half()
    files = _walk(share, base, skipped=unreadable)
    claimed: set[str] = set()

    registry = _find(files, base, REGISTRY_FILE)
    if registry:
        claimed.add(registry.lower())
        half["registry"] = _read_registry(share, registry, unreadable)
        half["registry_count"] = sum(len(group["values"]) for group in half["registry"])

    secedit = _find(files, base, SECEDIT_PATH)
    if secedit:
        claimed.add(secedit.lower())
        half["security"] = _read_ini_sections(share, secedit, unreadable)

    if name == "Machine":
        audit = _find(files, base, AUDIT_PATH)
        if audit:
            claimed.add(audit.lower())
            half["audit"] = _read_audit(share, audit, unreadable)

    scripts = _find(files, base, SCRIPTS_PATH)
    if scripts:
        claimed.add(scripts.lower())
        half["scripts"] = _read_scripts(share, scripts, unreadable)

    if name == "User":
        redirection = _find(files, base, FDEPLOY_FILE)
        if redirection:
            claimed.add(redirection.lower())
            half["redirection"] = _read_redirection(share, redirection, unreadable)

    for path in _under(files, base, PREFERENCES_DIR):
        claimed.add(path.lower())
        if not path.lower().endswith(".xml"):
            continue
        items = _read_xml_items(share, path, unreadable)
        if items is not None:
            parts = path.split("\\")
            half["preferences"].append(
                {"type": parts[-2] if len(parts) > 1 else "", "file": parts[-1], "items": items}
            )

    for path in _under(files, base, VGP_DIR):
        claimed.add(path.lower())
        if path.rsplit("\\", 1)[-1].lower() != VGP_MANIFEST:
            continue
        manifest = _read_vgp_manifest(share, path, unreadable)
        if manifest is not None:
            half["vgp"].append({"path": path, **manifest})

    half["other_files"] = [
        {"path": path, "name": path.rsplit("\\", 1)[-1]}
        for path in files
        if path.lower() not in claimed and path.rsplit("\\", 1)[-1].lower() not in IGNORED_FILES
    ]
    return half


# ---------------------------------------------------------------------------
# The individual formats
# ---------------------------------------------------------------------------


def _read_registry(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    try:
        return registry_pol.by_key(registry_pol.parse(share.read(path)))
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return []


def _read_audit(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """``audit.csv`` — the configured subcategories, named in both languages.

    A subcategory the catalogue does not know keeps its GUID as its name:
    shown, not dropped, like anything else this report does not recognise.
    """
    from samadcon.gpo import audit_csv

    try:
        parsed = audit_csv.parse(share.read(path))
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return []

    order = list(audit_csv.SUBCATEGORIES)
    found = []
    for guid, value in parsed.settings().items():
        german, english = audit_csv.SUBCATEGORIES.get(guid, (guid, guid))
        found.append({"guid": guid, "de": german, "en": english, "value": value})
    found.sort(key=lambda item: order.index(item["guid"]) if item["guid"] in order else len(order))
    return found


def _read_ini_sections(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> dict[str, Any]:
    """``GptTmpl.inf`` — password policy, user rights, restricted groups.

    UTF-16 with a BOM, which :meth:`SysvolConnection.read_text` handles. The
    section names are the ones an administrator sees in the security editor,
    so they are passed through rather than translated into a vocabulary of
    our own.

    ``[Unicode]`` and ``[Version]`` are dropped. Every tool that writes this
    file writes them — ``Unicode=yes``, ``signature="$CHICAGO$"``,
    ``Revision=1`` — and they configure nothing. Reported as settings, they
    made a template holding no policy at all look like one holding two.
    """
    try:
        text = share.read_text(path)
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return {}

    sections: dict[str, list[dict[str, str]]] = {}
    current = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip()
            sections.setdefault(current, [])
            continue
        if not current or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        sections[current].append({"name": name.strip(), "value": value.strip()})

    return {
        name: values
        for name, values in sections.items()
        if values and name.lower() not in INF_BOILERPLATE
    }


def _read_scripts(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> dict[str, Any]:
    """``scripts.ini`` — startup/shutdown or logon/logoff commands.

    Numbered keys per section: ``0CmdLine``, ``0Parameters``, ``1CmdLine`` and
    so on. Pairing them up is what makes the file readable.
    """
    try:
        text = share.read_text(path)
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return {}

    sections: dict[str, dict[int, dict[str, str]]] = {}
    current = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if not current or "=" not in stripped:
            continue

        key, _, value = stripped.partition("=")
        key = key.strip()
        # ASCII digits only: "²".isdigit() is true and int("²") raises, and
        # one such key in a prepared scripts.ini ended the whole report
        # (Rowie, A-4). Leading ones, as the index is written.
        digits = key[: len(key) - len(key.lstrip("0123456789"))]
        if not digits:
            continue
        field = key[len(digits) :].lower()
        entry = sections[current].setdefault(int(digits[:9]), {})
        entry[field] = value.strip()

    return {
        name: [scripts[index] for index in sorted(scripts)]
        for name, scripts in sections.items()
        if scripts
    }


def _read_redirection(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> dict[str, Any]:
    """``fdeploy1.ini`` — which user folders point somewhere else.

    Read-only for now, and reported rather than edited: the option keys beside
    ``FullPath`` are not on evidence yet, and a folder redirection written
    wrong relocates people's profiles.
    """
    try:
        parsed = folders.parse(share.read_text(path))
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return {}

    return parsed if parsed["folders"] or parsed["other"] else {}


def _shown(attributes: Any) -> tuple[dict[str, Any], bool]:
    """An element's attributes for the report, and whether a password was cut.

    The report is saved as a file and handed on; a `cpassword` in it would be
    the password itself, the key being public since 2014 (Rowie, A-1).
    """
    from samadcon.gpo.preferences import xmlfile

    return xmlfile.without_secrets(dict(attributes))


def _read_xml_items(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> list[dict[str, Any]] | None:
    """One preference or VGP file, element by element.

    Reported generically. Every preference type spells its attributes
    differently, and inventing a common vocabulary would lose exactly the
    detail someone reads a report for.
    """
    try:
        raw = share.read(path)
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return None

    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        _note(unreadable, path, exc)
        return None

    items = []
    for element in root:
        item: dict[str, Any] = {
            "element": _tag(element),
            "attributes": _shown(element.attrib)[0],
            "filters": [],
        }
        for child in element:
            if _tag(child) == "Filters":
                item["filters"] = [
                    {"element": _tag(entry), "attributes": _shown(entry.attrib)[0]}
                    for entry in child
                ]
            else:
                # Properties carry the setting itself; the item element carries
                # only its name and action.
                attributes, has_password = _shown(child.attrib)
                shown: dict[str, Any] = {"element": _tag(child), "attributes": attributes}
                if has_password:
                    shown["has_password"] = True
                item.setdefault("properties", []).append(shown)
        items.append(item)
    return items


def _read_vgp_manifest(
    share: sysvol.SysvolConnection, path: str, unreadable: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """One Samba policy manifest: its name, and the entries it holds.

    Not read with :func:`_read_xml_items` the way preferences are. That walks
    the root's children, which for a manifest is exactly one element —
    ``policysetting`` — so every Samba policy reported itself as the single
    line "policysetting", identically whether it held ten entries or none.

    The shape is fixed and worth descending into::

        vgppolicy
          policysetting
            name, description, apply_mode
            data
              <one element per entry>

    Entries carry their content as child text rather than as attributes, which
    is the other half of why the generic reader showed nothing useful.
    """
    try:
        raw = share.read(path)
    except Exception as exc:  # noqa: BLE001
        _note(unreadable, path, exc)
        return None

    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        _note(unreadable, path, exc)
        return None

    setting = _child(root, "policysetting")
    if setting is None:
        # Present, parseable, and not shaped like a manifest. Reporting it as
        # unreadable beats reporting it as empty.
        _note(unreadable, path, ValueError("no policysetting element"))
        return None

    data = _child(setting, "data")
    entries = []
    for element in data if data is not None else []:
        entries.append(
            {
                "element": _tag(element),
                "fields": [
                    {"name": _tag(child), "value": (child.text or "").strip()}
                    for child in element
                ],
                "text": (element.text or "").strip() if len(element) == 0 else "",
            }
        )

    return {
        "name": _text_of(setting, "name"),
        "description": _text_of(setting, "description"),
        "entries": entries,
    }


def _child(element: Any, name: str) -> Any | None:
    for child in element:
        if _tag(child) == name:
            return child
    return None


def _text_of(element: Any, name: str) -> str:
    child = _child(element, name)
    return (child.text or "").strip() if child is not None else ""


def _tag(element: Any) -> str:
    """The element name without its namespace."""
    return str(element.tag).rsplit("}", 1)[-1]


# ---------------------------------------------------------------------------
# HTML export
# ---------------------------------------------------------------------------


# What the attachable report says in its own voice, in the language the
# console is being used in. Not the domain's words: section names, registry
# keys and attribute names come from the policy and are passed through, since
# translating what GPMC wrote would be inventing a second name for it.
_REPORT_TEXT: dict[str, dict[str, str]] = {
    "en": {
        "identifier": "Identifier",
        "path": "Path",
        "version": "Version",
        "computer_half": "Computer half",
        "user_half": "User half",
        "enabled": "enabled",
        "disabled": "disabled",
        "computer": "Computer",
        "user": "User",
        "empty": "This policy holds no settings.",
        "unreadable": "Not readable",
        "configuration": "{half} configuration",
        "templates": "Administrative templates",
        "security": "Security settings",
        "audit": "Advanced audit policy",
        "lang": "en",
        "audit_0": "No auditing",
        "audit_1": "Success",
        "audit_2": "Failure",
        "audit_3": "Success and failure",
        "scripts": "Scripts",
        "redirection": "Folder redirection",
        "preferences": "Preferences",
        "other_files": "Other files",
        "samba_policy": "Samba policy",
        "no_entries": "No entries.",
        "col_value": "Value",
        "col_type": "Type",
        "col_data": "Data",
        "col_folder": "Folder",
        "col_applies": "Applies to",
        "col_target": "Target",
        "col_item": "Item",
        "col_attributes": "Attributes",
    },
    "de": {
        "identifier": "Kennung",
        "path": "Pfad",
        "version": "Version",
        "computer_half": "Computerkonfiguration",
        "user_half": "Benutzerkonfiguration",
        "enabled": "aktiviert",
        "disabled": "deaktiviert",
        "computer": "Computer",
        "user": "Benutzer",
        "empty": "Diese Richtlinie enthält keine Einstellungen.",
        "unreadable": "Nicht lesbar",
        "configuration": "{half}konfiguration",
        "templates": "Administrative Vorlagen",
        "security": "Sicherheitseinstellungen",
        "audit": "Erweiterte Überwachungsrichtlinie",
        "lang": "de",
        "audit_0": "Keine Überwachung",
        "audit_1": "Erfolg",
        "audit_2": "Fehler",
        "audit_3": "Erfolg und Fehler",
        "scripts": "Skripte",
        "redirection": "Ordnerumleitung",
        "preferences": "Preferences",
        "other_files": "Weitere Dateien",
        "samba_policy": "Samba-Richtlinie",
        "no_entries": "Keine Einträge.",
        "col_value": "Wert",
        "col_type": "Typ",
        "col_data": "Daten",
        "col_folder": "Ordner",
        "col_applies": "Gilt für",
        "col_target": "Ziel",
        "col_item": "Element",
        "col_attributes": "Attribute",
    },
}


def _text(language: str) -> dict[str, str]:
    """The label table for a language, falling back to English.

    A language we have no table for gets English rather than an empty report:
    a missing translation should cost a reader nothing but familiarity.
    """
    return _REPORT_TEXT.get(language, _REPORT_TEXT["en"])


def to_html(report: dict[str, Any], language: str = "en") -> str:
    """The same report as a standalone HTML file.

    For attaching to a change record or a ticket, where a link into a console
    behind a login is no use. Deliberately one file, styles inline, no scripts.

    In the language the console is being used in, because the record it is
    attached to is written in that language too. Only the report's own words
    are translated — see _REPORT_TEXT.
    """
    gpo = report["gpo"]
    text = _text(language)
    title = gpo["display_name"] or gpo["guid"]

    parts: list[str] = [
        "<!doctype html>",
        f'<html lang="{_esc(language)}"><head><meta charset="utf-8">',
        f"<title>{_esc(title)}</title>",
        "<style>",
        "body{font:14px/1.5 system-ui,sans-serif;margin:2rem;max-width:60rem;color:#20222f}",
        "h1{font-size:1.4rem} h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #ddd}",
        "h3{font-size:1rem;margin-top:1.2rem} h4{font-size:.95rem;margin:.8rem 0 .2rem}",
        "table{border-collapse:collapse;width:100%;margin:.5rem 0}",
        "th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #eee;vertical-align:top}",
        "th{color:#5f6275;font-weight:500}",
        "code{font-family:ui-monospace,monospace;font-size:.9em}",
        ".muted{color:#5f6275}",
        "</style></head><body>",
        f"<h1>{_esc(title)}</h1>",
        "<table>",
        f"<tr><th>{text['identifier']}</th><td><code>{_esc(gpo['guid'])}</code></td></tr>",
        f"<tr><th>{text['path']}</th><td><code>{_esc(gpo['path'] or '')}</code></td></tr>",
        f"<tr><th>{text['version']}</th><td>{text['computer']} "
        f"{gpo['machine_version']} / {text['user']} {gpo['user_version']}</td></tr>",
        f"<tr><th>{text['computer_half']}</th>"
        f"<td>{text['enabled'] if gpo['machine_enabled'] else text['disabled']}</td></tr>",
        f"<tr><th>{text['user_half']}</th>"
        f"<td>{text['enabled'] if gpo['user_enabled'] else text['disabled']}</td></tr>",
        "</table>",
    ]

    if report.get("empty"):
        parts.append(f'<p class="muted">{text["empty"]}</p>')

    for half in HALVES:
        parts.extend(_half_html(half, report[half.lower()], text))

    if report["unreadable"]:
        parts.append(f"<h2>{text['unreadable']}</h2><ul>")
        for item in report["unreadable"]:
            parts.append(f"<li><code>{_esc(item['path'])}</code> — {_esc(item['reason'])}</li>")
        parts.append("</ul>")

    parts.append("</body></html>")
    return "\n".join(parts)


def _half_html(name: str, half: dict[str, Any], text: dict[str, str]) -> list[str]:
    if not _has_content(half):
        return []

    # "Computer configuration" in English, one word in German. The
    # template decides, not a join.
    heading = text["configuration"].format(
        half=text["computer"] if name == "Machine" else text["user"]
    )
    parts = [f"<h2>{heading}</h2>"]

    if half["registry"]:
        parts.append(f"<h3>{text['templates']}</h3>")
        for group in half["registry"]:
            parts.append(f"<h4><code>{_esc(group['key'])}</code></h4><table>")
            parts.append(
                f"<tr><th>{text['col_value']}</th><th>{text['col_type']}</th>"
                f"<th>{text['col_data']}</th></tr>"
            )
            for value in group["values"]:
                parts.append(
                    f"<tr><td>{_esc(value['value'])}</td>"
                    f"<td class='muted'>{_esc(value['type'])}</td>"
                    f"<td>{_esc(value['display'])}</td></tr>"
                )
            parts.append("</table>")

    if half["security"]:
        parts.append(f"<h3>{text['security']}</h3>")
        for section, values in half["security"].items():
            parts.append(f"<h4>{_esc(section)}</h4><table>")
            for value in values:
                parts.append(
                    f"<tr><td>{_esc(value['name'])}</td><td>{_esc(value['value'])}</td></tr>"
                )
            parts.append("</table>")

    if half.get("audit"):
        parts.append(f"<h3>{text['audit']}</h3><table>")
        for item in half["audit"]:
            parts.append(
                f"<tr><td>{_esc(item[text['lang']])}</td>"
                f"<td>{_esc(_audit_value(text, item['value']))}</td></tr>"
            )
        parts.append("</table>")

    if half["scripts"]:
        parts.append(f"<h3>{text['scripts']}</h3>")
        for section, scripts in half["scripts"].items():
            parts.append(f"<h4>{_esc(section)}</h4><table>")
            for script in scripts:
                parts.append(
                    f"<tr><td><code>{_esc(script.get('cmdline', ''))}</code></td>"
                    f"<td>{_esc(script.get('parameters', ''))}</td></tr>"
                )
            parts.append("</table>")

    if half["redirection"]:
        parts.append(f"<h3>{text['redirection']}</h3><table>")
        parts.append(
            f"<tr><th>{text['col_folder']}</th><th>{text['col_applies']}</th>"
            f"<th>{text['col_target']}</th></tr>"
        )
        for folder in half["redirection"]["folders"]:
            for target in folder["targets"] or [{"sid": "", "path": ""}]:
                parts.append(
                    f"<tr><td><code>{_esc(folder['guid'])}</code></td>"
                    f"<td>{_esc(target['sid'])}</td>"
                    f"<td><code>{_esc(target['path'])}</code></td></tr>"
                )
        parts.append("</table>")

    for group in half["preferences"]:
        parts.append(f"<h3>{text['preferences']} — {_esc(group['type'])}</h3><table>")
        parts.append(
            f"<tr><th>{text['col_item']}</th><th>{text['col_attributes']}</th></tr>"
        )
        for item in group["items"]:
            parts.append(
                f"<tr><td>{_esc(item['element'])}</td>"
                f"<td>{_esc(_attributes(item['attributes']))}</td></tr>"
            )
        parts.append("</table>")

    for group in half["vgp"]:
        heading = group["name"] or text["samba_policy"]
        parts.append(f"<h3>{_esc(heading)}</h3>")
        parts.append(f"<p><code>{_esc(group['path'])}</code></p>")
        if not group["entries"]:
            # Said outright. An empty manifest is what samba-tool leaves behind
            # when the last entry is removed, so it is a normal state rather
            # than a fault — but a heading with nothing under it reads as a
            # report that gave up.
            parts.append(f"<p>{text['no_entries']}</p>")
            continue
        parts.append("<table>")
        for entry in group["entries"]:
            fields = ", ".join(f"{field['name']}={field['value']}" for field in entry["fields"])
            parts.append(
                f"<tr><td>{_esc(entry['element'])}</td>"
                f"<td>{_esc(fields or entry['text'])}</td></tr>"
            )
        parts.append("</table>")

    if half["other_files"]:
        parts.append(f"<h3>{text['other_files']}</h3><ul>")
        for item in half["other_files"]:
            parts.append(f"<li><code>{_esc(item['path'])}</code></li>")
        parts.append("</ul>")

    return parts


def _attributes(attributes: dict[str, str]) -> str:
    return ", ".join(f"{key}={value}" for key, value in attributes.items())


def _esc(text: Any) -> str:
    """Escape for HTML.

    Everything in a report comes off a share that is writable by more accounts
    than one might assume, so nothing goes in unescaped.
    """
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# ---------------------------------------------------------------------------
# The same report as Markdown
# ---------------------------------------------------------------------------


def to_markdown(report: dict[str, Any], language: str = "en") -> str:
    """The report as Markdown, for a reader that is a program.

    Asked for by a tester who hands reports to a language model. Section for
    section what to_html writes, with the same words from _REPORT_TEXT, so
    the two cannot tell different stories about one policy.

    Nothing here sends anything anywhere: it is a file, and what becomes of
    it is up to whoever downloads it.
    """
    from samadcon import __version__

    gpo = report["gpo"]
    text = _text(language)
    state = lambda enabled: text["enabled"] if enabled else text["disabled"]  # noqa: E731

    lines: list[str] = [
        f"# {_md(gpo['display_name'] or gpo['guid'])}",
        "",
        f"- **{text['identifier']}:** {_md_code(gpo['guid'])}",
        f"- **{text['path']}:** {_md_code(gpo['path'] or '')}",
        f"- **{text['version']}:** {text['computer']} {gpo['machine_version']} / "
        f"{text['user']} {gpo['user_version']}",
        f"- **{text['computer_half']}:** {state(gpo['machine_enabled'])}",
        f"- **{text['user_half']}:** {state(gpo['user_enabled'])}",
        "",
        f"SAMADCON {__version__}",
        "",
    ]

    if report.get("empty"):
        lines += [text["empty"], ""]

    for half in HALVES:
        lines += _half_markdown(half, report[half.lower()], text)

    if report["unreadable"]:
        lines += [f"## {text['unreadable']}", ""]
        lines += [
            f"- {_md_code(item['path'])} — {_md(item['reason'])}" for item in report["unreadable"]
        ]
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _half_markdown(name: str, half: dict[str, Any], text: dict[str, str]) -> list[str]:
    if not _has_content(half):
        return []

    heading = text["configuration"].format(
        half=text["computer"] if name == "Machine" else text["user"]
    )
    lines = [f"## {heading}", ""]

    if half["registry"]:
        lines += [f"### {text['templates']}", ""]
        for group in half["registry"]:
            lines += [f"#### {_md_code(group['key'])}", ""]
            lines += _md_table(
                [text["col_value"], text["col_type"], text["col_data"]],
                [
                    [_md(value["value"]), _md(value["type"]), _md(value["display"])]
                    for value in group["values"]
                ],
            )

    if half["security"]:
        lines += [f"### {text['security']}", ""]
        for section, values in half["security"].items():
            lines += [f"#### {_md(section)}", ""]
            lines += _md_table(
                [text["col_item"], text["col_value"]],
                [[_md(value["name"]), _md(value["value"])] for value in values],
            )

    if half.get("audit"):
        lines += [f"### {text['audit']}", ""]
        lines += _md_table(
            [text["col_item"], text["col_value"]],
            [
                [_md(item[text["lang"]]), _md(_audit_value(text, item["value"]))]
                for item in half["audit"]
            ],
        )

    if half["scripts"]:
        lines += [f"### {text['scripts']}", ""]
        for section, scripts in half["scripts"].items():
            lines += [f"#### {_md(section)}", ""]
            lines += _md_table(
                [text["col_item"], text["col_attributes"]],
                [
                    [_md_code(script.get("cmdline", "")), _md(script.get("parameters", ""))]
                    for script in scripts
                ],
            )

    if half["redirection"]:
        lines += [f"### {text['redirection']}", ""]
        lines += _md_table(
            [text["col_folder"], text["col_applies"], text["col_target"]],
            [
                [_md_code(folder["guid"]), _md(target["sid"]), _md_code(target["path"])]
                for folder in half["redirection"]["folders"]
                for target in (folder["targets"] or [{"sid": "", "path": ""}])
            ],
        )

    for group in half["preferences"]:
        lines += [f"### {text['preferences']} — {_md(group['type'])}", ""]
        lines += _md_table(
            [text["col_item"], text["col_attributes"]],
            [
                [_md(item["element"]), _md(_attributes(item["attributes"]))]
                for item in group["items"]
            ],
        )

    for group in half["vgp"]:
        heading = _md(group["name"] or text["samba_policy"])
        lines += [f"### {heading}", "", _md_code(group["path"]), ""]
        if not group["entries"]:
            lines += [text["no_entries"], ""]
            continue
        lines += _md_table(
            [text["col_item"], text["col_value"]],
            [
                [
                    _md(entry["element"]),
                    _md(
                        ", ".join(f"{field['name']}={field['value']}" for field in entry["fields"])
                        or entry["text"]
                    ),
                ]
                for entry in group["entries"]
            ],
        )

    if half["other_files"]:
        lines += [f"### {text['other_files']}", ""]
        lines += [f"- {_md_code(item['path'])}" for item in half["other_files"]]
        lines.append("")

    return lines


def _md_table(head: list[str], rows: list[list[str]]) -> list[str]:
    return [
        "| " + " | ".join(head) + " |",
        "| " + " | ".join("---" for _ in head) + " |",
        *("| " + " | ".join(row) + " |" for row in rows),
        "",
    ]


_MD_SPECIAL = re.compile(r"([\\|`*_<\[#])")
_MD_BREAK = re.compile(r"\r\n|\r|\n")
# What GFM turns into a link by itself: a scheme, and a bare "www.". A
# backslash before the colon or the dot stops that and prints as nothing
# (Rowie, A-3).
_MD_AUTOLINK = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:(?=//)|\bwww\.", re.IGNORECASE)


def _audit_value(text: dict[str, str], value: Any) -> str:
    """The words for an audit setting, or the number when there are none.

    audit.csv is read as it lies in SYSVOL, and any integer in it got this
    far: a 7 had no words and ended the report (Rowie, A-4).
    """
    return text.get(f"audit_{value}", str(value))


def _md(value: Any) -> str:
    """One value as Markdown text that cannot change the document's shape.

    A pipe would end a table cell, a line break the row, and a ``#`` after a
    break would start a heading; a bracket could pose as a link and an angle
    bracket as HTML. Everything comes off SYSVOL, so everything goes through
    here. This protects the shape — it does not make the words harmless to a
    model that reads them, which is why the console says so at the export.
    """
    text = _MD_BREAK.sub(" ", str(value if value is not None else "")).strip()
    escaped = _MD_SPECIAL.sub(r"\\\1", text)
    return _MD_AUTOLINK.sub(lambda found: found[0][:-1] + "\\" + found[0][-1], escaped)


def _md_code(value: Any) -> str:
    """A value as a code span. Backslashes stay as they are in one, which is
    what a path wants; a backtick cannot be escaped inside, so it becomes an
    apostrophe, and a pipe still has to be escaped for a table."""
    text = _MD_BREAK.sub(" ", str(value if value is not None else "")).strip()
    if not text:
        return ""
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"
