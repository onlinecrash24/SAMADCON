"""Navigation and generic object access.

The container tree, object lists and the raw attribute editor. Type-specific
behaviour (users, groups, computers, OUs) lives in the sibling modules; this
one deals with whatever an object happens to be.
"""

from __future__ import annotations

import logging
from typing import Any

from samadcon.ad import uac, values
from samadcon.ad.connection import (
    SCOPE_BASE,
    SCOPE_ONELEVEL,
    SCOPE_SUBTREE,
    DirectoryConnection,
)
from samadcon.core.audit import SENSITIVE_ATTRIBUTES
from samadcon.core.errors import Conflict, InvalidRequest, NotFound

logger = logging.getLogger(__name__)

# Attributes every list view needs. Kept small — a container with 2000 objects
# should not drag half the schema across the network.
SUMMARY_ATTRS = [
    "distinguishedName",
    "objectClass",
    "objectGUID",
    "objectSid",
    "name",
    "displayName",
    "description",
    "sAMAccountName",
    "userPrincipalName",
    "userAccountControl",
    "groupType",
    "mail",
    "whenCreated",
    "whenChanged",
    "showInAdvancedViewOnly",
]

# objectClass -> object type, most specific first.
_TYPE_BY_CLASS: list[tuple[str, str]] = [
    ("computer", "computer"),
    ("msDS-GroupManagedServiceAccount", "managed_service_account"),
    ("msDS-ManagedServiceAccount", "managed_service_account"),
    ("user", "user"),
    ("group", "group"),
    ("organizationalUnit", "organizational_unit"),
    ("builtinDomain", "builtin"),
    ("domainDNS", "domain"),
    ("contact", "contact"),
    ("groupPolicyContainer", "gpo"),
    ("printQueue", "printer"),
    ("volume", "shared_folder"),
    ("msDS-PasswordSettings", "password_settings"),
    ("site", "site"),
    ("subnet", "subnet"),
    ("nTDSDSA", "ntds_settings"),
    ("server", "server"),
    ("dnsZone", "dns_zone"),
    ("dnsNode", "dns_node"),
    ("lostAndFound", "container"),
    # Two more of ADUC's advanced-view containers. Both carry
    # showInAdvancedViewOnly, so the plain view leaves them out on its own —
    # but the tree filter has to name their classes or they never appear at
    # all, and a tester comparing against the original saw exactly these two
    # missing.
    ("msDS-QuotaContainer", "container"),
    ("msTPM-InformationObjectsContainer", "container"),
    ("container", "container"),
]

# Object types that can hold children and therefore appear in the tree.
CONTAINER_TYPES = frozenset(
    {"domain", "organizational_unit", "container", "builtin", "site", "server"}
)

# Filter fragments per type, for the list view's type filter.
_FILTER_BY_TYPE: dict[str, str] = {
    "user": "(&(objectCategory=person)(objectClass=user))",
    "computer": "(objectCategory=computer)",
    "group": "(objectCategory=group)",
    "contact": "(objectCategory=contact)",
    "organizational_unit": "(objectCategory=organizationalUnit)",
    "container": "(objectCategory=container)",
    "gpo": "(objectClass=groupPolicyContainer)",
    "printer": "(objectCategory=printQueue)",
    "shared_folder": "(objectCategory=volume)",
    "managed_service_account": "(objectClass=msDS-GroupManagedServiceAccount)",
}


def type_for_class(class_name: str) -> str:
    """The type a single objectClass maps to, without an entry to inspect.

    :func:`object_type` answers this for a directory entry. Callers that hold
    a class name rather than an object — anything declaring "these classes
    matter to me" and then comparing against the type a node reports — need
    the same table, and reimplementing the lookup is how the two answers start
    to disagree.
    """
    lowered = class_name.lower()
    for name, type_name in _TYPE_BY_CLASS:
        if name.lower() == lowered:
            return type_name
    return "object"


def object_type(entry: Any) -> str:
    classes = {c.lower() for c in values.as_list(entry, "objectClass")}
    for class_name, type_name in _TYPE_BY_CLASS:
        if class_name.lower() in classes:
            return type_name
    return "object"


def summarize(entry: Any) -> dict[str, Any]:
    """Compact representation for lists and trees."""
    dn = values.as_str(entry, "distinguishedName") or str(entry.dn)
    otype = object_type(entry)
    uac_value = values.as_int(entry, "userAccountControl")

    summary: dict[str, Any] = {
        "dn": dn,
        "name": values.as_str(entry, "name") or values.name_from_dn(dn),
        "type": otype,
        "display_name": values.as_str(entry, "displayName"),
        "description": values.as_str(entry, "description"),
        "guid": values.guid_to_str(values.as_bytes(entry, "objectGUID")),
        "when_created": values.as_generalized_time(entry, "whenCreated"),
        "when_changed": values.as_generalized_time(entry, "whenChanged"),
        "is_container": otype in CONTAINER_TYPES,
        "advanced_only": values.as_bool(entry, "showInAdvancedViewOnly", False),
    }

    sid = values.sid_to_str(values.as_bytes(entry, "objectSid"))
    if sid:
        summary["sid"] = sid

    account_name = values.as_str(entry, "sAMAccountName")
    if account_name:
        summary["sam_account_name"] = account_name

    if otype in ("user", "computer", "managed_service_account"):
        summary["upn"] = values.as_str(entry, "userPrincipalName")
        summary["mail"] = values.as_str(entry, "mail")
        summary["disabled"] = uac.is_disabled(uac_value)

    if otype == "group":
        group_type = values.as_int(entry, "groupType")
        summary["group_scope"] = group_scope_name(group_type)
        summary["security_group"] = is_security_group(group_type)

    return summary


# ---------------------------------------------------------------------------
# Group type helpers (needed here because lists show them)
# ---------------------------------------------------------------------------

GROUP_TYPE_SYSTEM = 0x00000001
GROUP_TYPE_GLOBAL = 0x00000002
GROUP_TYPE_DOMAIN_LOCAL = 0x00000004
GROUP_TYPE_UNIVERSAL = 0x00000008
GROUP_TYPE_SECURITY = 0x80000000


def group_scope_name(group_type: int | None) -> str | None:
    if group_type is None:
        return None
    if group_type & GROUP_TYPE_UNIVERSAL:
        return "universal"
    if group_type & GROUP_TYPE_DOMAIN_LOCAL:
        return "domain_local"
    if group_type & GROUP_TYPE_GLOBAL:
        return "global"
    return None


def is_security_group(group_type: int | None) -> bool:
    # AD stores groupType as a signed 32-bit integer, so a security group
    # arrives as a negative number. Python's arbitrary-precision & handles the
    # two's-complement form correctly, so this works for both encodings.
    if group_type is None:
        return False
    return bool(group_type & GROUP_TYPE_SECURITY)


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

# The columns a list can be sorted by, and the attribute the server sorts on.
#
# Sorting happens on the server, with the LDAP server-side sort control, and
# it has to: a list capped at 2 000 of 10 000 objects is only "the first
# 2 000" if the server orders them before it cuts. Sorted here afterwards,
# the 2 000 are whichever ones the server happened to return first, and
# the tester saw exactly that — user 000140, then 000497, then 000581.
#
# "name" is the RDN, as ADUC's Name column is. "type" sorts by
# objectCategory, a single-valued DN that groups the classes the way the
# column shows them; objectClass would not do, being multi-valued.
SORT_ATTRIBUTES: dict[str, str] = {
    "name": "name",
    "type": "objectCategory",
    "description": "description",
}

# The columns a list may show beyond name, type and description — ADUC's
# Add/Remove Columns, give or take. Each is one attribute, read only when
# asked for (a list of 10 000 rows should not carry twenty attributes each
# for the three that are shown), rendered as text, and sortable on the
# server like the three above. Dates come out as ISO 8601 for the browser
# to format; lastLogonTimestamp is a FILETIME, the when* pair is
# GeneralizedTime, and the two are not the same encoding.
LIST_COLUMNS: dict[str, str] = {
    "display_name": "displayName",
    "sam_account_name": "sAMAccountName",
    "upn": "userPrincipalName",
    "mail": "mail",
    "title": "title",
    "department": "department",
    "company": "company",
    "office": "physicalDeliveryOfficeName",
    "telephone": "telephoneNumber",
    "mobile": "mobile",
    "city": "l",
    "state": "st",
    "postal_code": "postalCode",
    "country": "co",
    "employee_id": "employeeID",
    "manager": "manager",
    "dns_host_name": "dNSHostName",
    "operating_system": "operatingSystem",
    "when_created": "whenCreated",
    "when_changed": "whenChanged",
    "last_logon": "lastLogonTimestamp",
}
_FILETIME_COLUMNS = frozenset({"last_logon"})
_GENERALIZED_TIME_COLUMNS = frozenset({"when_created", "when_changed"})
SORT_ATTRIBUTES.update(LIST_COLUMNS)


def column_attributes(columns: list[str] | None) -> list[str]:
    """The attributes to read for *columns*, or an error naming the first unknown."""
    attrs: list[str] = []
    for column in columns or []:
        attribute = LIST_COLUMNS.get(column)
        if attribute is None:
            raise InvalidRequest(
                f"Unknown column: {column}", code="unknown_column", context={"column": column},
            )
        if attribute not in attrs:
            attrs.append(attribute)
    return attrs


def render_columns(entry: Any, columns: list[str] | None) -> dict[str, str | None]:
    """The requested columns as text, dates as ISO 8601, absent as None."""
    out: dict[str, str | None] = {}
    for column in columns or []:
        attribute = LIST_COLUMNS[column]
        if column in _FILETIME_COLUMNS:
            moment = values.as_filetime(entry, attribute)
            out[column] = moment.isoformat() if moment else None
        elif column in _GENERALIZED_TIME_COLUMNS:
            moment = values.as_generalized_time(entry, attribute)
            out[column] = moment.isoformat() if moment else None
        else:
            out[column] = values.as_str(entry, attribute)
    return out


def sort_control(sort: str, descending: bool) -> str:
    """The server-side sort control, in ldb's string form.

    ``server_sort:<critical>:<reverse>:<attribute>`` — read out of
    ldb_controls.c rather than remembered. Not critical: a server without
    the control answers unsorted rather than refusing, and unsorted is what
    this had anyway. Samba's AD DC loads the server_sort module, so it does
    honour it.
    """
    if sort not in SORT_ATTRIBUTES:
        raise InvalidRequest(
            f"Unknown sort column: {sort}",
            code="unknown_sort_column",
            context={"column": sort},
        )
    return f"server_sort:0:{1 if descending else 0}:{SORT_ATTRIBUTES[sort]}"


def list_children(
    conn: DirectoryConnection,
    dn: str,
    *,
    types: list[str] | None = None,
    query: str | None = None,
    include_advanced: bool = False,
    max_results: int = 2000,
    sort: str = "name",
    descending: bool = False,
    columns: list[str] | None = None,
) -> dict[str, Any]:
    """One level below *dn*, the way ADUC's right-hand pane shows it."""
    expression = build_filter(types=types, query=query, include_advanced=include_advanced)
    result = conn.search(
        dn,
        scope=SCOPE_ONELEVEL,
        expression=expression,
        attrs=[*SUMMARY_ATTRS, *column_attributes(columns)],
        controls=[sort_control(sort, descending)],
        max_results=max_results,
    )
    entries = [{**summarize(entry), "columns": render_columns(entry, columns)} for entry in result]
    # Containers first, as the MMC does. Python's sort is stable, so within
    # each half the server's order — the one that was asked for — stands.
    # Sorting by name here again would undo a sort by anything else.
    entries.sort(key=lambda item: not item["is_container"])
    return {"parent": dn, "entries": entries, "truncated": result.truncated}


# Object classes that make a node a branch of the navigation tree.
CONTAINER_FILTER = (
    "(|(objectClass=organizationalUnit)(objectClass=container)"
    "(objectClass=builtinDomain)(objectClass=domainDNS)(objectClass=lostAndFound)"
    "(objectClass=msDS-QuotaContainer)(objectClass=msTPM-InformationObjectsContainer))"
)

# Above this many siblings, the per-node "can this be expanded?" probe is
# skipped: one cheap search each is fine for a dozen nodes and wasteful for a
# hundred. The tree then falls back to showing an expander until proven empty.
MAX_EXPANDER_PROBES = 60


def _tree_filter(include_advanced: bool, container_filter: str = CONTAINER_FILTER) -> str:
    if include_advanced:
        return container_filter
    return f"(&{container_filter}(!(showInAdvancedViewOnly=TRUE)))"


def has_container_children(
    conn: DirectoryConnection,
    dn: str,
    *,
    include_advanced: bool = False,
    container_filter: str = CONTAINER_FILTER,
) -> bool:
    """Whether *dn* holds anything the tree would show below it.

    The filter is a parameter because "anything the tree would show" is not
    one answer: the group policy tree shows a narrower set than the directory
    tree does. An expander drawn from the wrong question opens onto nothing.
    """
    result = conn.search(
        dn,
        scope=SCOPE_ONELEVEL,
        expression=_tree_filter(include_advanced, container_filter),
        attrs=["1.1"],
        max_results=1,
    )
    return len(result) > 0


def list_tree_children(
    conn: DirectoryConnection,
    dn: str,
    *,
    include_advanced: bool = False,
    container_filter: str = CONTAINER_FILTER,
) -> list[dict[str, Any]]:
    """Container objects below *dn*, for the navigation tree.

    Each node reports whether it can be expanded, so the tree only draws an
    expander where there is something to expand. ``None`` means "not
    determined" — the caller should assume it might have children.
    """
    result = conn.search(
        dn,
        scope=SCOPE_ONELEVEL,
        expression=_tree_filter(include_advanced, container_filter),
        attrs=["distinguishedName", "objectClass", "name", "description", "objectGUID",
               "showInAdvancedViewOnly"],
    )
    nodes = [summarize(entry) for entry in result]
    nodes.sort(key=lambda item: (item["name"] or "").lower())

    if len(nodes) <= MAX_EXPANDER_PROBES:
        for node in nodes:
            node["has_children"] = has_container_children(
                conn,
                node["dn"],
                include_advanced=include_advanced,
                container_filter=container_filter,
            )
    else:
        for node in nodes:
            node["has_children"] = None

    return nodes


def search_objects(
    conn: DirectoryConnection,
    *,
    base: str | None = None,
    query: str | None = None,
    types: list[str] | None = None,
    scope: int = SCOPE_SUBTREE,
    include_advanced: bool = True,
    max_results: int = 2000,
    sort: str = "name",
    descending: bool = False,
    columns: list[str] | None = None,
) -> dict[str, Any]:
    """Directory-wide search.

    Free text goes through ANR, the same ambiguous-name resolution ADUC uses:
    one term matches name, display name, sAMAccountName, UPN, first/last name
    and more, without the caller having to know which.
    """
    expression = build_filter(types=types, query=query, include_advanced=include_advanced)
    result = conn.search(
        base or conn.info.base_dn,
        scope=scope,
        expression=expression,
        attrs=[*SUMMARY_ATTRS, *column_attributes(columns)],
        controls=[sort_control(sort, descending)],
        max_results=max_results,
    )
    entries = [{**summarize(entry), "columns": render_columns(entry, columns)} for entry in result]
    return {"entries": entries, "truncated": result.truncated, "base": base or conn.info.base_dn}


def build_filter(
    *,
    types: list[str] | None = None,
    query: str | None = None,
    include_advanced: bool = True,
    extra: str | None = None,
) -> str:
    parts: list[str] = []

    if types:
        unknown = [t for t in types if t not in _FILTER_BY_TYPE]
        if unknown:
            raise InvalidRequest(
                f"Unknown object type: {', '.join(unknown)}",
                code="unknown_object_type",
                context={"types": unknown},
            )
        type_filters = "".join(_FILTER_BY_TYPE[t] for t in types)
        parts.append(type_filters if len(types) == 1 else f"(|{type_filters})")

    if query:
        text = query.strip()
        if text:
            escaped = values.escape_filter(text)
            # Trailing wildcard mirrors what users expect from a search box;
            # ANR itself already does prefix matching on most attributes.
            parts.append(f"(anr={escaped})")

    if not include_advanced:
        parts.append("(!(showInAdvancedViewOnly=TRUE))")

    if extra:
        parts.append(extra)

    if not parts:
        return "(objectClass=*)"
    if len(parts) == 1:
        return parts[0]
    return f"(&{''.join(parts)})"


def get_object(
    conn: DirectoryConnection, dn: str, attrs: list[str] | None = None
) -> dict[str, Any]:
    entry = conn.get(dn, attrs=attrs or SUMMARY_ATTRS)
    if entry is None:
        raise NotFound("The directory object does not exist.", context={"dn": dn})
    return summarize(entry)


# Constructed attributes that say which attributes an object may have, and
# which of those the signed-in account may write. Asked for, not listed.
_ALLOWED = "allowedAttributes"
_ALLOWED_EFFECTIVE = "allowedAttributesEffective"

# Syntaxes whose values cannot be typed in as text: octet string, NT security
# descriptor, SID. Measured: thumbnailPhoto and objectGUID are 2.5.5.10,
# tokenGroups 2.5.5.17.
_BINARY_SYNTAXES = frozenset({"2.5.5.10", "2.5.5.15", "2.5.5.17"})
_FLAG_ATTR_IS_CONSTRUCTED = 0x4


def attribute_schema(conn: DirectoryConnection) -> dict[str, dict[str, Any]]:
    """What the schema says about every attribute, by lower-case name.

    One search per schema and hour, like the GUID catalogue in rights.py. If
    it cannot be read, the editor still lists what it can and leaves empty
    attributes read-only rather than guessing.
    """
    from samadcon.core.cache import schema_cache

    cache_key = f"attribute-schema:{conn.info.schema_dn}"
    cached = schema_cache.get(cache_key)
    if cached is not None:
        return cached

    catalogue: dict[str, dict[str, Any]] = {}
    try:
        result = conn.search(
            conn.info.schema_dn,
            scope=SCOPE_ONELEVEL,
            expression="(objectClass=attributeSchema)",
            attrs=[
                "lDAPDisplayName",
                "attributeSyntax",
                "isSingleValued",
                "systemOnly",
                "systemFlags",
                "linkID",
            ],
            max_results=20000,
        )
        for entry in result:
            name = values.as_str(entry, "lDAPDisplayName")
            if name:
                catalogue[name.lower()] = schema_facts(entry)
    except Exception:
        logger.warning("could not read the attribute schema", exc_info=True)
        return catalogue

    schema_cache.set(cache_key, catalogue)
    return catalogue


def schema_facts(entry: Any) -> dict[str, Any]:
    """The few things the editor needs from an attributeSchema entry."""
    flags = values.as_int(entry, "systemFlags") or 0
    link_id = values.as_int(entry, "linkID")
    return {
        "single_valued": (values.as_str(entry, "isSingleValued") or "").upper() == "TRUE",
        "binary": (values.as_str(entry, "attributeSyntax") or "") in _BINARY_SYNTAXES,
        "system_only": (values.as_str(entry, "systemOnly") or "").upper() == "TRUE",
        "constructed": bool(flags & _FLAG_ATTR_IS_CONSTRUCTED),
        # Odd link IDs are back links: memberOf to member, maintained by the
        # directory from the other side.
        "backlink": link_id is not None and link_id % 2 == 1,
    }


def _why_not_writable(facts: dict[str, Any] | None, permitted: bool) -> str | None:
    """Why an empty attribute cannot be filled in here, or None if it can."""
    if facts is None:
        return "unknown"
    for note in ("constructed", "backlink", "system_only", "binary"):
        if facts[note]:
            return note
    if not permitted:
        return "not_permitted"
    return None


# Credentials the attribute editor names and does not show. Showing a LAPS
# password or a BitLocker key is an action of its own that the audit log
# records; a table that lists the same value by GET went around that (Rowie,
# A-19). The list is the audit log's own, so the two cannot drift — minus the
# key credentials, which are public keys and are asked for by name below.
WITHHELD_ATTRIBUTES = SENSITIVE_ATTRIBUTES - {"msds-keycredentiallink"}


def get_attributes(
    conn: DirectoryConnection, dn: str, include_empty: bool = False
) -> dict[str, Any]:
    """All attributes of an object, for the raw attribute editor.

    Binary values are reported as base64 with their length so the editor can
    show something meaningful instead of mojibake. Each attribute also carries
    whether it may be written, so the editor does not have to keep its own copy
    of the protected list — and cannot drift from the one that is enforced.

    With *include_empty*, every attribute the object may have is listed, as
    RSAT's attribute editor does: ``*`` returns only those with a value. The
    directory says which those are (allowedAttributes) and which of them the
    signed-in account may write (allowedAttributesEffective); an empty one is
    offered for editing only if it is writable, typed in as text, and stored
    rather than constructed or maintained from the other end of a link.
    """
    import base64

    from samadcon.ad.users import PROTECTED_ATTRS

    attrs = ["*", "nTSecurityDescriptor", "msDS-KeyCredentialLink"]
    if include_empty:
        attrs += [_ALLOWED, _ALLOWED_EFFECTIVE]
    entry = conn.get(dn, attrs=attrs)
    if entry is None:
        raise NotFound("The directory object does not exist.", context={"dn": dn})

    schema = attribute_schema(conn) if include_empty else {}

    attributes: dict[str, Any] = {}
    # .keys() is required here: an ldb.Message iterates over its elements, not
    # over attribute names, so `for name in entry` would yield the wrong thing.
    for name in entry.keys():  # noqa: SIM118
        # "dn" is part of every message but is not an attribute: its value is
        # an ldb.Dn, not a list of values, and iterating it raises. The DN is
        # returned separately below.
        if name.lower() in ("dn", _ALLOWED.lower(), _ALLOWED_EFFECTIVE.lower()):
            continue

        if name.lower() in WITHHELD_ATTRIBUTES:
            # Said to be there, with how many values, and nothing more.
            attributes[name] = {
                "values": [],
                "editable": False,
                "withheld": len(entry[name]),
                "note": "withheld",
            }
            continue

        raw_values = []
        has_binary = False
        for raw in entry[name]:
            data = bytes(raw) if not isinstance(raw, bytes) else raw
            try:
                text = data.decode("utf-8")
                if text.isprintable() or "\n" in text:
                    raw_values.append({"text": text})
                    continue
            except UnicodeDecodeError:
                pass
            has_binary = True
            raw_values.append(
                {"binary": base64.b64encode(data).decode("ascii"), "size": len(data)}
            )

        attributes[name] = {
            "values": raw_values,
            # Binary values are excluded as well: a base64 blob typed back in
            # by hand is a corrupted object waiting to happen.
            "editable": name.lower() not in PROTECTED_ATTRS and not has_binary,
        }
        if include_empty:
            facts = schema.get(name.lower())
            attributes[name]["single_valued"] = facts["single_valued"] if facts else None

    if include_empty:
        present = {name.lower() for name in attributes}
        writable = {name.lower() for name in values.as_list(entry, _ALLOWED_EFFECTIVE)}
        for name in values.as_list(entry, _ALLOWED):
            key = name.lower()
            if key in present:
                continue
            present.add(key)
            facts = schema.get(key)
            note = _why_not_writable(facts, key in writable)
            if note is None and key in PROTECTED_ATTRS:
                note = "protected"
            attributes[name] = {
                "values": [],
                "editable": note is None,
                "single_valued": facts["single_valued"] if facts else None,
                "empty": True,
                "note": note,
            }

    return {
        "dn": values.as_str(entry, "distinguishedName") or str(entry.dn),
        "attributes": attributes,
    }


def upn_suffixes(conn: DirectoryConnection) -> list[str]:
    """Every suffix a user principal name may end in, this domain's first.

    The same list ADUC offers beside the logon name: the domain's own DNS
    name, whatever was added by hand under Domains and Trusts, and the DNS
    name of every other domain in the forest. Read from the directory rather
    than typed, so a suffix that exists is offered and one that does not is
    not. The two halves live in samadcon.ad.upn, which also edits the one
    that can be edited.
    """
    from samadcon.ad import upn

    seen: list[str] = []
    for name in [conn.info.dns_domain, *upn.added_suffixes(conn), *upn.forest_domains(conn)]:
        if name and name.lower() not in {s.lower() for s in seen}:
            seen.append(name)
    return seen


def get_ancestors(conn: DirectoryConnection, dn: str) -> list[dict[str, Any]]:
    """Path from the domain root down to *dn*, for breadcrumbs."""
    base_dn = conn.info.base_dn
    # The comma matters: a bare endswith lets "OU=xDC=example,DC=test" through
    # as if it sat under "DC=example,DC=test", and the object then resolves to
    # nothing rather than to the refusal this is here to make. Either the DN is
    # the base, or it ends at a component boundary before it.
    lowered = dn.lower()
    base = base_dn.lower()
    if not (lowered == base or lowered.endswith("," + base)):
        raise InvalidRequest(
            "The object is outside this domain's naming context.",
            code="outside_naming_context",
            context={"dn": dn, "base_dn": base_dn},
        )

    chain: list[str] = []
    current: str | None = dn
    while current and len(current) >= len(base_dn):
        chain.append(current)
        if current.lower() == base_dn.lower():
            break
        current = values.parent_dn(current)

    chain.reverse()
    nodes: list[dict[str, Any]] = []
    for node_dn in chain:
        entry = conn.get(node_dn, attrs=["distinguishedName", "objectClass", "name", "objectGUID"])
        if entry is not None:
            nodes.append(summarize(entry))
    return nodes


def move_object(conn: DirectoryConnection, dn: str, new_parent_dn: str) -> str:
    """Move an object into another container. Returns the new DN."""
    if not conn.exists(new_parent_dn):
        raise NotFound("The target container does not exist.", context={"dn": new_parent_dn})

    rdn = values.rdn_of(dn)
    new_dn = f"{rdn},{new_parent_dn}"
    if new_dn.lower() == dn.lower():
        return dn
    conn.rename(dn, new_dn)
    return new_dn


def rename_object(conn: DirectoryConnection, dn: str, new_name: str) -> str:
    """Change an object's RDN value. Returns the new DN."""
    new_name = new_name.strip()
    if not new_name:
        raise InvalidRequest("The new name is empty.", code="empty_name")

    rdn = values.rdn_of(dn)
    attribute, _, _ = rdn.partition("=")
    parent = values.parent_dn(dn)
    if parent is None:
        raise InvalidRequest("A naming context cannot be renamed.", code="cannot_rename_root")

    new_dn = f"{attribute}={values.escape_rdn_value(new_name)},{parent}"
    if new_dn.lower() == dn.lower():
        return dn
    conn.rename(dn, new_dn)

    # For most object classes the `name` attribute follows the RDN
    # automatically; `displayName` does not and stays as it was on purpose.
    return new_dn


def require_kind(
    conn: DirectoryConnection,
    dn: str,
    object_class: str,
    *,
    parents: list[str] | None = None,
    code: str,
    message: str,
    attrs: tuple[str, ...] = (),
) -> Any:
    """Refuse unless *dn* is an object of *object_class*, under one of *parents*.

    Returns the entry, with *attrs* read along, for a caller that needs to
    know more about what it is about to delete.

    For the routes that delete one kind of thing. They took any DN and removed
    what lay there with everything below it; the console only sends the right
    one, but nothing on the server said so (Rowie, A-15).
    """
    from samadcon.ad.write_guard import dn_key

    entry = conn.get(dn, attrs=["objectClass", *attrs])
    if entry is None:
        raise NotFound("The directory object does not exist.", context={"dn": dn})

    classes = {name.lower() for name in values.as_list(entry, "objectClass")}
    parent = values.parent_dn(dn) or ""
    in_place = parents is None or dn_key(parent) in {dn_key(allowed) for allowed in parents}
    if object_class.lower() not in classes or not in_place:
        raise InvalidRequest(message, code=code, context={"dn": dn})
    return entry


def shown_changes(applied: dict[str, Any]) -> dict[str, Any]:
    """What a change of raw attributes answers with.

    The old and new value of each attribute — except for the ones the listing
    withholds. Their old value came back in the clear, so writing over a
    stored secret was a way to read it (Rowie, A-19). The audit log has the
    change, redacted the same way.
    """
    return {
        name: {"old": None, "new": None, "withheld": True}
        if name.lower() in WITHHELD_ATTRIBUTES
        else change
        for name, change in applied.items()
    }


def delete_object(
    conn: DirectoryConnection,
    dn: str,
    *,
    recursive: bool = False,
    confirm_admin: bool = False,
) -> None:
    entry = conn.get(dn, attrs=["objectClass", "isCriticalSystemObject", "systemFlags"])
    if entry is None:
        raise NotFound("The directory object does not exist.", context={"dn": dn})

    if values.as_bool(entry, "isCriticalSystemObject", False):
        raise InvalidRequest(
            "This object is required by the domain and cannot be deleted.",
            code="critical_system_object",
            context={"dn": dn},
        )

    # systemFlags bit 0x80000000 marks objects the DC refuses to delete;
    # catching it here gives a clearer message than the LDAP error would.
    system_flags = values.as_int(entry, "systemFlags", 0) or 0
    if system_flags & 0x80000000:
        raise InvalidRequest(
            "This object is protected against deletion.",
            code="delete_protected",
            context={"dn": dn},
        )

    # An account that administers the domain can be deleted — the built-in
    # Administrator cannot, being a critical system object — but not by the
    # same click as anything else: with it goes its SID, and a new account of
    # the same name inherits none of its rights. Asked only of accounts, so an
    # OU or a group is never held up by reading tokenGroups where it means
    # nothing.
    classes = {name.lower() for name in values.as_list(entry, "objectClass")}
    if "user" in classes and not confirm_admin:
        from samadcon.ad.users import administrative_role

        role = administrative_role(conn, dn)
        if role is not None:
            raise Conflict(
                "Deleting this account takes an administrator away from the domain.",
                code="confirm_delete_admin",
                hint="Confirm it explicitly. A deleted account's SID does not come back.",
                context={"dn": dn, "role": role},
            )

    conn.delete(dn, recursive=recursive)


def object_children_count(conn: DirectoryConnection, dn: str) -> int:
    result = conn.search(dn, scope=SCOPE_ONELEVEL, expression="(objectClass=*)", attrs=["1.1"])
    return len(result)


def resolve_name(conn: DirectoryConnection, identifier: str) -> str:
    """Resolve a DN, GUID, SID or sAMAccountName to a DN."""
    text = identifier.strip()
    if not text:
        raise InvalidRequest("No object was given.", code="missing_identifier")

    if "=" in text and "," in text:
        return text

    if text.startswith("S-1-"):
        expression = f"(objectSid={values.escape_filter(text)})"
    elif text.startswith("{") and text.endswith("}"):
        expression = f"(objectGUID={values.escape_filter(text.strip('{}'))})"
    else:
        expression = f"(sAMAccountName={values.escape_filter(text)})"

    result = conn.search(
        conn.info.base_dn, scope=SCOPE_SUBTREE, expression=expression,
        attrs=["distinguishedName"], max_results=2,
    )
    if not len(result):
        raise NotFound("No object matches this name.", context={"identifier": identifier})
    if len(result) > 1:
        raise InvalidRequest(
            "The name is ambiguous.",
            code="ambiguous_identifier",
            context={"identifier": identifier},
        )
    return values.as_str(result.entries[0], "distinguishedName") or str(result.entries[0].dn)


def naming_contexts(conn: DirectoryConnection) -> list[dict[str, Any]]:
    """Roots the tree can start from."""
    info = conn.info
    roots = [
        {"dn": info.base_dn, "label": info.dns_domain, "kind": "domain"},
        {"dn": info.config_dn, "label": "Configuration", "kind": "configuration"},
        {"dn": info.schema_dn, "label": "Schema", "kind": "schema"},
    ]
    for root in roots:
        entry = conn.get(root["dn"], attrs=["objectClass", "name", "objectGUID"])
        root["exists"] = entry is not None
        if entry is not None:
            root["guid"] = values.guid_to_str(values.as_bytes(entry, "objectGUID"))
    return roots


def base_scope(name: str) -> int:
    mapping = {"base": SCOPE_BASE, "one": SCOPE_ONELEVEL, "subtree": SCOPE_SUBTREE}
    if name not in mapping:
        raise InvalidRequest(
            f"Unknown search scope '{name}'.",
            code="unknown_scope",
            context={"given": name, "allowed": list(mapping)},
        )
    return mapping[name]
