"""The GUID fields of an ACE take a GUID and nothing else (A-16).

Reported by Rowie against 0.6.36. Both fields were only limited in length and
went into the SDDL text as they came. ``object_guid=";;WD)(A;;GA;"`` closes
the entry early and opens a second one: full control for Everyone, in a
request that describes one entry for one chosen trustee.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from samadcon.schemas.requests import AceSpec, AddAceRequest

GUID = "00299570-246d-11d0-a768-00aa006e0529"
BASE = {"trustee_sid": "S-1-5-21-1-2-3-1104", "mask": 0x100}


@pytest.mark.parametrize("model", [AddAceRequest, AceSpec])
@pytest.mark.parametrize("field", ["object_guid", "applies_to_guid"])
@pytest.mark.parametrize(
    "value",
    [";;WD)(A;;GA;", "not-a-guid", GUID + ")", GUID[:-1], "{" + GUID, "", " " + GUID],
)
def test_anything_but_a_guid_is_refused(model, field: str, value: str) -> None:
    with pytest.raises(ValidationError):
        model(**BASE, **{field: value})


@pytest.mark.parametrize("model", [AddAceRequest, AceSpec])
@pytest.mark.parametrize("value", [GUID, GUID.upper(), "{" + GUID + "}", None])
def test_a_guid_is_taken_with_or_without_braces(model, value: str | None) -> None:
    entry = model(**BASE, object_guid=value, applies_to_guid=value)
    assert entry.object_guid == value
