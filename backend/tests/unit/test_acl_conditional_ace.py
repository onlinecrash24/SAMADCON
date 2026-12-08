"""An ACL the text editor cannot take apart is not rewritten (A-22).

Reported by Rowie against 0.6.36. The permissions are edited as SDDL text,
cut into entries by a pattern that knows no nested parentheses, while the
positions come from the list read in binary. A conditional entry —
``(XA;;RP;;;WD;((a==1) && (b==2)))`` — falls into pieces: every position
after it is off, and the text put back together has lost parentheses.
Whoever holds WRITE_DAC on an object can set such an entry.
"""

from __future__ import annotations

import pytest

from samadcon.ad import sacl
from samadcon.core.errors import InvalidRequest

PLAIN = "O:DAG:DAD:AI(A;;RP;;;WD)(A;CIID;GA;;;DA)S:AI(AU;SA;WD;;;WD)"
CONDITIONAL = "O:DAG:DAD:AI(XA;;RP;;;WD;((a==1) && (b==2)))(A;;RP;;;AU)(A;CIID;GA;;;DA)"


@pytest.fixture
def written(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    out: list[str] = []
    monkeypatch.setattr(sacl, "read_sddl", lambda conn, dn: CONDITIONAL)
    monkeypatch.setattr(sacl, "write_sddl", lambda conn, dn, sddl: out.append(sddl))
    monkeypatch.setattr(sacl, "_domain_sid_text", lambda conn: "S-1-5-21-1-2-3")
    return out


def test_an_ordinary_acl_comes_apart_and_goes_back_together() -> None:
    prefix, aces, suffix = sacl.editable_dacl(PLAIN)
    assert aces == ["(A;;RP;;;WD)", "(A;CIID;GA;;;DA)"]
    assert prefix + "".join(aces) + suffix == PLAIN


def test_a_conditional_entry_is_refused_rather_than_cut_up() -> None:
    with pytest.raises(InvalidRequest) as refused:
        sacl.editable_dacl(CONDITIONAL)
    assert refused.value.code == "acl_not_editable"


def test_removing_writes_nothing(written: list[str]) -> None:
    with pytest.raises(InvalidRequest):
        sacl.remove_ace(None, "CN=x,DC=example,DC=lan", index=1)
    assert written == []


def test_adding_writes_nothing(written: list[str]) -> None:
    with pytest.raises(InvalidRequest):
        sacl.add_ace(None, "CN=x,DC=example,DC=lan", ace="(A;;RP;;;BA)")
    assert written == []


def test_the_queued_changes_write_nothing(written: list[str]) -> None:
    with pytest.raises(InvalidRequest):
        sacl.change_acl(
            None, "CN=x,DC=example,DC=lan", remove=[1], add=[], expected_sddl=CONDITIONAL
        )
    assert written == []


def test_cannot_change_password_writes_nothing(written: list[str], monkeypatch) -> None:
    from samadcon.ad import users

    class Conn:
        def get(self, dn, attrs=None):
            return {"pwdLastSet": [b"1"]}

    with pytest.raises(InvalidRequest):
        users.set_cannot_change_password(Conn(), "CN=x,DC=example,DC=lan", True)
    assert written == []
