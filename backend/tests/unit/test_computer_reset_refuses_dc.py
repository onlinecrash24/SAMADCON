""""Reset account" is for members, not for domain controllers (A-20).

Reported by Rowie against 0.6.36. Resetting sets the machine password to the
account name, as ADUC does, so that a member can rejoin. The code read
``userAccountControl`` and did not look at it: a domain controller's account
was reset the same way, and from then on anyone who knew the DC's name knew
the password of an account that may replicate the directory.

Whether Samba itself refuses the change for a DC account is not measured;
the console does not ask it to.
"""

from __future__ import annotations

from typing import Any

import pytest

from samadcon.ad import computers, uac, users
from samadcon.core.errors import InvalidRequest

DN = "CN=ZMB-AD,OU=Domain Controllers,DC=example,DC=lan"


class Conn:
    def __init__(self, **attributes: list[bytes]) -> None:
        self.attributes = {"objectClass": [b"top", b"user", b"computer"], **attributes}

    def get(self, dn: str, attrs: Any = None) -> dict[str, list[bytes]]:
        return self.attributes


@pytest.fixture
def passwords(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    set_to: list[str] = []
    monkeypatch.setattr(
        users, "set_password", lambda conn, dn, password, must_change=False: set_to.append(password)
    )
    return set_to


def _account(control: int, group: int) -> Conn:
    return Conn(
        sAMAccountName=[b"ZMB-AD$"],
        userAccountControl=[str(control).encode()],
        primaryGroupID=[str(group).encode()],
    )


@pytest.mark.parametrize(
    ("control", "group"),
    [
        # A writable DC as Samba and Windows create it.
        (uac.SERVER_TRUST_ACCOUNT | 0x80000, 516),
        # A read-only DC: a workstation account with partial secrets.
        (uac.WORKSTATION_TRUST_ACCOUNT | uac.PARTIAL_SECRETS_ACCOUNT, 521),
        # Either sign alone is enough.
        (uac.SERVER_TRUST_ACCOUNT, 515),
        (uac.WORKSTATION_TRUST_ACCOUNT, 516),
        (uac.WORKSTATION_TRUST_ACCOUNT, 521),
    ],
)
def test_a_domain_controller_is_not_reset(control: int, group: int, passwords: list[str]) -> None:
    with pytest.raises(InvalidRequest) as refused:
        computers.reset_computer_account(_account(control, group), DN)

    assert refused.value.code == "domain_controller_account"
    assert passwords == []


def test_a_member_is_reset_as_before(passwords: list[str]) -> None:
    member = Conn(
        sAMAccountName=[b"WIN11-PVE$"],
        userAccountControl=[str(uac.WORKSTATION_TRUST_ACCOUNT).encode()],
        primaryGroupID=[b"515"],
    )
    computers.reset_computer_account(member, "CN=WIN11-PVE,CN=Computers,DC=example,DC=lan")

    assert passwords == ["win11-pve"]
