"""A file someone prepared breaks neither the report nor the tree (A-4).

Reported by Rowie against 0.6.36. Whoever may write into a GPO's folder could
end that policy's report and status with an uncaught exception, each with one
odd value; a ``gPLink`` with an absurd option number would have taken the
management tree away from everyone.
"""

from __future__ import annotations

from typing import Any

import pytest

from samadcon.gpo import links, report, sysvol
from tests.unit.test_report_html import built, half


class Share:
    def __init__(self, text: str) -> None:
        self.text = text

    def read_text(self, path: str) -> str:
        return self.text


def test_a_digit_that_is_no_number_is_not_a_script_index() -> None:
    """``'²'.isdigit()`` is true and ``int('²')`` raises."""
    text = "[Startup]\r\n²CmdLine=x\r\n0CmdLine=start.cmd\r\n0Parameters=/q\r\n"
    unreadable: list[dict[str, Any]] = []

    scripts = report._read_scripts(Share(text), r"Machine\Scripts\scripts.ini", unreadable)

    assert scripts == {"Startup": [{"cmdline": "start.cmd", "parameters": "/q"}]}
    assert unreadable == []


@pytest.mark.parametrize("render", [report.to_html, report.to_markdown])
def test_an_audit_value_nobody_defined_is_shown_as_it_is(render) -> None:
    data = built(machine=half(audit=[{"en": "Logon", "de": "Anmelden", "value": 7}]), empty=False)

    for language in ("en", "de"):
        assert "7" in render(data, language)


def test_a_template_cut_off_in_the_middle_is_still_text() -> None:
    """UTF-16 with a BOM and an odd number of bytes."""
    share = object.__new__(sysvol.SysvolConnection)
    share.read = lambda path: b"\xff\xfe[\x00U\x00n\x00"  # type: ignore[method-assign]

    assert share.read_text("GptTmpl.inf").startswith("[U")


def test_a_link_with_an_absurd_option_number_is_skipped() -> None:
    good = "[LDAP://cn={A},cn=policies,cn=system,DC=example,DC=lan;2]"
    absurd = "[LDAP://cn={B},cn=policies,cn=system,DC=example,DC=lan;" + "9" * 5000 + "]"

    parsed = links.parse(absurd + good)

    assert [link["dn"] for link in parsed] == ["cn={A},cn=policies,cn=system,DC=example,DC=lan"]
    assert parsed[0]["enforced"] is True
