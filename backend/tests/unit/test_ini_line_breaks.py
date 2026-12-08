"""What the parser splits on is what the writers refuse (A-6).

Reported by Rowie against 0.6.36. The writers of ``GptTmpl.inf`` refused CR,
LF and NUL; the reader uses ``splitlines()``, which also splits on U+2028,
U+0085, vertical tab and form feed. A value with one of those was one line
when written and a new section on the next save. ``fdeploy1.ini`` took its
path with no check at all. Only the signed-in administrator can send such a
value — it is reported because the docstring promises the protection.
"""

from __future__ import annotations

import pytest

from samadcon.core.errors import InvalidRequest
from samadcon.gpo import folders, security

BREAKS = ["\n", "\r", "\x00", "\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"]
SID = "S-1-5-21-1-2-3-513"
DOCUMENTS = "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"


@pytest.mark.parametrize("char", BREAKS)
def test_a_security_value_cannot_start_a_new_line(char: str) -> None:
    with pytest.raises(InvalidRequest) as refused:
        security.set_value(None, "System Access", "MinimumPasswordLength", f"8{char}[x]")
    assert refused.value.code == "unsafe_security_value"


@pytest.mark.parametrize("char", BREAKS)
def test_a_section_or_key_cannot_either(char: str) -> None:
    with pytest.raises(InvalidRequest):
        security.check_safe(f"Min{char}Max", "key")


@pytest.mark.parametrize("char", BREAKS)
def test_a_trustee_cannot_either(char: str) -> None:
    with pytest.raises(InvalidRequest):
        security.format_trustees([f"EXAMPLE\\ops{char}x"])


@pytest.mark.parametrize("char", BREAKS)
def test_a_redirection_path_cannot_either(char: str) -> None:
    with pytest.raises(InvalidRequest) as refused:
        folders.set_target(None, DOCUMENTS, SID, f"\\\\fs\\home{char}[{DOCUMENTS}_S-1-1-0]")
    assert refused.value.code == "unsafe_redirection_value"


@pytest.mark.parametrize("field", ["guid", "sid"])
def test_nor_the_folder_or_the_group(field: str) -> None:
    given = {"guid": DOCUMENTS, "sid": SID, field: "x]\u2028[y"}
    with pytest.raises(InvalidRequest):
        folders.set_target(None, given["guid"], given["sid"], "\\\\fs\\home")


def test_an_ordinary_path_is_written_as_before() -> None:
    written = folders.set_target(None, DOCUMENTS, SID, "\\\\fs\\home\\%USERNAME%\\Documents")
    assert "FullPath=\\\\fs\\home\\%USERNAME%\\Documents" in written.decode("utf-16")
