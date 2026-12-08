"""What ends a line, for everything that writes a line-based policy file.

The readers split with ``str.splitlines()``, and that splits on more than CR
and LF: vertical tab, form feed, the three ASCII separators, NEL and the two
Unicode line and paragraph separators. A writer that refused only CR, LF and
NUL let a value through that was one line when written and two on the next
read — a new key, or a new section (Rowie, A-6). One test for all of them, so
the writers cannot fall behind the readers again.
"""

from __future__ import annotations


def breaks_line(text: str) -> bool:
    """Whether *text* would not survive as one line of a file read back."""
    return "\x00" in text or (bool(text) and text.splitlines() != [text])
