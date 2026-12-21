#!/usr/bin/env python3
"""Column layout for the C text the generator writes into dizam.h.

The emitters (dz_tabs.py, dz_ids.py) write text that the repository's
.clang-format leaves as it is, so that tools/dz_style.py can check the whole
header.  Two rules of that configuration need arithmetic:

- ``AlignConsecutiveMacros: Consecutive`` lines up the bodies of consecutive
  one-line ``#define``s; any other line ends the group.
- ``AlignTrailingComments`` lines up the ``/* */`` comments that end
  consecutive lines.

``UseTab: Always`` fills the gap in front of an aligned token with a tab to
the next tab stop and spaces after it, unless the gap ends before that stop
or is one column wide.
"""
from __future__ import annotations

TAB = 8


def width(text: str) -> int:
    """Columns ``text`` takes, tabs expanded to stops of 8."""
    return len(text.expandtabs(TAB))


def gap(start: int, spaces: int) -> str:
    """The whitespace from column ``start`` that is ``spaces`` columns wide."""
    first = TAB - start % TAB
    if spaces < first or spaces == 1:
        return " " * spaces
    spaces -= first
    return "\t" + "\t" * (spaces // TAB) + " " * (spaces % TAB)


def _place(head: str, column: int) -> str:
    """``head`` followed by the whitespace that reaches ``column``."""
    w = width(head)
    return head + gap(w, column - w)


def defines(rows: list[tuple[str, str, str]]) -> list[str]:
    """Lay out one group of consecutive one-line ``#define``s.

    ``rows``: (name with its parameter list, body, trailing comment or "").
    Bodies are aligned one column after the longest ``#define name``;
    comments one column after the longest line in front of them.
    """
    heads = ["#define " + name for name, _, _ in rows]
    column = max(width(h) for h in heads) + 1
    code = []
    for head, (_, body, _) in zip(heads, rows):
        code.append(_place(head, column) + body)
    return comments([(c, note) for c, (_, _, note) in zip(code, rows)])


def comments(rows: list[tuple[str, str]]) -> list[str]:
    """Lines of (code, trailing comment text or ""); the comments of
    consecutive lines that have one are aligned."""
    out = []
    i = 0
    while i < len(rows):
        if not rows[i][1]:
            out.append(rows[i][0])
            i += 1
            continue
        j = i
        while j < len(rows) and rows[j][1]:
            j += 1
        column = max(width(code) for code, _ in rows[i:j]) + 1
        for code, note in rows[i:j]:
            out.append(_place(code, column) + "/* %s */" % note)
        i = j
    return out
