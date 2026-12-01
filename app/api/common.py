"""Small helpers shared by the api modules: terminal-safe Controller text and the page-total parser.

Their own module so api/appgate.py and its mixins can share them without
importing each other.
"""
from typing import Optional

from core.utils import clean_for_terminal


def _strip_controls(text: str) -> str:
    """A Controller error must not rewrite the operator terminal. Multi-line text keeps its line breaks."""
    return clean_for_terminal(text, keep_newlines=True)


def _strip_display(text: str) -> str:
    """A one-line name for the table, result lines and reports: no control, escape or format characters."""
    return clean_for_terminal(text).strip()


def _range_total(body_range: str) -> Optional[int]:
    """The total count from a collection's JSON range ("0-49/123" -> 123), or None when absent or not a number.

    One parser for both paging paths (the first appliance page and the paging
    loop), so a change to how pages are counted is made once.
    """
    text = str(body_range or "")
    if "/" not in text:
        return None
    try:
        return int(text.rsplit("/", 1)[-1])
    except ValueError:
        # print(f"DEBUG paging: unreadable range total {text[:40]!r}")
        return None

