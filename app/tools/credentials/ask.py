"""Menu C's prompts: one answer, hidden secrets typed twice, a pick from fixed choices, and Ctrl+C that cancels only a form."""
import sys
from core.typeahead import getpass  # clears typed-ahead keys before the hidden prompt
from typing import Any, Dict, List, Optional

from core.color import bad
from core.utils import OperatorStop
from tools.credentials.rules import CLEAR_WORD


def _ask(prompt: str) -> str:
    """One visible answer, stripped. EOF ends the editor through main's handler."""
    return input(prompt).strip()


def _cancellable(form: Any, start: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Run one add/edit form; Ctrl+C inside it cancels only that form ("Not added" / "Not changed").

    Before, Ctrl+C in a form unwound every page to the top menu and its
    "Discard your unsaved changes?" question, so the operator lost their place
    in the tree for a mistyped address. A confirmed stop (OperatorStop) still
    unwinds.
    """
    try:
        return form(start)
    except OperatorStop:
        raise
    except KeyboardInterrupt:
        print()
        print("      Not changed." if start else "      Not added.")
        return None


def ask_secret(label: str) -> Optional[str]:
    """Hidden entry, twice. "" keeps the current value, None means clear. Asks again on a mismatch."""
    while True:
        first = getpass(f"      {label} (Enter keeps, '{CLEAR_WORD}' empties): ").strip()
        if not first:
            return ""
        if first.lower() == CLEAR_WORD:
            return None
        again = getpass(f"      {label} again: ").strip()
        if first == again:
            return first
        print(bad("      The two entries did not match. Try again.", stream=sys.stderr), file=sys.stderr)


def ask_value(label: str) -> Optional[str]:
    """Visible entry. "" keeps the current value, None means clear."""
    text = _ask(f"      {label} (Enter keeps, '{CLEAR_WORD}' empties): ")
    if text.lower() == CLEAR_WORD:
        return None
    return text


def _pick(prompt: str, valid: List[str]) -> str:
    """Ask until the answer is one of valid (case-insensitive). Returns it lower-cased."""
    allowed = {v.lower() for v in valid}
    while True:
        answer = _ask(prompt).lower()
        if answer in allowed:
            return answer
        shown = ", ".join(v.upper() for v in valid)  # as the menu shows them (V, S, Q)
        print(bad(f"      Choose one of: {shown}.", stream=sys.stderr), file=sys.stderr)

