"""ANSI color for Windows (VT) and Unix TTYs. Honors NO_COLOR."""
from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
WHITE = "\033[37m"

_vt_done = False


def _enable_windows_vt() -> None:
    """Turn on virtual terminal processing for stdout and stderr (Win10+)."""
    global _vt_done
    if _vt_done or os.name != "nt":
        return
    _vt_done = True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def enabled(stream=None) -> bool:
    """True when color is safe on this stream."""
    if os.environ.get("NO_COLOR"):
        return False
    stream = stream or sys.stdout
    if not getattr(stream, "isatty", lambda: False)():
        return False
    _enable_windows_vt()
    return True


def paint(text: str, *codes: str, stream=None) -> str:
    """Wrap text in ANSI codes when enabled; otherwise return text."""
    if not codes or not enabled(stream):
        return text
    return "".join(codes) + text + RESET


def ok(text: str = "OK", stream=None) -> str:
    """Color only the status word so a log scrape can still match it."""
    return paint(text, BOLD, GREEN, stream=stream)


def fail(text: str = "Failed", stream=None) -> str:
    """Red bold status word only, so a log scrape still matches the plain text."""
    return paint(text, BOLD, RED, stream=stream)


def warn(text: str, stream=None) -> str:
    """Yellow for warnings, so they stand out from progress lines without hiding the text."""
    return paint(text, BOLD, YELLOW, stream=stream)


def heading(text: str, stream=None) -> str:
    """Bold title and [n/N] step banners, so an operator can find where a long run is or stopped."""
    return paint(text, BOLD, CYAN, stream=stream)


def step(text: str, stream=None) -> str:
    """Menu choice keys (1), 2), ...) in color so the key to press stands out from its label."""
    return paint(text, CYAN, stream=stream)


def dim(text: str, stream=None) -> str:
    """Dim menu descriptions, so the choice name reads first and the hint second."""
    return paint(text, DIM, stream=stream)


def good(text: str, stream=None) -> str:
    """Green (not bold) for a value that is fine: a right that is present, a secret that is set."""
    return paint(text, GREEN, stream=stream)


def bad(text: str, stream=None) -> str:
    """Red (not bold) for a value that will stop a run: a missing right, a failed count."""
    return paint(text, RED, stream=stream)


def caution(text: str, stream=None) -> str:
    """Yellow (not bold) for a value to look at: unknown, unsaved, or not for production."""
    return paint(text, YELLOW, stream=stream)


def note(text: str, stream=None) -> str:
    """Cyan (not bold) for neutral counts such as "4 would change"."""
    return paint(text, CYAN, stream=stream)


def health(label: str, stream=None) -> str:
    """Color an appliance health label: healthy green, warning/busy yellow, error/offline red, unknown dim."""
    key = (label or "").strip().lower()
    if key == "healthy":
        return good(label, stream=stream)
    if key in ("warning", "busy"):
        return caution(label, stream=stream)
    if key in ("error", "offline", "not active"):
        return bad(label, stream=stream)
    if key in ("—", "-", "n/a", "unknown", ""):
        return dim(label, stream=stream)
    return label


# Line prefixes (after leading spaces) colored as a whole line by LineColorStream.
_LINE_PREFIXES = (
    ("WARNING", (BOLD, YELLOW)),
    ("Note:", (YELLOW,)),
    ("DEBUG ", (DIM,)),
    ("Details:", (DIM,)),
)


class LineColorStream:
    """Wraps stdout/stderr and colors whole lines by their prefix: WARNING yellow, Note: yellow, DEBUG and Details: dim.

    Why at the stream: WARNING, Note and DEBUG lines are printed from dozens of
    places; coloring each call site would be a large edit and easy to miss in
    new code. Only lines that start at a line start are matched, a line that
    already holds a color code is left alone, and nothing changes when color is
    off (not a terminal, or NO_COLOR), so logs and redirected output stay plain.
    Every other attribute is the wrapped stream's.
    """

    def __init__(self, base) -> None:
        """Keep the real stream; start at a line start."""
        self._base = base
        self._at_start = True

    def write(self, text: str) -> int:
        """Color each complete or partial line that begins with a known prefix, then pass it on."""
        if not text or not enabled(self._base):
            if text:
                self._at_start = text.endswith("\n")
            return self._base.write(text)
        out = []
        for piece in text.splitlines(keepends=True):
            body = piece[:-1] if piece.endswith("\n") else piece
            tail = piece[len(body):]
            if self._at_start and "\033[" not in body:
                head = body.lstrip(" ")
                for prefix, codes in _LINE_PREFIXES:
                    if head.startswith(prefix):
                        lead = body[: len(body) - len(head)]
                        body = lead + "".join(codes) + head + RESET
                        break
            out.append(body + tail)
            self._at_start = piece.endswith("\n")
        return self._base.write("".join(out))

    def __getattr__(self, name):
        """flush, isatty, encoding, reconfigure and the rest come from the real stream."""
        return getattr(self._base, name)


def install_line_colors() -> None:
    """Wrap sys.stdout and sys.stderr once (menu start). Safe to call twice."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if not isinstance(stream, LineColorStream):
            setattr(sys, name, LineColorStream(stream))
