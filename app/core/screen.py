"""Full-screen menus: clear the window before a menu page is drawn, and hold notices for the menu.

Why its own module: the main menu (main.py), the menu C pages and menu S all
draw "pages", and they must agree on when the window is cleared so nothing the
operator still needs is wiped. Standard library only, so start-up can use it.

Rules (MENU_CLEAR_SCREEN, default on):
- Only the visible window is cleared (ESC[2J ESC[H); the scrollback is kept,
  so a run can still be scrolled back to and copied. No alternate screen.
- Only menu pages clear: the main menu and the menu C and S pages. A question
  inside a tool never clears.
- A page clears when the operator moves to it from another page. Drawing the
  same page again after an action (an added row, a review, a test login) does
  not clear, so that action's output stays on screen.
- After a tool run the main menu clears only once "Return to menu?" was
  answered; a run that returns without that question (a cancel, menu C after a
  save) calls hold(), so its last lines stay on screen.
- Off when stdout or stdin is not a terminal, when the console cannot take
  escape codes (no cls fallback), and while DEBUG is on.
- Warnings that arrive before the menu (start-up checks) are kept with
  notice() and printed under the menu header, after the clear. A standing
  warning (the condition lasts all session: Python version, pin mismatch) is
  printed again each time the main menu clears, so a clear never hides it; when
  the window is not cleared it is printed only the first time, so it does not
  pile up.
"""
import os
import sys

_CLEAR = "\033[2J\033[H"

# Key of the page drawn last; a page clears only when this changes.
_last_page = ""
# Set by hold(): the next page draw does not clear.
_held = False
# Warnings waiting for the next menu (see notice()).
_notices: list = []
# Standing warnings: printed under the header after every clear (see notice()).
_standing: list = []
# True once the standing warnings have been printed at least once.
_standing_shown = False
# Cached result of the escape-code check (None until first asked).
_vt_ok = None


def _escape_codes_ok() -> bool:
    """True when the console takes escape codes. Windows: turn on VT processing and say whether it worked."""
    global _vt_ok
    if _vt_ok is not None:
        return _vt_ok
    if os.name != "nt":
        _vt_ok = os.environ.get("TERM", "") != "dumb"
        return _vt_ok
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            _vt_ok = False
        elif mode.value & 0x0004:
            _vt_ok = True
        else:
            _vt_ok = bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:  # noqa: BLE001 - no escape codes is the safe answer
        _vt_ok = False
    return _vt_ok


def clear_enabled() -> bool:
    """True when menu pages may clear the window (setting on, DEBUG off, a real terminal that takes escape codes)."""
    import config as _config

    if not getattr(_config, "MENU_CLEAR_SCREEN", True) or getattr(_config, "DEBUG", False):
        return False
    for stream in (sys.stdout, sys.stdin):
        if not getattr(stream, "isatty", lambda: False)():
            return False
    return _escape_codes_ok()


def page(key: str, *, always: bool = False) -> bool:
    """Call right before a menu page is printed. Clears when moving to a new page (or always=True), unless held.

    key names the page ("main", "creds:top", "creds:Global defaults" ...); the
    same key drawn again keeps what is on screen. always=True is for the main
    menu, which is reached again after every tool run. Returns True when the
    window was cleared (flush_notices then shows the standing warnings again).
    """
    global _last_page, _held
    moved = always or key != _last_page
    _last_page = key
    if _held:
        _held = False
        return False
    if moved and clear_enabled():
        sys.stdout.write(_CLEAR)
        sys.stdout.flush()
        # print(f"DEBUG screen: cleared for {key!r}")
        return True
    return False


def hold() -> None:
    """The next page draw does not clear: the lines above (a cancel, a save result) must stay visible."""
    global _held
    _held = True


def leave_pages() -> None:
    """A tool is starting: the next menu page counts as a move and clears (when allowed)."""
    global _last_page
    _last_page = ""


def notice(text: str, *, standing: bool = False) -> None:
    """Keep a warning for the menu (printed under its header, after the clear).

    standing=True: the condition lasts the whole session, so the warning is
    shown again after every clear of the main menu; otherwise it is shown once.
    """
    (_standing if standing else _notices).append(text)


def flush_notices(cleared: bool = True) -> None:
    """Print the kept warnings (stderr, WARNING lines): one-off ones once; standing ones after a clear, or the first time."""
    global _standing_shown
    if _standing and (cleared or not _standing_shown):
        for text in _standing:
            print(f"WARNING: {text}", file=sys.stderr)
        _standing_shown = True
    while _notices:
        print(f"WARNING: {_notices.pop(0)}", file=sys.stderr)
