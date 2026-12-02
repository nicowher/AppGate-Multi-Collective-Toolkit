"""Drop keys typed while the toolkit was busy, so they cannot answer the next prompt.

Why: the console keeps every key pressed during a long step (a walk, a push) and
hands them to whatever prompt comes next. A burst of Enters then picks "all" at
an appliance prompt or "none" at Include skipped, and a stray `y` answers the
next [y/N]. Clearing the waiting keys just before a prompt is shown means each
answer is typed after the operator has seen the question.

Only a real console is cleared. Piped or redirected input (tests, `< answers.txt`)
is a script of answers on purpose and is left alone. No other toolkit module is
imported here, so core.utils and the prompt modules can use it without a cycle.
"""
import getpass as _getpass_mod
import sys


def flush_typeahead() -> None:
    """Discard console input that is waiting unread; does nothing when stdin is not a terminal.

    Any failure (no console, a terminal that refuses the call) is ignored: the
    prompt still works, it just keeps the old behavior.
    """
    stream = sys.stdin
    try:
        if stream is None or not stream.isatty():
            return
    except (AttributeError, ValueError, OSError):
        return
    try:
        if sys.platform == "win32":
            import msvcrt

            # A guard so a console that keeps reporting a key cannot hold the prompt.
            for _ in range(10_000):
                if not msvcrt.kbhit():
                    break
                msvcrt.getwch()
            # print(f"DEBUG typeahead: drained {_ + 1} key(s)")
        else:
            import termios

            termios.tcflush(stream.fileno(), termios.TCIFLUSH)
    except Exception:  # noqa: BLE001 - clearing is a courtesy; never stop a prompt over it
        return


def getpass(prompt: str = "Password: ") -> str:
    """getpass.getpass after clearing typed-ahead keys, so a hidden prompt is not answered by them.

    The name stays "getpass" because main._in_stdin_wait looks for that frame
    name to treat a Ctrl+C here as a Ctrl+C at a prompt.
    """
    flush_typeahead()
    return _getpass_mod.getpass(prompt)
