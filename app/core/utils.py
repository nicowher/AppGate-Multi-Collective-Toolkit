"""Shared helpers: errors and output, credentials.json loading, and prompts.

Lives in ``core/`` so ``app/`` stays menu + config + folders. ``APP_DIR`` is
the parent of this package (``app/``), not ``app/core/``. Other shared code
has its own module: core.checks (IP, host, allowed-source and exclude rules),
core.reports (reports, backups, redaction), core.batch (the parallel per-box
runner) and core.vendor (bundled dependencies; imported first, below, so
vendor/site is on sys.path before any third-party import).

  print_error / halt / run_tool / make_output_safe
      One error format (E codes) and one way every tool starts and stops.

  prompt_until_valid / prompt_yes
      Step 0 prompts: re-ask on bad input; a control character is a cancel.

  load_credentials
      Read optional credentials.json next to the OS launcher (repo root).
      Missing or invalid files become {} so prompts still work.
      collectives[] is kept as a list of objects (not stringified).
"""
import unicodedata
import json
import os
import re
import socket
import sys
import threading
import time
from core.typeahead import getpass  # clears typed-ahead keys before the hidden prompt
from typing import Any, Callable, Dict, Optional, Sequence

# Imported first for its side effect: vendor/site goes on sys.path (core/vendor.py).
import core.vendor  # noqa: F401,E402
from core.checks import has_control_chars
from core.fileperm import FilePermError, require_private_file
from config import DEBUG, NO_ANSWERS, YES_ANSWERS


def cnsa_strict() -> bool:
    """CNSA_STRICT as set now, read from the config module at each call.

    One reader for SSH, the Controller API and the NTP key warning, so the
    default and the rule live in one place. Read at call time, not bound at
    import; a config.py from before this setting gets the strict default (on).
    """
    import config as _config

    # print(f"DEBUG cnsa: CNSA_STRICT={getattr(_config, 'CNSA_STRICT', True)!r}")
    return bool(getattr(_config, "CNSA_STRICT", True))


def debug_log(msg: str) -> None:
    """Full diagnostic line when DEBUG=True. No-op when DEBUG is off."""
    if DEBUG:
        print(f"      DEBUG {msg}", file=sys.stderr)


def print_error(code: str, message: str, *hints: str, details: Sequence[str] = ()) -> None:
    """Always-on (DEBUG off too). code is a key of core.errors.CODES; hints are next steps.

    With no hint of its own, the registry's default next step is printed, so every
    code tells the operator what to try. An unregistered code still prints (never
    hide an error), and tests/test_error_codes.py fails on it. details are facts
    (which boxes, which values) printed as "- ..." lines under the error, so a
    reason is not shown as a "Next:" step.
    """
    from core.color import fail
    from core.errors import default_hint

    print(f"{fail('ERROR', stream=sys.stderr)} {code}: {message}", file=sys.stderr)
    for line in details:
        if line:
            print(f"      - {line}", file=sys.stderr)
    shown = [h for h in hints if h] or [default_hint(code)]
    for hint in shown:
        if hint:
            print(f"      Next: {hint}", file=sys.stderr)


def peer_major(version: Any) -> int:
    """A Controller's peer API version as a whole number: "25" or "25.1" -> 25; unknown -> 24.

    The one rule every version gate uses (login body, Check Status right,
    NTP version field, SHA384 keys, menu 5's keyed-line check). Two copies
    with different "unknown" values could disagree about one Controller.
    Unknown is 24, the oldest supported peer, so a gate for a newer feature
    stays closed.
    """
    raw = str(version or "").split(".", 1)[0].strip()
    try:
        return int(raw)
    except ValueError:
        return 24


class OperatorStop(KeyboardInterrupt):
    """Ctrl+C the operator already confirmed ("Cancel this job? y").

    Still a KeyboardInterrupt, so every cleanup path that handles Ctrl+C runs
    the same way. The menu catches it by name and does not ask a second time;
    the shared run flow prints the closing counts first, so the console says
    which boxes finished before the stop.
    """


class HaltError(Exception):
    """Already printed as ERROR E0x. Tool __main__ should exit without reprinting.

    Deliberately not a ValueError: input-parsing code catches ValueError, and a
    stop raised inside such a block used to be caught and reported a second
    time with the wrong message. Catch HaltError by name.

    code is the error code already printed (E06, E28 ...), so a run that stops
    after its confirm can mark the boxes it never reached with that code.
    """

    def __init__(self, message: str = "", code: str = "") -> None:
        """message as before; code optional (halt() fills it in)."""
        super().__init__(message)
        self.code = code


def print_unexpected_error(exc: BaseException) -> None:
    """An error no step expected: one plain line, and with DEBUG the traceback too.

    The message alone rarely says which file or line failed. The traceback goes
    through redact_preview, so a secret quoted in an exception text is hidden
    the same way it is in error replies. Read DEBUG at call time (menu S).
    """
    from core.reports import redact_preview  # core.reports imports this module
    import config as _config

    print(f"\nError: {clean_for_terminal(redact_preview(str(exc), 500))}", file=sys.stderr)
    if getattr(_config, "DEBUG", False):
        import traceback

        text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        print("      DEBUG traceback:", file=sys.stderr)
        print(clean_for_terminal(redact_preview(text, 20000), keep_newlines=True), file=sys.stderr)


def make_output_safe() -> None:
    """Never crash on a character the console or log file cannot show.

    With output redirected or piped on Windows, Python writes in the ANSI code
    page (cp1252), and one character outside it (an appliance name, a Controller
    reply) raised UnicodeEncodeError in the middle of a run. The encoding is kept;
    such a character is written as a backslash escape instead.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            # Not a text stream that can be reconfigured (a test capture, a wrapper).
            pass
    # WARNING / Note / DEBUG / Details lines get their color at the stream, so
    # every print site is covered. Plain text when color is off.
    from core.color import install_line_colors

    install_line_colors()


def run_tool(main_fn: Callable[[], None]) -> None:
    """Run one tool started on its own (python tools/x.py), the same way for every tool.

    One place for what every tool's __main__ used to repeat, with small
    differences: safe output, Ctrl+C as a plain cancel, a halt already
    printed, and an unexpected error printed with the DEBUG traceback. SystemExit
    from the tool keeps its own code.
    """
    make_output_safe()
    try:
        main_fn()
    except KeyboardInterrupt:
        print("\nOperation cancelled by user", file=sys.stderr)
        sys.exit(1)
    except EOFError:
        # str(EOFError()) is empty, so the generic handler printed a bare "Error:".
        # print("DEBUG run_tool: EOF on stdin")
        print("\nInput closed. Stopping; nothing further was applied.", file=sys.stderr)
        sys.exit(1)
    except HaltError:
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001 - the last stop before a raw traceback
        print_unexpected_error(exc)
        sys.exit(1)


def halt(code: str, message: str, *hints: str, details: Sequence[str] = ()) -> None:
    """Print ERROR code (with optional detail lines, see print_error) and stop this tool."""
    debug_log(f"halt: {code} {message}")
    print_error(code, message, *hints, details=details)
    raise HaltError(f"{code}: {message}", code=code)


# Whole escape sequences (CSI and OSC) are removed before single control bytes,
# so "[2J" is not left behind as text.
_TERM_SEQ = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")


def clean_for_terminal(text: str, keep_newlines: bool = False) -> str:
    """Remove escape sequences, control bytes, C1 controls and format characters (bidi, zero-width).

    Every Controller-sourced string printed to the console goes through here:
    names, addresses and health in the table, and API error bodies. One cleaner
    keeps them from drifting apart. keep_newlines keeps tab and LF for multi-line
    error text.
    """
    keep = ("\n", "\t") if keep_newlines else ()
    return "".join(
        ch for ch in _TERM_SEQ.sub("", text or "")
        if ch in keep or not (ord(ch) < 32 or 0x7F <= ord(ch) < 0xA0 or unicodedata.category(ch) == "Cf")
    )


def resolve_with_timeout(host: str, port, timeout: float, family: int = 0, socktype: int = 0) -> Optional[list]:
    """getaddrinfo with a time limit. None when the name does not resolve in time.

    getaddrinfo cannot be cancelled, so it runs in a daemon thread: a lookup that
    outlives the timeout finishes in the background and does not hold up the
    toolkit's exit (an executor thread would be joined at interpreter exit).
    """
    box: Dict[str, Any] = {}

    def _lookup() -> None:
        """Runs in a daemon thread so a stuck resolver cannot block the caller past its timeout or delay exit."""
        try:
            box["result"] = socket.getaddrinfo(host, port, family, socktype)
        except (OSError, ValueError, UnicodeError) as exc:
            box["error"] = exc

    worker = threading.Thread(target=_lookup, name="dns-lookup", daemon=True)
    worker.start()
    worker.join(timeout)
    # print(f"DEBUG dns: {host!r} done={not worker.is_alive()} ok={'result' in box}")
    if worker.is_alive() or "result" not in box:
        return None
    return box["result"]


# Name lookups are kept briefly, so one run's SSH probe, SSH address walk and
# SNMP walk share one answer (a failed lookup too: each miss used to wait the
# full time limit again, once per user in the SNMP walk). Short enough that a
# DNS change is seen by the next run.
_DNS_CACHE_SEC = 60
_DNS_CACHE: Dict[str, Any] = {}
_DNS_LOCK = threading.Lock()


def lookup_addresses(name: str, timeout: float) -> Optional[list]:
    """The IP addresses a host name resolves to (no zone, lower case), or None when it does not resolve in time. Cached."""
    key = (name or "").strip().lower()
    if not key:
        return None
    now = time.monotonic()
    with _DNS_LOCK:
        hit = _DNS_CACHE.get(key)
    if hit is not None and now - hit[0] < _DNS_CACHE_SEC:
        # print(f"DEBUG dns: cached {name!r}")
        return list(hit[1]) if hit[1] is not None else None
    answer = resolve_with_timeout(key, None, timeout)
    out: Optional[list] = None
    if answer is not None:
        out = []
        for info in answer:
            try:
                ip = str(info[4][0]).split("%", 1)[0].lower()
            except (IndexError, TypeError):
                continue
            if ip not in out:
                out.append(ip)
    with _DNS_LOCK:
        _DNS_CACHE[key] = (now, out)
    return list(out) if out is not None else None


# This file lives in app/core/; vendor/ and launchers stay under app/ and repo root.
CORE_DIR = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.dirname(CORE_DIR)
REPO_ROOT = os.path.dirname(APP_DIR)


def install_machine_id() -> str:
    """One UUID per install. A shared constant cannot be revoked for one workstation."""
    import uuid

    from config import CA_DIRNAME
    from core.fileperm import create_private_dir

    folder = os.path.join(REPO_ROOT, CA_DIRNAME)
    try:
        # A new certs/ is made private (writers only: it holds trust files). An
        # existing one is left as it is: this runs before login's CA check, and
        # tightening it here would hide an open folder from that check (E06),
        # which must refuse it because a CA file may have been planted.
        create_private_dir(folder, readers=False)
    except FilePermError:
        # Not stopped here: the CA check that follows refuses it and names it.
        os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, ".machine-id")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:  # closed at once; an open handle can block a later delete on Windows
            text = fh.read().strip()
        try:
            return str(uuid.UUID(text))
        except ValueError:
            pass
    value = str(uuid.uuid4())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (value + "\n").encode("ascii"))
    finally:
        os.close(fd)
    if os.name == "posix":
        os.chmod(path, 0o600)
    # print(f"DEBUG machine-id: path={path!r} new={not os.path.isfile(path)}")
    return value


# Top-level credentials.json fields that must be text (user names and secrets).
# The rest (collectives, ntp_servers, snmp_users, allowed_sources, ...) are
# lists or objects on purpose.
TEXT_ONLY_KEYS = frozenset({
    "ssh_username", "ssh_password", "ssh_password_new",
    "api_username", "api_password", "admin_username", "admin_password",
})


def prompt_until_valid(
    creds: Dict[str, Any],
    field: str,
    prompt: str,
    *,
    sensitive: bool = False,
    required: bool = True,
    min_len: int = 0,
    pattern: Optional[str] = None,
    pattern_msg: str = "Invalid format. Try again.",
    validator: Optional[Callable[[str], bool]] = None,
    validator_msg: str = "Enter IPv4, IPv6, or an FQDN (e.g. host.example.com).",
) -> str:
    """Read a field from creds or stdin. Invalid values re-prompt; Q or quit at a visible prompt cancels the tool."""
    raw = creds.get(field)
    if isinstance(raw, (list, dict, bool, float)):
        # Never str() a non-text value into a password or name; the value itself is not printed.
        halt("E21", f"credentials.json: {field} is {type(raw).__name__}, not text",
             'Write it as a quoted string, for example "' + field + '": "...".')
    value = str(raw or "").strip()
    from_file = bool(value)
    while True:
        if value:
            if min_len and len(value) < min_len:
                if from_file:
                    print(
                        f"      {field} in credentials.json is {len(value)} character(s); "
                        f"need at least {min_len}. Enter a new value.",
                        file=sys.stderr,
                    )
                    creds[field] = ""
                else:
                    print(
                        f"      {field} entry is {len(value)} character(s); "
                        f"need at least {min_len}.",
                        file=sys.stderr,
                    )
                value = ""
                from_file = False
                continue
            if pattern and not re.fullmatch(pattern, value):
                print(f"      {pattern_msg}", file=sys.stderr)
                value = ""
                from_file = False
                continue
            if validator and not validator(value):
                print(f"      {validator_msg}", file=sys.stderr)
                value = ""
                from_file = False
                continue
            creds[field] = value
            return value
        if not required:
            return ""
        if sensitive:
            if not sys.stdin.isatty():
                raise RuntimeError("Password prompt requires a terminal")
            value = getpass(f"{prompt}: ").strip()
            if value:
                confirm = getpass(f"{prompt} (confirm): ").strip()
                if confirm != value:
                    print("      Entries did not match. Try again.", file=sys.stderr)
                    value = ""
                    continue
        else:
            value = input(f"{prompt}: ").strip()
            # Q / quit cancels like the other pre-login prompts. Visible fields
            # only: a hidden secret may really be "q", so it is never read as quit.
            if value.lower() in ("q", "quit"):
                print("      Cancelled.")
                raise SystemExit(0)
        from_file = False
        if required and not value:
            print("      This field is required. Try again.", file=sys.stderr)


def read_credentials_text(path: str) -> str:
    """Decode credentials.json the way Windows editors save it: UTF-16 by BOM, else UTF-8 with or without BOM."""
    with open(path, "rb") as fh:
        raw = fh.read()
    # print(f"DEBUG creds: bytes={len(raw)} head={raw[:3]!r}")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def _require_private_credentials(path: str) -> None:
    """Stop with E21 when other users can read or write credentials.json; LAB_MODE only warns.

    It holds every API, SSH and SNMP secret in plain text, so a loose ACL or
    mode used to be one warning while the far less sensitive CA file was a
    hard stop.
    """
    import config as _config

    try:
        require_private_file(path)
    except (FilePermError, OSError) as exc:
        if getattr(_config, "LAB_MODE", False):
            print(f"WARNING: {exc} LAB_MODE is on, so the run continues.", file=sys.stderr)
            return
        halt(
            "E21",
            f"credentials.json permissions: {exc}",
            "Linux/macOS: chmod 600 credentials.json.",
            "Windows: icacls credentials.json /inheritance:r /grant:r <your user>:F "
            "/grant:r SYSTEM:F /grant:r Administrators:F",
        )


def load_credentials(path: str) -> Dict[str, Any]:
    """Load optional credentials.json. A missing file is {}; an unreadable one stops with E21.

    UTF-8 with or without a BOM and UTF-16 (BOM) are read, because Windows
    editors save all three. A file that exists but cannot be read stops the tool:
    carrying on as if there were no file made the run ask for every secret and
    hid the broken file behind one warning. Whole numbers are read as text; a
    true/false or decimal value stops with E21.
    """
    if not os.path.isfile(path):
        # print(f"DEBUG creds: missing {path}")
        return {}
    try:
        data = json.loads(read_credentials_text(path))
        if not isinstance(data, dict):
            raise ValueError(f"the top level is a JSON {type(data).__name__}, not an object")
        # A permission stop (HaltError) passes the except below untouched.
        # print(f"DEBUG creds: permission check on {path}")
        _require_private_credentials(path)
        # print(f"DEBUG creds: loaded keys={list(data)} from {path}")
        if DEBUG:
            print(f"      DEBUG creds: loaded {path} keys={sorted(data)}", file=sys.stderr)
        out: Dict[str, Any] = {}
        wrong_type = []
        for key, value in data.items():
            # Keep objects/arrays (collectives[], mibs[]) — do not stringify them.
            # A user name or secret written as a list or object is refused: it
            # used to become its Python text and was sent as the password.
            if isinstance(value, (list, dict)) and key in TEXT_ONLY_KEYS:
                wrong_type.append(f"{key} is a {'list' if isinstance(value, list) else 'object'}")
            elif isinstance(value, (list, dict)):
                out[key] = value
            elif isinstance(value, (bool, float)):
                # str(True) is "True"; it would be sent as a password or user name.
                wrong_type.append(f"{key} is {type(value).__name__}")
            else:
                out[key] = "" if value is None else str(value)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        # ValueError covers JSONDecodeError. RecursionError is a file nested too deep to parse.
        # print(f"DEBUG creds: load failed type={type(exc).__name__} pos={getattr(exc, 'pos', None)}")
        # The reason is the parser position or encoding error, never the file text.
        reason = str(exc)[:200] if not isinstance(exc, RecursionError) else "nested too deeply"
        halt(
            "E21",
            f"Could not read {path}: {reason}",
            "Save it as UTF-8 (with or without BOM) or UTF-16, as one JSON object. "
            "Move it aside to start without it.",
        )
    # print(f"DEBUG creds: wrong-type keys={wrong_type!r}")
    if wrong_type:
        halt(
            "E21",
            f"credentials.json has values that are not text: {', '.join(wrong_type)}",
            'Write each one as a quoted string, for example "ssh_password": "...".',
        )
    from core.overrides import top_level_markers  # lazy: keeps core.utils free of import cycles

    misplaced = top_level_markers(out)
    # print(f"DEBUG creds: top-level global entries={misplaced!r}")
    if misplaced:
        # "global" adds the global list to a collective's list; in the global
        # list itself it means nothing, so the file is invalid, not guessed at.
        halt(
            "E21",
            'credentials.json is invalid: "global" is in the top-level ' + ", ".join(misplaced),
            '"global" is only allowed in a collective\'s list (collectives[]). Remove it from the top level, '
            "by hand or in menu C (Global defaults, where it is listed as a row to delete).",
        )
    return out


def prompt_yes(prompt: str, *, default_yes: bool = False) -> bool:
    """A [y/N] question: y/yes is True, n/no is False, Enter takes the default, anything else asks again.

    Any answer that was not yes used to count as No with no message, so a
    typo (an `s` meant for the next menu) silently cancelled or skipped a step.
    A control character still cancels (KeyboardInterrupt), not No: Ctrl+X must
    not continue the job.
    """
    while True:
        raw = input(prompt)
        if has_control_chars(raw):
            return prompt_yes_answer(raw, default_yes=default_yes)  # raises the cancel
        text = raw.strip().lower()
        if not text:
            return default_yes
        if text in YES_ANSWERS:
            return True
        if text in NO_ANSWERS:
            return False
        # print(f"DEBUG prompt: re-ask, answer length={len(text)}")
        print("      Answer y or n.", file=sys.stderr)


def prompt_yes_answer(raw: str, *, default_yes: bool = False) -> bool:
    """prompt_yes's rule on an answer already read, for a prompt that checks another word (Q) first."""
    if has_control_chars(raw):
        print("\n      Cancelled.", file=sys.stderr)
        raise KeyboardInterrupt
    return is_yes(raw, default_yes=default_yes)


CANCEL_ANSWERS = ("", "n", "no", "q", "quit")


def confirm_typed_yes(prompt: str) -> bool:
    """The second step of a risky change: True only for YES typed exactly; N, Q or Enter cancels.

    Any other answer (lowercase yes, a typo) asks again and says why. Before,
    it cancelled the whole run, so one typo threw away the login, selection
    and preview. Still fails closed: nothing but YES applies. A control
    character cancels, as at prompt_yes; Ctrl+C is left to the caller. The
    callers print their own cancel line, so none is printed here.
    """
    return confirm_typed_word(prompt, "YES", cancel_note="")


def confirm_typed_word(prompt: str, word: str, *, cancel_note: str = "Not done.") -> bool:
    """True only when the operator types word exactly; Q, N or Enter cancels; anything else asks again.

    The one loop behind every typed-word confirm (YES in menus 1, 5, 6 and S,
    delete in menu C), so a new cancel word or control-character rule applies
    to all of them. Menu C's "Type delete" used to give up on the first typo;
    two copies of this loop had drifted apart in wording and cancel output.
    A control character cancels, as at prompt_yes.
    """
    if word.isupper():
        reask = f"      Type {word} in capitals to go ahead, or N to cancel."
    else:
        reask = f"      That was not '{word}'. Type {word} to go ahead, or Q to cancel."
    while True:
        raw = input(prompt).strip()
        if raw == word:
            return True
        if raw.lower() in CANCEL_ANSWERS or has_control_chars(raw):
            if cancel_note:
                print(f"      {cancel_note}")
            return False
        # print(f"DEBUG confirm word: re-ask, answer length={len(raw)}")
        print(reask, file=sys.stderr)


def prompt_choice(prompt: str, choices: Sequence[str]) -> str:
    """Ask until the answer is one of choices (lowercase); a wrong answer says which are allowed.

    The 1/2/Q prompts used to show the question again with no word, so the
    operator could not tell whether the key was read. A control character
    cancels (KeyboardInterrupt), as at prompt_yes.
    """
    allowed = [c.lower() for c in choices]
    shown = ", ".join(c.upper() for c in allowed[:-1]) + f" or {allowed[-1].upper()}" if len(allowed) > 1 else allowed[0].upper()
    while True:
        raw = input(prompt)
        if has_control_chars(raw):
            print("\n      Cancelled.", file=sys.stderr)
            raise KeyboardInterrupt
        text = raw.strip().lower()
        if text in allowed:
            return text
        # print(f"DEBUG choice: re-ask, answer length={len(text)}")
        print(f"      Choose {shown}.", file=sys.stderr)


def is_yes(answer: str, *, default_yes: bool = False) -> bool:
    """True for y/yes. Empty input follows *default_yes* (install prompts default yes)."""
    text = (answer or "").strip().lower()
    if not text:
        return default_yes
    return text in YES_ANSWERS


def display_path(path: str) -> str:
    """A file path as the operator should read it: relative to the toolkit folder (reports/ntp-....json), absolute only when outside it.

    The full absolute path filled a console line and showed the user's home
    folder in pasted output, without saying more.
    """
    try:
        rel = os.path.relpath(os.path.abspath(path), REPO_ROOT)
    except ValueError:
        # Another drive on Windows: no relative path exists.
        return path
    return path if rel.startswith("..") else rel


