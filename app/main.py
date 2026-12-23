"""AppGate Multi-Collective Toolkit — CLI menu.

OS launchers only run this file so menu/args stay in one place (not duplicated
in .bat/.sh). ``cli()`` shows the menu or dispatches 1-7/c/s/d/u/q (c credentials, s settings).

Why a menu here, not in each launcher: Windows .bat, Linux .sh, and macOS
.command stay thin wrappers. HaltError from a tool returns to this menu
instead of reprinting the traceback.

``app/`` is menu + config plus folders: ``tools/``, ``api/``, ``ssh/``, ``core/``.
"""
import os
import signal
import sys
import time
from typing import List, Optional

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
# A toolkit update or rollback staged by menu U is swapped in first, before
# core.vendor puts vendor/site on sys.path: once a bundled package is loaded,
# Windows keeps its files open and app/vendor/site cannot be moved.
from core.update_swap import read_version as _read_release_version  # noqa: E402
from core.update_swap import run_pending as _run_pending_update  # noqa: E402

_update_exit = _run_pending_update()
if _update_exit is not None:
    sys.exit(_update_exit)
# core.vendor puts vendor/site on sys.path when it loads (first in a release
# zip, last in a git clone; see add_vendor_site_to_path). It uses only the
# standard library and config, so it is safe before the version check.
from core.vendor import is_release  # noqa: E402
from core.pycheck import check_python  # noqa: E402

# Pack script drops vendor/RELEASE into the GitHub zip only (gitignored). Hides D;
# U becomes the toolkit updater there (git pull is the update in a clone).
IS_RELEASE = is_release()
# Before the toolkit's own imports: an unsupported Python stops here with E15
# and the reason, not with a traceback from a bundled package.
check_python(IS_RELEASE)

from config import ACAS_MODES, CTRL_C_REPEAT_SEC, DEBUG, MENU_CHOICE_ALIASES
from core.utils import HaltError, OperatorStop, prompt_yes
# Loaded here so its input() (which drops typed-ahead keys) covers the main menu
# and the Ctrl+C question too, not only prompts after a tool has been opened.
import core.ui  # noqa: F401,E402

# Exit code that asks the launcher to start the toolkit again (after menu S
# saves config.py). The launchers check for this exact number, and only when
# they were started without arguments.
RESTART_EXIT_CODE = 75
# Set by the launchers: they restart on RESTART_EXIT_CODE. Run without a
# launcher (python app/main.py), the toolkit exits and asks for a relaunch.
_LAUNCHER_ENV = "AGTK_LAUNCHER"
# Set by a launcher on the restart it does after a settings save, so the
# first-run welcome is not shown again.
_RESTARTED_ENV = "AGTK_RESTARTED"

_sigint_asking = False
# Monotonic times of the previous and the latest Ctrl+C (see _sigint_confirm_cancel).
_sigint_times = [0.0, 0.0]
# Set once the operator confirmed a cancel in this tool run. A further Ctrl+C
# then only ends the stop wait: asking "Cancel this job?" again meant nothing,
# because the job was already cancelled.
_cancel_confirmed = False


def _ask_cancel_job(at_prompt: bool = False) -> bool:
    """Confirm Ctrl+C. Second Ctrl+C during the prompt also cancels.

    at_prompt: the Ctrl+C hit a question inside the tool. The tool cannot go
    back to that question, so N starts the tool again; the question says so
    (it used to read as if N would continue where the operator was).
    """
    hint = " (N starts this tool again)" if at_prompt else ""
    try:
        # prompt_yes asks again on a typo instead of reading it as No.
        return prompt_yes(f"\nCancel this job and return to menu?{hint} [y/N]: ")
    except (KeyboardInterrupt, EOFError):
        print()
        return True


_STDIN_WAIT_NAMES = frozenset(
    {
        "input",
        "raw_input",
        "readline",
        "read",
        "getpass",
        # The real getpass function names (getpass.getpass is one of these),
        # so Ctrl+C at a hidden prompt is treated as a prompt Ctrl+C too.
        "win_getpass",
        "unix_getpass",
        "fallback_getpass",
        "prompt_until_valid",
        "require_value",
        "_ask_cancel_job",
    }
)


def _in_stdin_wait(frame) -> bool:
    """True if Ctrl+C hit an input() prompt (Windows frame is often prompt_until_valid)."""
    cur = frame
    while cur is not None:
        if cur.f_code.co_name in _STDIN_WAIT_NAMES:
            return True
        cur = cur.f_back
    return False


def _signal_exit(_signum, _frame) -> None:
    """A kill must not ask. KeyboardInterrupt is the cancel prompt, so this uses SystemExit."""
    raise SystemExit(143)


def _sigint_confirm_cancel(signum, frame) -> None:
    """Ask before cancelling. Never nest input() — readline cannot re-enter."""
    global _sigint_asking, _cancel_confirmed
    # print(f"DEBUG sigint: asking={_sigint_asking} confirmed={_cancel_confirmed}")
    # Times of the last two Ctrl+C presses, so a repeat of one press can be told apart.
    _sigint_times[0], _sigint_times[1] = _sigint_times[1], time.monotonic()
    if _sigint_asking or _in_stdin_wait(frame):
        raise KeyboardInterrupt
    if _cancel_confirmed:
        # The job is already cancelled; this Ctrl+C ends the wait for the boxes
        # still running. OperatorStop, not a bare KeyboardInterrupt, so the tool
        # still prints its closing table and the menu does not ask again.
        print("\n      Stopping the wait. Boxes still running are marked Failed (E26) and named before the menu returns.",
              file=sys.stderr)
        raise OperatorStop
    _sigint_asking = True
    try:
        try:
            if _ask_cancel_job():
                # Confirmed: the menu must not ask again once the job unwinds.
                _cancel_confirmed = True
                raise OperatorStop
        except RuntimeError:
            raise KeyboardInterrupt
        print("      Continuing job...", file=sys.stderr)
    finally:
        _sigint_asking = False


def _wait_for_background() -> None:
    """Before the menu comes back: wait for boxes a stopped run left still being changed.

    A second Ctrl+C can end a batch's wait while a box is mid-change. Before,
    the menu came back at once and that box kept changing (and printing)
    behind the next menu or run. Now the operator sees which boxes are still
    working, and the menu waits for them; Ctrl+C here returns at once without
    the cancel question (there is no job left to cancel). A repeat of the
    press that stopped the job (within CTRL_C_REPEAT_SEC) is ignored, and a box
    left running keeps its lines held until it finishes (shown before the menu).
    """
    global _sigint_asking
    from concurrent.futures import wait

    from core.batch import drain_background_output, take_background

    pending = take_background()
    if not pending:
        return
    names = ", ".join(t.label() if hasattr(t, "label") else str(t) for t, _f in pending)
    print(f"\n      {len(pending)} box(es) still being changed in the background: {names}. "
          "Waiting for it to finish (Ctrl+C returns now).", file=sys.stderr)
    # print(f"DEBUG cli: waiting on {len(pending)} background box(es)")
    _sigint_asking = True  # Ctrl+C raises KeyboardInterrupt here instead of asking
    futures = [f for _t, f in pending]
    try:
        while True:
            try:
                while wait(futures, timeout=0.5).not_done:
                    pass
                drain_background_output()
                print("      Background boxes finished. Check them before the next run.", file=sys.stderr)
                return
            except KeyboardInterrupt:
                # The same key press can arrive twice (key repeat, or Windows):
                # a second event right after the Ctrl+C that ended the stop wait
                # used to end this wait too, with no third press.
                if _sigint_times[1] - _sigint_times[0] < CTRL_C_REPEAT_SEC:
                    # print("DEBUG cli: repeated Ctrl+C ignored in the background wait")
                    continue
                print("      Not waiting. Their lines are held and shown before the menu once they finish.",
                      file=sys.stderr)
                return
    finally:
        _sigint_asking = False


def _menu_select_hint() -> str:
    """A release zip has no D menu (its packages are bundled), so the hint must not offer it."""
    return "1-7, C, S, U, or Q" if IS_RELEASE else "1-7, C, S, D, U, or Q"


def _normalize_menu_choice(raw: str) -> str:
    """Map user/argv token to 1|2|3|4|5|6|7|c|s|d|u|q (empty if unknown). c = credentials, s = settings."""
    choice = MENU_CHOICE_ALIASES.get((raw or "").strip().lower(), "")
    if IS_RELEASE and choice == "d":
        return ""
    return choice


def _version() -> str:
    """The release version from vendor/RELEASE, or "(source)" in a git clone.

    The same reader as the updater (core.update_swap.read_version), so the
    menu title and menu U never disagree about the version.
    """
    return _read_release_version(os.path.dirname(_APP_DIR))[:20] or "(source)"


def _status_line() -> str:
    """One line under the menu title: credentials.json state and the settings that change what a run does.

    A risky value (DEBUG, LAB_MODE, INSECURE_API or DRY_RUN on, CNSA_STRICT
    off) is yellow, so the mode is visible before any tool runs, not only in
    menu S. The file is only read for its collective count: no value is
    printed, and a file that cannot be read just says so.
    """
    import json

    import config as _config
    from config import CREDENTIALS_FILENAME
    from core.color import caution, dim

    path = os.path.join(os.path.dirname(_APP_DIR), CREDENTIALS_FILENAME)
    if not os.path.isfile(path):
        creds = f"{CREDENTIALS_FILENAME}: missing"
    else:
        try:
            from core.utils import read_credentials_text

            # The tools' own decoder (UTF-16 or UTF-8, with or without BOM), so a
            # file every tool loads never reads as "cannot be read" here.
            doc = json.loads(read_credentials_text(path))
            cols = doc.get("collectives") if isinstance(doc, dict) else None
            n = len([c for c in cols if isinstance(c, dict)]) if isinstance(cols, list) else (1 if isinstance(doc, dict) and doc.get("fqdn") else 0)
            creds = f"{CREDENTIALS_FILENAME}: {n} collective{'s' if n != 1 else ''}"
        except (OSError, ValueError):
            creds = f"{CREDENTIALS_FILENAME}: cannot be read"
    parts = [dim(creds)]
    for name, risky_when in (("DEBUG", True), ("LAB_MODE", True), ("INSECURE_API", True), ("DRY_RUN", True),
                             ("CNSA_STRICT", False)):
        on = bool(getattr(_config, name, False))
        text = f"{name} {'on' if on else 'off'}"
        parts.append(caution(text) if on == risky_when else dim(text))
    # print(f"DEBUG cli: status line built")
    return "  " + dim(" | ").join(parts)


def _prompt_menu_choice() -> str:
    """Interactive main menu: 1-7, C, S, D/U (not in a release zip) and Q. Launchers only start this file."""
    from core.batch import drain_background_output
    from core.color import dim, fail, heading, step

    from core.screen import flush_notices, page

    # Full-screen menu: the window is cleared first (when allowed), then the
    # header, then anything waiting (start-up warnings, the held lines of a
    # box left running after a stop), so nothing is wiped unseen.
    cleared = page("main", always=True)
    print(heading(f"AppGate Multi-Collective Toolkit {_version()}"))
    print(_status_line())
    flush_notices(cleared)
    drain_background_output()
    print()
    print(f"  {step('1)')} SNMP configuration    {dim('(SNMPv3 users and views)')}")
    # The SNMP walk sits under SNMP configuration (menu 1), which it checks.
    print(f"  {step('2)')} SNMP Walk             {dim('(check each user answers)')}")
    print(f"  {step('3)')} ACAS scan prep        {dim('(unharden / harden)')}")
    print(f"  {step('4)')} Update SSH password   {dim('(appliance login)')}")
    print(f"  {step('5)')} NTP servers           {dim('(Controller API)')}")
    print(f"  {step('6)')} Allowed sources       {dim('(who can reach this box)')}")
    print(f"  {step('7)')} STIG hardening        {dim('(cz-config settings, then reboots)')}")
    print(f"  {step('C)')} Credentials           {dim('(set up credentials.json)')}")
    print(f"  {step('S)')} Settings              {dim('(DEBUG, LAB_MODE, timeouts)')}")
    if IS_RELEASE:
        print(f"  {step('U)')} Update toolkit        {dim('(new version or roll back)')}")
    else:
        print(f"  {step('D)')} Download deps         {dim('(prefetch vendor wheels)')}")
        print(f"  {step('U)')} Update deps           {dim('(reinstall pinned set)')}")
    print(f"  {step('Q)')} Quit")
    print()
    while True:
        # Also before every re-ask: a background box that finished while the
        # menu waited shows its block when the operator presses Enter. Before,
        # it waited for the next full menu, i.e. after another tool had run.
        drain_background_output()
        raw = input(f"Select {_menu_select_hint()}: ")
        if not raw.strip():
            # Enter only shows the prompt again (and any finished background box);
            # it is not an invalid choice.
            continue
        choice = _normalize_menu_choice(raw)
        if choice:
            return choice
        print(fail("Invalid choice."))


def _dispatch_tool(choice: str) -> int:
    """Import and run one tool. Imports stay lazy so menu D works before paramiko is installed."""
    if choice == "1":
        from tools.snmp_credentials import main as creds_main
        creds_main()
        return 0
    if choice == "2":
        from tools.snmp_walk import main as walk_main
        walk_main()
        return 0
    if choice == "3":
        from tools.acas import main as acas_main
        acas_main()
        return 0
    if choice == "4":
        from tools.cz_password import main as czpw_main
        czpw_main()
        return 0
    if choice == "5":
        from tools.ntp import main as ntp_main
        ntp_main()
        return 0
    if choice == "6":
        from tools.allowed_sources import main as allow_main
        allow_main()
        return 0
    if choice == "7":
        from tools.stig import main as stig_main
        stig_main()
        return 0
    if choice == "c":
        # Credentials: 0 after a save, -1 when nothing was saved. Either way the
        # menu comes back; every tool reads credentials.json when it starts.
        from tools.credentials_editor import main as editor_main
        return 0 if editor_main() else -1
    if choice == "s":
        from tools.settings import main as settings_main
        return 0 if settings_main() else -1
    if choice == "d":
        if IS_RELEASE:
            return 1
        from tools.download_deps import main as deps_main
        deps_main()
        return 0
    if choice == "u":
        if IS_RELEASE:
            # 0 when an update or rollback is staged: the menu loop restarts to apply it.
            from tools.updater import main as updater_main
            return 0 if updater_main() else -1
        from tools.download_deps import upgrade_main
        upgrade_main()
        return 0
    return 1


def _forget_session_state() -> None:
    """After a credentials save: forget what this session learned about Controllers and boxes.

    Every tool re-reads credentials.json when it starts, but a few answers are
    kept per process: each Controller's API version and provider names, the
    status-retry skip list, each box's working SSH address, the CA file-name
    guard and the parsed known_hosts. A changed FQDN, address or CA must not be
    answered from that memory, so all of it is dropped (the next run asks
    again: one extra version GET per Controller and one SSH address check per
    box). Only modules already loaded are touched, so nothing new is imported.
    """
    mods = sys.modules
    api = mods.get("api.appgate")
    if api is not None:
        api._PEER_VERSION_SEEN.clear()
        api._PROVIDERS_SEEN.clear()
    inv_api = mods.get("api.inventory")
    if inv_api is not None:
        inv_api._STATUS_RETRY_USELESS.clear()
    inv = mods.get("core.inventory")
    if inv is not None:
        inv._SESSION_SSH_HOST.clear()
    pin = mods.get("core.ca_pin")
    if pin is not None:
        pin._seen_safe.clear()
    hostkeys = mods.get("ssh.hostkeys")
    if hostkeys is not None:
        hostkeys._drop_known_cache()
    # print("DEBUG cli: session state forgotten after a credentials save")


def _after_settings_save(noninteractive: bool) -> None:
    """Menu S saved config.py: restart so every module reads the new values.

    Settings are copied into each module when it loads, so changing them in a
    running process would leave old values in some places (LAB_MODE,
    CNSA_STRICT and INSECURE_API must never be half-applied). Through a
    launcher the toolkit exits with RESTART_EXIT_CODE and the launcher starts
    it again in the same window; without one it exits and asks for a relaunch.
    """
    if noninteractive or not os.environ.get(_LAUNCHER_ENV):
        print("      Relaunch the toolkit so the new settings take effect.")
        sys.exit(0)
    print("      Settings saved. Restarting the toolkit so they take effect...")
    sys.exit(RESTART_EXIT_CODE)


def _after_update_staged(noninteractive: bool) -> None:
    """Menu U staged an update or rollback: restart, so the swap runs before any bundled package loads.

    Same path as a settings save: through a launcher the toolkit exits with
    RESTART_EXIT_CODE and starts again in the same window; without one it
    exits and the swap happens at the next start.
    """
    if noninteractive or not os.environ.get(_LAUNCHER_ENV):
        print("      Start the toolkit again to switch versions.")
        sys.exit(0)
    print("      Restarting the toolkit to switch versions...")
    sys.exit(RESTART_EXIT_CODE)


def _debug_run_header() -> None:
    """DEBUG: the effective settings and library versions, the first thing to check on an odd run.

    Versions come from package metadata, not imports, so menu D still works
    before paramiko is installed. No credentials or secrets are printed.
    """
    import platform
    import ssl

    import config as _config
    from importlib import metadata

    names = (
        "CNSA_STRICT", "LAB_MODE", "INSECURE_API", "DRY_RUN", "SSH_STRICT_HOST_KEY",
        "SSH_PORT", "SSH_TIMEOUT", "SSH_AUTH_TIMEOUT", "SSH_PRIME_TIMEOUT", "SSH_CONCURRENCY",
        "WALK_CONCURRENCY", "API_TIMEOUT", "SSH_KNOWN_HOSTS", "WRITE_RUN_REPORT",
    )
    settings = ", ".join(f"{n}={getattr(_config, n, '?')!r}" for n in names)
    versions = [f"python {platform.python_version()}", ssl.OPENSSL_VERSION]
    for dist in ("paramiko", "requests", "cryptography", "pysnmp", "urllib3"):
        try:
            versions.append(f"{dist} {metadata.version(dist)}")
        except metadata.PackageNotFoundError:
            versions.append(f"{dist} not installed")
    print(f"      DEBUG settings: {settings}", file=sys.stderr)
    print(f"      DEBUG versions: {', '.join(versions)} ({platform.platform()})", file=sys.stderr)


def _run_selected_tool(choice: str, rest: List[str]) -> int:
    """Run one menu choice (1-7, C, S, D, U) under the Ctrl+C confirm handler, and return its exit code.

    rest becomes sys.argv[1:] for that tool. SystemExit from tools is converted
    to a return code so the interactive menu can continue.
    """
    old_argv = sys.argv[:]
    prev_sigint = signal.getsignal(signal.SIGINT)
    exit_sigs = []
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is not None:
            exit_sigs.append((sig, signal.getsignal(sig)))
    global _cancel_confirmed
    _cancel_confirmed = False  # a cancel confirmed in an earlier run does not carry over
    try:
        signal.signal(signal.SIGINT, _sigint_confirm_cancel)
        for sig, _prev in exit_sigs:
            signal.signal(sig, _signal_exit)
        sys.argv = [old_argv[0]] + rest
        # print(f"DEBUG cli: choice={choice} argv={sys.argv!r}")
        if DEBUG:
            print(f"      DEBUG cli: choice={choice} rest={rest!r}", file=sys.stderr)
            _debug_run_header()
        if choice in ("1", "3", "4", "5", "7"):
            # One SSH login per box for the whole run (see ssh_session_pool).
            from ssh.client import ssh_session_pool

            with ssh_session_pool():
                try:
                    return _dispatch_tool(choice)
                finally:
                    # Inside the pool: a box still working keeps its SSH session open.
                    _wait_for_background()
        try:
            return _dispatch_tool(choice)
        finally:
            _wait_for_background()
    except OperatorStop:
        # The cancel was already confirmed inside the job, and the boxes that
        # had started finished (their counts printed). Asking again was noise.
        # print("DEBUG cli: operator stop confirmed in the job, no second prompt")
        print("      Stopped by the operator.", file=sys.stderr)
        return 130
    except KeyboardInterrupt:
        # Reached from a Ctrl+C at a prompt inside the tool (the signal handler
        # asks itself while the tool works), so N here restarts the tool.
        if _ask_cancel_job(at_prompt=True):
            print("\nOperation cancelled by user", file=sys.stderr)
            return 130
        print("      Restarting this tool...", file=sys.stderr)
        return -2
    except HaltError:
        return 1
    except EOFError:
        # Closed input inside a tool: no later prompt can be answered, so the
        # outer handler stops with "Input closed" instead of a bare "Error:".
        raise
    except Exception as exc:  # noqa: BLE001 - the menu must survive one tool's bug
        # Before, an unexpected error here ended the whole toolkit with a raw
        # traceback. Now it prints like a tool run on its own, and DEBUG adds the
        # redacted traceback; the menu then offers to continue.
        from core.utils import print_unexpected_error

        print_unexpected_error(exc)
        return 1
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        return 1
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        for sig, prev in exit_sigs:
            signal.signal(sig, prev)
        sys.argv = old_argv


def cli(argv: Optional[List[str]] = None) -> None:
    """Entry for OS launchers.

    No args  → interactive menu (return to menu after each tool).
    First arg 1-7|c|s|d|u|walk|acas|ntp|stig|setup|settings|deps → run that tool once; remaining args go to Python.

    Closed input (Ctrl+D, Ctrl+Z then Enter on Windows, or an empty pipe) ends the
    toolkit with a message. No later prompt can be answered, so it is a cancel, and
    any yes/no that was waiting stays No.
    """
    # Output redirected or piped on Windows is cp1252; an unusual character must
    # not stop a run (core.utils.make_output_safe).
    # print(f"DEBUG cli: stdout={sys.stdout.encoding} stderr={sys.stderr.encoding}")
    from core.utils import make_output_safe

    make_output_safe()
    try:
        _cli(argv)
    except EOFError:
        # print("DEBUG cli: EOF on stdin")
        print("\nInput closed. Stopping; nothing further was applied.", file=sys.stderr)
        sys.exit(1)


def _offer_setup(choice: str) -> str:
    """No credentials.json yet: offer menu C before a tool. Returns "c" on yes, else the tool choice.

    Answering no keeps the old behaviour (the tool asks for each value as it
    goes), so nothing is forced on an operator who prefers that.
    """
    from config import CREDENTIALS_FILENAME

    path = os.path.join(os.path.dirname(_APP_DIR), CREDENTIALS_FILENAME)
    if os.path.isfile(path):
        return choice
    try:
        # prompt_yes asks again on a typo; before, any answer but n/no opened menu C.
        setup = prompt_yes(f"      No {CREDENTIALS_FILENAME} yet. Set one up now in menu C? [Y/n]: ", default_yes=True)
    except KeyboardInterrupt:
        print()
        return choice
    # print(f"DEBUG cli: offer setup answer={setup!r}")
    return "c" if setup else choice


def _startup_setup() -> bool:
    """No credentials.json at launch: welcome, then set it up now (menu C) or skip to the main menu.

    True when menu C saved (the main menu follows either way). Skipping,
    or Q in the editor, shows the main menu; the tools still ask as they run.
    """
    from config import CREDENTIALS_FILENAME

    if os.path.isfile(os.path.join(os.path.dirname(_APP_DIR), CREDENTIALS_FILENAME)):
        return False
    from core.color import dim, heading, step

    # A first launch gets a short welcome and a clear choice, not two bare lines
    # and a menu. Skipping is a real option: every tool can still ask for its
    # values as it runs.
    print(heading("=" * 60))
    print(heading(" Welcome to the AppGate Multi-Collective Toolkit"))
    print(heading("=" * 60))
    print(f" No {CREDENTIALS_FILENAME} was found. It holds your Controllers and the")
    print(" API, SSH and SNMP logins every tool uses (owner-only, never committed).")
    print()
    print(f"   {step('1)')} Set up credentials now  {dim('(recommended)')}")
    print(f"   {step('2)')} Skip to the main menu   {dim('(each tool asks for what it needs)')}")
    while True:
        try:
            answer = input("Select 1 or 2 [1]: ").strip().lower()
        except KeyboardInterrupt:
            print()
            return False
        if answer in ("", "1"):
            break
        if answer in ("2", "q", "s", "skip"):
            # print("DEBUG cli: first run skipped to the main menu")
            print()  # the main menu must not run into the welcome screen
            return False
        print("      Choose 1 or 2.")
    # print("DEBUG cli: startup opens menu C")
    code = _run_selected_tool("c", [])
    while code == -2:
        code = _run_selected_tool("c", [])
    return code == 0


def _warn_insecure_api() -> None:
    """Once at start: a standing WARNING under the menu header while INSECURE_API is on.

    It now works in a release zip too, so the operator must see on every menu
    that the Controller certificate is not being checked.
    """
    import config as _config

    if getattr(_config, "API_TRUST_SYSTEM_STORE", False) and not _config.insecure_api_enabled():
        from core.screen import notice

        notice(standing=True, text="API_TRUST_SYSTEM_STORE is on: every root in this computer's certificate store "
               "is trusted for the Controller API (including a TLS-inspection device's root, which can then read "
               "the API traffic). Turn it off in menu S when it is not needed.")
    if _config.insecure_api_enabled():
        from core.screen import notice

        notice(standing=True, text="INSECURE_API is on: the Controller certificate is not checked, so the API "
               "password goes to whatever answers on the admin port. Turn it off in menu S when it is not needed.")


def _warn_missing_vendor_files() -> None:
    """Once at start: name files the bundled packages list but vendor/site lacks.

    A copy that lost a file (requests/certs.py) only failed later, inside a
    tool, with a misleading "circular import" error. A standing warning under
    the menu header names the file and the fix before anything runs.
    """
    try:
        from core.vendor import vendor_missing_files

        missing = vendor_missing_files()
    except Exception:  # noqa: BLE001 - advice only; never stops the toolkit
        return
    if missing:
        from core.screen import notice

        notice(standing=True, text="the bundled packages in app/vendor/site are missing file(s): "
               + ", ".join(missing) + ". Tools that use them will stop with E15. Reinstall the toolkit from its "
               "release zip (or run menu D in a git clone).")


def _warn_pin_mismatch() -> None:
    """Once at start: name pinned packages that run at another version (Python's own copy wins over vendor/site).

    The load order is kept (a git clone may use the interpreter's packages),
    but the mismatch used to show only in DEBUG's version line. Only when a
    pinned set is unpacked in vendor/site, so a plain clone is not nagged.
    """
    try:
        from core.vendor import VENDOR_SITE, pin_mismatches

        if not os.path.isdir(VENDOR_SITE):
            return
        diffs = pin_mismatches()
    except Exception:  # noqa: BLE001 - advice only; never stops the toolkit
        return
    if diffs:
        from core.screen import notice

        # Kept for the menu header (printed at once in a scripted run).
        notice(standing=True, text="not running the pinned vendor set for: " + "; ".join(diffs) + ". "
               "Python's own installed copy is used first; uninstall it, or use a release zip, to run the pins.")


def _cli(argv: Optional[List[str]] = None) -> None:
    """Menu loop. cli() wraps it so closed input is a clean stop, not a traceback."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and not _normalize_menu_choice(args[0]):
        print(f"Invalid choice. Use {_menu_select_hint()}.", file=sys.stderr)
        sys.exit(2)
    noninteractive = bool(args) and bool(_normalize_menu_choice(args[0]))
    _warn_pin_mismatch()
    _warn_missing_vendor_files()
    _warn_insecure_api()
    from core.screen import flush_notices, hold, leave_pages

    if noninteractive:
        # No menu will show them: print the start-up warnings now.
        flush_notices()
    if not noninteractive and not os.environ.get(_RESTARTED_ENV):
        # A save here just carries on into the menu, like a save from menu C.
        _startup_setup()
    while True:
        try:
            if noninteractive:
                raw0 = args[0].strip().lower()
                choice = _normalize_menu_choice(args[0])
                rest = args[1:]
                # "harden"/"unharden" alias to tool 3 — keep the token as the ACAS mode.
                if raw0 in ACAS_MODES:
                    rest = [raw0] + rest
            else:
                choice = _prompt_menu_choice()
                rest = []
        except KeyboardInterrupt:
            print()
            continue
        if choice == "q":
            return
        if not noninteractive and choice in ("1", "2", "3", "4", "5", "6"):
            choice = _offer_setup(choice)
        if not choice:
            print(f"Invalid choice. Use {_menu_select_hint()}.", file=sys.stderr)
            if noninteractive:
                sys.exit(2)
            hold()
            continue
        leave_pages()
        try:
            code = _run_selected_tool(choice, rest)
            while code == -2:
                code = _run_selected_tool(choice, rest)
        except KeyboardInterrupt:
            if _ask_cancel_job():
                print("\nOperation cancelled by user", file=sys.stderr)
                if noninteractive:
                    sys.exit(1)
                print()
                # No "Return to menu?" on this path: keep the stop's lines on screen.
                hold()
                continue
            print("      Restarting this tool...", file=sys.stderr)
            code = -2
            while code == -2:
                code = _run_selected_tool(choice, rest)
        if choice == "s" and code == 0:
            _after_settings_save(noninteractive)
        if choice == "u" and IS_RELEASE and code == 0:
            _after_update_staged(noninteractive)
        if choice == "c" and code == 0:
            _forget_session_state()
        # Menu U in a release is a small menu of its own (B goes back), like C and S.
        if choice in ("c", "s") or (choice == "u" and IS_RELEASE):
            if noninteractive:
                sys.exit(0 if code < 0 else code)
            print()
            if (choice == "c" and code == 0) or code > 0:
                # Menu C saved (its result stays on screen), or menu C / S ended
                # with an error: the error printed last must not be cleared away.
                hold()
            continue
        if noninteractive:
            sys.exit(code if code >= 0 else 1)
        if code == 130:
            print()
            hold()
            continue
        print()
        try:
            # prompt_yes asks again on a typo; before, any answer but n/no
            # (an `x`) went back to the menu with no word.
            again = prompt_yes("Return to menu? [Y/n]: ", default_yes=True)
        except KeyboardInterrupt:
            print()
            continue
        if not again:
            if code:
                sys.exit(code)
            return


if __name__ == "__main__":
    cli()
