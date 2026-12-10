"""Menu S: edit common knobs in config.py (DEBUG, LAB_MODE, SSH timeouts).

Why a dedicated editor: operators on air-gap hosts should not hand-edit
Python. LAB_MODE derived knobs (SSH host-key check and SNMP min passphrase)
are recomputed on save so they cannot drift. The Kul flag is still set, but
the summary does not print those keys.
"""
import os
import re
import sys
import tempfile

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import config
from config import YES_ANSWERS
from core.utils import confirm_typed_yes, display_path, print_error, prompt_yes
from core.screen import page

CONFIG_PATH = os.path.join(_APP_DIR, "config.py")

# name, type, short help — LAB_MODE derived TLS/SSH/Kul/minlen stay computed in config.py
EDITABLE = (
    ("DEBUG", bool, "step traces and JSON dump on console"),
    ("LAB_MODE", bool, "SSH host keys, passphrase floor, STIG cz password"),
    ("INSECURE_API", bool, "skip the Controller CA file; API only, not SSH"),
    ("API_TRUST_SYSTEM_STORE", bool, "also trust this computer's certificate store for the API (like sdpctl)"),
    ("CNSA_STRICT", bool, "SSH and Controller TLS use only CNSA-grade algorithms; warn on SHA256 NTP keys"),
    ("DRY_RUN", bool, "force preview; skip pin/push/purge/walk"),
    ("SKIP_CREDENTIAL_WALK", bool, "skip walk after SNMP credential push"),
    ("ALLOW_SOURCES_LOCKOUT_SSH", bool, "abort replace if this host fails new SSH rules"),
    ("ALLOW_SOURCES_LOCKOUT_HTTPS", bool, "abort replace if this host fails Admin/SPA HTTPS rules"),
    ("WRITE_RUN_REPORT", bool, "write reports/*.json"),
    ("MENU_CLEAR_SCREEN", bool, "clear the window before each menu page (off with DEBUG on)"),
    ("REPORT_KEEP", int, "reports kept per type, oldest deleted (0 = keep all)"),
    ("SSH_TIMEOUT", int, "SSH command timeout (seconds)"),
    ("SSH_PRIME_TIMEOUT", int, "per-address host-key read and DNS wait (skip dead NICs)"),
    ("SSH_AUTH_TIMEOUT", int, "SSH connect/auth timeout (seconds)"),
    ("SSH_CONCURRENCY", int, "parallel SSH sessions"),
    ("SSH_PORT", int, "SSH port"),
    ("WALK_CONCURRENCY", int, "parallel SNMP walks"),
    ("WALK_IP_ATTEMPTS", int, "walk tries per IP"),
    ("WALK_FQDN_ATTEMPTS", int, "walk tries per FQDN"),
    ("SNMPWALK_PROBE_TIMEOUT", int, "pysnmp probe timeout (seconds)"),
    ("SNMPWALK_RETRIES", int, "pysnmp retries per probe"),
    ("VALIDATION_RETRY_DELAY", int, "delay between walk retries (seconds)"),
    ("SNMP_RELOAD_DELAY", int, "wait after API push (seconds)"),
    ("API_TIMEOUT", int, "Controller HTTPS timeout (seconds)"),
    ("ACAS_SSH_TIMEOUT", int, "ACAS script timeout (seconds)"),
    ("ACAS_CZCONFIGD_WAIT", int, "harden: wait for cz-configd to be active again (seconds)"),
    ("CZ_PASSWORD_VERIFY_DELAY", int, "wait before cz password login-verify"),
    ("NTP_VERIFY_DELAY", int, "wait after cz-customization restart before chronyc"),
    ("NTP_VERIFY_TIMEOUT", int, "keep re-checking chronyc until this many seconds after restart"),
)


def _literal(value) -> str:
    """Python text for one bool or int value written back to config.py."""
    if isinstance(value, bool):
        return "True" if value else "False"
    return str(int(value))


def _write_assignment(text: str, name: str, value) -> str:
    """Replace one assignment. A loose match would rewrite the wrong knob.

    A name assigned more than once is refused: only one line could be changed,
    and the later line would still win at import, so the save would have no effect.
    """
    # print(f"DEBUG settings: {name} assignments={len(re.findall(rf'^{re.escape(name)}\s*=', text, re.M))}")
    count = len(re.findall(rf"^{re.escape(name)}\s*=", text, re.MULTILINE))
    if count != 1:
        raise ValueError(
            f"{name} is assigned {count} times in config.py; leave exactly one line, then save again"
        )
    lit = _literal(value)
    pat = re.compile(
        rf"^({re.escape(name)}\s*=\s*)(True|False|-?\d+)(\s*(#.*)?)?$",
        re.MULTILINE,
    )
    new, n = pat.subn(rf"\g<1>{lit}\3", text, count=1)
    if n != 1:
        raise ValueError(f"Could not update {name} in config.py")
    return new


def _parse_bool(raw: str, current: bool) -> bool:
    """Enter keeps the current value; anything not clearly yes or no is refused."""
    s = raw.strip().lower()
    if not s:
        return current
    if s in YES_ANSWERS or s in ("true", "1", "on"):
        return True
    if s in ("n", "no", "false", "0", "off"):
        return False
    raise ValueError("Enter y/n, true/false, or 1/0")


def _int_range_hint(name: str) -> str:
    """The allowed range for a number setting, as _parse_int checks it, for the "Enter a whole number" message."""
    if "CONCURRENCY" in name:
        return " (1-8)"
    if name == "SSH_PORT":
        return " (1-65535)"
    if "TIMEOUT" in name or name.endswith("_WAIT"):
        return " (1-600)"
    if "ATTEMPTS" in name or "RETRIES" in name:
        return " (1-10)"
    if "DELAY" in name:
        return " (0-300)"
    return " (0 or more)"


def _parse_int(raw: str, current: int, name: str = "") -> int:
    """Enter keeps the current value. Ranges stop a value that would hang or break a run, such as a 0 timeout or a huge concurrency."""
    s = raw.strip()
    if not s:
        return current
    try:
        n = int(s, 10)
    except ValueError:
        # Python's own text ("invalid literal for int()...") meant nothing to an operator.
        raise ValueError("Enter a whole number" + _int_range_hint(name)) from None
    if n < 0:
        raise ValueError("Must be >= 0")
    if "CONCURRENCY" in name:
        if n < 1 or n > 8:
            raise ValueError("Concurrency must be 1-8")
    elif name == "SSH_PORT":
        if n < 1 or n > 65535:
            raise ValueError("Port must be 1-65535")
    elif "TIMEOUT" in name or name.endswith("_WAIT"):
        # A wait is a timeout by another name: a typo such as 6000 would hold
        # each box for over an hour.
        if n < 1 or n > 600:
            raise ValueError("Timeout must be 1-600")
    elif "ATTEMPTS" in name or "RETRIES" in name:
        if n < 1 or n > 10:
            raise ValueError("Attempts must be 1-10")
    elif "DELAY" in name and n > 300:
        raise ValueError("Delay must be 0-300")
    return n


# Settings that should be off in production (True is yellow), and on (False is yellow).
_OFF_IN_PRODUCTION = ("DEBUG", "LAB_MODE", "INSECURE_API", "DRY_RUN", "API_TRUST_SYSTEM_STORE")
_ON_IN_PRODUCTION = ("CNSA_STRICT",)


def _not_production(name: str, value) -> bool:
    """True when this setting is not at its production value (DEBUG on, CNSA_STRICT off, ...)."""
    return (name in _OFF_IN_PRODUCTION and value is True) or (name in _ON_IN_PRODUCTION and value is False)


def _setting_line(i: int, name: str, value, help_txt: str) -> str:
    """One menu line; the whole line is yellow when the value is not the production setting, so it is noticed before a save."""
    from core.color import caution

    line = f"  {i:2d}) {name} = {value!r}  ({help_txt})"
    return caution(line) if _not_production(name, value) else line


def main() -> bool:
    """Menu S: edit config.py values. INSECURE_API and LAB_MODE need an extra confirm before saving."""
    # print(f"DEBUG settings: path={CONFIG_PATH} DEBUG={config.DEBUG} LAB_MODE={config.LAB_MODE}")
    page("settings")
    print("Configure config.py (Enter keeps the current value).")
    print("SSH_STRICT_HOST_KEY follows LAB_MODE. INSECURE_API does not.")
    print()
    values = {name: getattr(config, name) for name, _t, _h in EDITABLE}
    while True:
        for i, (name, _t, help_txt) in enumerate(EDITABLE, 1):
            print(_setting_line(i, name, values[name], help_txt))
        print("   S) Save to config.py")
        print("   Q) Cancel")
        raw = input("Select number, S, or Q: ").strip().lower()
        if raw in ("q", "quit"):
            print("      No changes written.")
            return False
        if raw in ("s", "save"):
            if values.get("INSECURE_API") and not config.INSECURE_API:
                first_ok = prompt_yes("      INSECURE_API=True skips the Controller CA. Continue? [y/N]: ")
                # YES is asked only after y (it used to be asked after N too). A wrong
                # answer asks again (core.utils.confirm_typed_yes); N, Q or Enter cancels.
                if not first_ok or not confirm_typed_yes(
                    "      Type YES to skip Controller certificate checks (N cancels): "
                ):
                    print("      Save cancelled.")
                    continue
            if values.get("API_TRUST_SYSTEM_STORE") and not getattr(config, "API_TRUST_SYSTEM_STORE", False):
                # Weaker than one pinned CA per Controller, so it gets a yes like CNSA_STRICT off.
                if not prompt_yes(
                    "      API_TRUST_SYSTEM_STORE=True trusts every root in this computer's certificate store for the "
                    "Controller API (including a TLS-inspection device's root). Continue? [y/N]: "
                ):
                    print("      Save cancelled.")
                    continue
            if not values.get("CNSA_STRICT", True) and getattr(config, "CNSA_STRICT", True):
                # Same kind of downgrade as LAB_MODE and INSECURE_API, so it gets a yes too.
                if not prompt_yes(
                    "      CNSA_STRICT=False relaxes TLS and SSH for every Controller and box "
                    "(SHA-256 MACs, P-256, AES-128 and TLS 1.3 become possible). Continue? [y/N]: "
                ):
                    print("      Save cancelled.")
                    continue
            if values.get("LAB_MODE") and not config.LAB_MODE:
                if not prompt_yes(
                    "      LAB_MODE=True disables SSH host-key checks and STIG floors. "
                    "It does not skip the Controller CA. Continue? [y/N]: "
                ):
                    print("      Save cancelled.")
                    continue
            with open(CONFIG_PATH, encoding="utf-8") as fh:
                text = fh.read()
            try:
                for name, _t, _h in EDITABLE:
                    text = _write_assignment(text, name, values[name])
            except ValueError as exc:
                # Nothing has been written yet, so config.py is unchanged.
                print_error("E22", str(exc), "Save cancelled; config.py was not changed. Remove the duplicate line and save again.")
                continue
            try:
                mode = os.stat(CONFIG_PATH).st_mode & 0o777
            except OSError:
                mode = 0o644
            fd, tmp_path = tempfile.mkstemp(
                prefix="config.py.", suffix=".tmp", dir=os.path.dirname(CONFIG_PATH)
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
                os.chmod(tmp_path, mode)
                os.replace(tmp_path, CONFIG_PATH)
            except Exception:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                raise
            # print(f"DEBUG settings: wrote {CONFIG_PATH}")
            print(f"      Saved {display_path(CONFIG_PATH)}")
            # main.py restarts the toolkit (through the launcher) so every module reads the new values.
            return True
        try:
            idx = int(raw, 10)
        except ValueError:
            print("Invalid choice.")
            continue
        if idx < 1 or idx > len(EDITABLE):
            print("Invalid choice.")
            continue
        name, typ, help_txt = EDITABLE[idx - 1]
        current = values[name]
        entered = input(f"      {name} [{current!r}] ({help_txt}): ")
        try:
            if typ is bool:
                values[name] = _parse_bool(entered, current)
            else:
                values[name] = _parse_int(entered, current, name)
        except ValueError as exc:
            print(f"      {exc}")
